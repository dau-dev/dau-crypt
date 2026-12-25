`default_nettype none

// The row stage of the keccak256 and sha3-256 cores: each row's KEY_WORDS
// 64-bit words, 8*KEY_WORDS bytes, go in as a message, and the leading
// DIGEST_WORDS words of its 256-bit digest come out. One row in is one row
// out and no state is kept across rows.
//
// The message is absorbed into the 1,600-bit Keccak state at a rate of 136
// bytes: message byte j, then PAD (0x01 for Keccak-256, 0x06 for SHA3-256),
// zeros, and 0x80 in byte 135. A message is at most 128 bytes, so it pads
// into one block and a row costs one Keccak-f[1600] permutation. Lane
// x + 5*y of the state is bits [64*(x+5*y) +: 64], little-endian, so stream
// word i is lane i, and digest word i is lane i of the permuted state.
//
// The 24 rounds run in a ring of STAGES round units, each row going round
// LAPS times. A row enters the ring only on a cycle that is a multiple of
// LAPS. STAGES and LAPS are coprime, so the slot a row enters at such a
// cycle was last entered STAGES*LAPS = 24 cycles earlier, and the row in it
// has just had its 24 rounds and leaves for the row queue. The ring never
// stalls, and a row offered on an entry cycle always enters. With a
// ready sink the core takes a row every max(KEY_WORDS, DIGEST_WORDS, LAPS)
// cycles. dau_digest_rows is the intake and the row queue.
//
// Silent on success: output_last goes out on the last row's last word. A row
// torn by input_last before its last word is ERR_STREAM, reported once the
// rows already forwarded have left.
module dau_keccak_rows #(
    parameter int KEY_WORDS = 2,
    parameter int DIGEST_WORDS = 4,
    parameter int PAD = 1
) (
    input  wire logic        clk,
    input  wire logic        rst,
    input  wire logic        input_valid,
    output logic             input_ready,
    input  wire logic [63:0] input_data,
    input  wire logic        input_last,
    output logic             output_valid,
    input  wire logic        output_ready,
    output logic [63:0]      output_data,
    output logic             output_last,
    output logic             status_valid,
    input  wire logic        status_ready,
    output logic             status_error,
    output logic [7:0]       status_error_code
);
    localparam int STAGES = 8;
    localparam int LAPS = 3;
    // lanes absorbed from a block: 136 bytes
    localparam int RATE_LANES = 17;

    if (KEY_WORDS < 1 || KEY_WORDS > 16) begin : g_key_words_check
        $error("KEY_WORDS must be in [1, 16]: a longer message does not pad into one block");
    end
    if (DIGEST_WORDS < 1 || DIGEST_WORDS > 4) begin : g_digest_words_check
        $error("DIGEST_WORDS must be in [1, 4]");
    end
    if (PAD != 1 && PAD != 6) begin : g_pad_check
        $error("PAD must be 1 (Keccak-256) or 6 (SHA3-256)");
    end

    typedef logic [63:0] lane_t;

    localparam lane_t RC [24] = '{
        64'h0000000000000001, 64'h0000000000008082, 64'h800000000000808a, 64'h8000000080008000,
        64'h000000000000808b, 64'h0000000080000001, 64'h8000000080008081, 64'h8000000000008009,
        64'h000000000000008a, 64'h0000000000000088, 64'h0000000080008009, 64'h000000008000000a,
        64'h000000008000808b, 64'h800000000000008b, 64'h8000000000008089, 64'h8000000000008003,
        64'h8000000000008002, 64'h8000000000000080, 64'h000000000000800a, 64'h800000008000000a,
        64'h8000000080008081, 64'h8000000000008080, 64'h0000000080000001, 64'h8000000080008008
    };

    // the rho rotation of lane x + 5*y
    localparam int ROT [25] = '{
        0, 1, 62, 28, 27,
        36, 44, 6, 55, 20,
        3, 10, 43, 25, 39,
        41, 45, 15, 21, 8,
        18, 2, 61, 56, 14
    };

    function automatic lane_t rotl(input lane_t x, input int n);
        rotl = (n == 0) ? x : ((x << n) | (x >> (64 - n)));
    endfunction

    // one round: theta, rho, pi, chi and iota
    function automatic logic [1599:0] round_step(input logic [1599:0] s, input lane_t rc);
        lane_t c [5];
        lane_t d [5];
        lane_t b [25];
        for (int x = 0; x < 5; x++) c[x] = s[64*x +: 64] ^ s[64*(x+5) +: 64] ^ s[64*(x+10) +: 64] ^ s[64*(x+15) +: 64] ^ s[64*(x+20) +: 64];
        for (int x = 0; x < 5; x++) d[x] = c[(x+4)%5] ^ rotl(c[(x+1)%5], 1);
        for (int x = 0; x < 5; x++) begin
            for (int y = 0; y < 5; y++) b[y + 5*((2*x + 3*y) % 5)] = rotl(s[64*(x+5*y) +: 64] ^ d[x], ROT[x+5*y]);
        end
        for (int y = 0; y < 5; y++) begin
            for (int x = 0; x < 5; x++) round_step[64*(x+5*y) +: 64] = b[x+5*y] ^ (~b[(x+1)%5 + 5*y] & b[(x+2)%5 + 5*y]);
        end
        round_step[63:0] = round_step[63:0] ^ rc;
    endfunction

    // the padded block in the zero state
    function automatic logic [1599:0] absorbed(input logic [64*KEY_WORDS-1:0] message);
        absorbed = '0;
        absorbed[64*KEY_WORDS-1:0] = message;
        absorbed[64*KEY_WORDS +: 8] = 8'(PAD);
        absorbed[64*RATE_LANES-1] = 1'b1;
    endfunction

    logic                    row_valid;
    logic                    row_ready;
    logic [64*KEY_WORDS-1:0] row_message;
    logic                    row_last;
    logic                    digest_valid;
    logic                    digest_last;
    logic [64*DIGEST_WORDS-1:0] digest;

    dau_digest_rows #(
        .KEY_WORDS(KEY_WORDS),
        .DIGEST_WORDS(DIGEST_WORDS)
    ) u_rows (
        .clk(clk),
        .rst(rst),
        .input_valid(input_valid),
        .input_ready(input_ready),
        .input_data(input_data),
        .input_last(input_last),
        .output_valid(output_valid),
        .output_ready(output_ready),
        .output_data(output_data),
        .output_last(output_last),
        .status_valid(status_valid),
        .status_ready(status_ready),
        .status_error(status_error),
        .status_error_code(status_error_code),
        .row_valid(row_valid),
        .row_ready(row_ready),
        .row_message(row_message),
        .row_last(row_last),
        .digest_valid(digest_valid),
        .digest_last(digest_last),
        .digest(digest)
    );

    // cycles since the last entry cycle
    logic [1:0] phase;
    wire entry = phase == '0;

    // slot s holds a row before round lap*STAGES + s
    logic         valid_s [STAGES];
    logic         last_s  [STAGES];
    logic [1:0]   lap_s   [STAGES];
    logic [1599:0] state_s [STAGES];
    logic [1599:0] rounds  [STAGES];

    // an empty slot's lap is not kept in range, so the index wraps
    always_comb begin
        for (int s = 0; s < STAGES; s++) rounds[s] = round_step(state_s[s], RC[(32'(lap_s[s]) * STAGES + s) % 24]);
    end

    assign row_ready = entry;
    assign digest_valid = entry && valid_s[STAGES-1];
    assign digest_last = last_s[STAGES-1];
    assign digest = rounds[STAGES-1][64*DIGEST_WORDS-1:0];

    always_ff @(posedge clk) begin
        state_s[0] <= entry ? absorbed(row_message) : rounds[STAGES-1];
        last_s[0]  <= entry ? row_last : last_s[STAGES-1];
        lap_s[0]   <= entry ? 2'd0 : lap_s[STAGES-1] + 2'd1;
        for (int s = 1; s < STAGES; s++) begin
            state_s[s] <= rounds[s-1];
            last_s[s]  <= last_s[s-1];
            lap_s[s]   <= lap_s[s-1];
        end
    end

    always_ff @(posedge clk) begin
        if (rst) begin
            phase <= '0;
            for (int s = 0; s < STAGES; s++) valid_s[s] <= 1'b0;
        end else begin
            phase <= (phase == 2'(LAPS - 1)) ? '0 : phase + 2'd1;
            valid_s[0] <= entry ? row_valid : valid_s[STAGES-1];
            for (int s = 1; s < STAGES; s++) valid_s[s] <= valid_s[s-1];
        end
    end
endmodule

`default_nettype wire
