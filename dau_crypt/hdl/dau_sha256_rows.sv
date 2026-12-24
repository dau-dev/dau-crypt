`default_nettype none

// The row stage of the sha256 and hmac-sha256 cores: each row's KEY_WORDS
// 64-bit words, 8*KEY_WORDS bytes, go in as a message, and the leading
// DIGEST_WORDS words of its digest come out. One row in is one row out and
// no state is kept across rows, so the cores sit anywhere in a lane's chain.
//
// Bytes are packed little-endian into the stream words, the way a host
// buffer of fixed-width keys reads as 64-bit words: message byte j is bits
// [8*(j%8) +: 8] of word j/8, and digest byte i goes out the same way. A
// message is at most 48 bytes, so it pads into one 512-bit block.
//
// A state is eight 32-bit words, H[i] at bits [32*i +: 32]. The first
// compression starts from inner_state. With HMAC 0 that is the SHA-256 IV
// and the digest is the message's SHA-256. With HMAC 1 it is the state
// after the key's ipad block, so the message's length counts 64 more bytes,
// and a second compression starts from outer_state, the state after the
// key's opad block, over the padded inner digest. A row costs one
// compression, or two with HMAC 1. inner_state and outer_state are read as
// each row passes, so they must not change while rows are in flight.
//
// A row enters a free-running pipeline, one round to a stage, as its last
// word is accepted, and its digest leaves through a row queue. input_ready
// counts the rows in flight against the queue, so backpressure never stalls
// the pipeline and never drops a row. With a ready sink the core takes a
// row every max(KEY_WORDS, DIGEST_WORDS) cycles.
//
// Silent on success: output_last goes out on the last row's last word. A row
// torn by input_last before its last word is ERR_STREAM, reported once the
// rows already forwarded have left.
module dau_sha256_rows #(
    parameter int KEY_WORDS = 2,
    parameter int DIGEST_WORDS = 4,
    parameter int HMAC = 0
) (
    input  wire logic         clk,
    input  wire logic         rst,
    input  wire logic         input_valid,
    output logic              input_ready,
    input  wire logic [63:0]  input_data,
    input  wire logic         input_last,
    output logic              output_valid,
    input  wire logic         output_ready,
    output logic [63:0]       output_data,
    output logic              output_last,
    output logic              status_valid,
    input  wire logic         status_ready,
    output logic              status_error,
    output logic [7:0]        status_error_code,
    input  wire logic [255:0] inner_state,
    input  wire logic [255:0] outer_state
);
    localparam logic [7:0] ERR_STREAM = 8'd2;
    localparam int KEY_BYTES = 8 * KEY_WORDS;
    // the bytes hashed ahead of the message: the key's ipad block
    localparam int PREFIX_BYTES = (HMAC != 0) ? 64 : 0;
    // rows in flight: the pipeline's 65 stages to a compression, at one row
    // a cycle, and the queue's
    localparam int QUEUE = (HMAC != 0) ? 256 : 128;
    localparam int QA = $clog2(QUEUE);
    localparam int WA = (KEY_WORDS > 1) ? $clog2(KEY_WORDS) : 1;
    localparam int DA = (DIGEST_WORDS > 1) ? $clog2(DIGEST_WORDS) : 1;

    if (KEY_WORDS < 1 || KEY_WORDS > 6) begin : g_key_words_check
        $error("KEY_WORDS must be in [1, 6]: a longer message does not pad into one block");
    end
    if (DIGEST_WORDS < 1 || DIGEST_WORDS > 4) begin : g_digest_words_check
        $error("DIGEST_WORDS must be in [1, 4]");
    end
    if (HMAC != 0 && HMAC != 1) begin : g_hmac_check
        $error("HMAC must be 0 or 1");
    end

    // the padded block, W[0..15] as words 0..15: message bytes, 0x80, zeros
    // and the length in bits of the prefix and the message, big-endian
    function automatic logic [511:0] message_block(input logic [64*KEY_WORDS-1:0] message);
        logic [7:0] bytes [64];
        for (int j = 0; j < 64; j++) bytes[j] = 8'h00;
        for (int j = 0; j < KEY_BYTES; j++) bytes[j] = message[8*j +: 8];
        bytes[KEY_BYTES] = 8'h80;
        for (int j = 0; j < 8; j++) bytes[63-j] = 8'((8 * (PREFIX_BYTES + KEY_BYTES)) >> (8 * j));
        for (int t = 0; t < 16; t++) message_block[32*t +: 32] = {bytes[4*t], bytes[4*t+1], bytes[4*t+2], bytes[4*t+3]};
    endfunction

    // the feed-forward: H[i] = state[i] + start[i]
    function automatic logic [255:0] chain(input logic [255:0] state, input logic [255:0] start);
        for (int i = 0; i < 8; i++) chain[32*i +: 32] = state[32*i +: 32] + start[32*i +: 32];
    endfunction

    // digest byte i (H[i/4], most significant byte first) at bits [8*i +: 8]
    function automatic logic [255:0] digest_bytes(input logic [255:0] h);
        for (int i = 0; i < 8; i++) begin
            for (int b = 0; b < 4; b++) digest_bytes[8*(4*i+b) +: 8] = h[32*i+31-8*b -: 8];
        end
    endfunction

    typedef enum logic [1:0] {
        MODE_RUN,     // rows flow
        MODE_DRAIN,   // a torn row: let the rows in flight leave
        MODE_STATUS   // the error is offered until accepted
    } mode_t;

    mode_t mode;

    logic [WA-1:0] word_idx;
    logic [63:0]   held [KEY_WORDS];
    logic [QA:0]   in_flight;

    assign input_ready = (mode == MODE_RUN) && (in_flight < (QA+1)'(QUEUE));
    wire input_fire = input_valid && input_ready;
    wire last_word = word_idx == WA'(KEY_WORDS - 1);
    wire torn = input_fire && input_last && !last_word;
    wire row_fire = input_fire && last_word;

    logic [64*KEY_WORDS-1:0] message;
    always_comb begin
        for (int i = 0; i < KEY_WORDS - 1; i++) message[64*i +: 64] = held[i];
        message[64*(KEY_WORDS-1) +: 64] = input_data;
    end

    always_ff @(posedge clk) begin
        if (input_fire && !last_word) held[word_idx] <= input_data;
    end

    logic         inner_valid;
    logic         inner_last;
    logic [255:0] inner_rounds;

    dau_sha256_compress u_inner (
        .clk(clk),
        .rst(rst),
        .in_valid(row_fire),
        .in_last(input_last),
        .in_state(inner_state),
        .in_block(message_block(message)),
        .out_valid(inner_valid),
        .out_last(inner_last),
        .out_state(inner_rounds)
    );

    wire [255:0] inner_digest = chain(inner_rounds, inner_state);

    logic         push;
    logic         push_last;
    logic [255:0] digest;

    if (HMAC != 0) begin : g_outer
        logic         outer_valid;
        logic         outer_last;
        logic [255:0] outer_rounds;

        // the inner digest is the first eight words of the outer block, then
        // 0x80, zeros and the 96 bytes hashed in bits
        dau_sha256_compress u_outer (
            .clk(clk),
            .rst(rst),
            .in_valid(inner_valid),
            .in_last(inner_last),
            .in_state(outer_state),
            .in_block({32'd768, 192'd0, 32'h8000_0000, inner_digest}),
            .out_valid(outer_valid),
            .out_last(outer_last),
            .out_state(outer_rounds)
        );

        assign push = outer_valid;
        assign push_last = outer_last;
        assign digest = digest_bytes(chain(outer_rounds, outer_state));
    end else begin : g_inner_only
        // only an hmac stage reads the outer state
        wire unused_outer_state = ^outer_state;

        assign push = inner_valid;
        assign push_last = inner_last;
        assign digest = digest_bytes(inner_digest);
    end

    logic [64*DIGEST_WORDS-1:0] queue_row  [QUEUE];
    logic                       queue_last [QUEUE];
    logic [QA-1:0] rd_ptr;
    logic [QA-1:0] wr_ptr;
    logic [QA:0]   queue_count;
    logic [DA-1:0] out_word;

    wire last_out_word = out_word == DA'(DIGEST_WORDS - 1);
    assign output_valid = queue_count != '0;
    assign output_data  = queue_row[rd_ptr][64*out_word +: 64];
    assign output_last  = last_out_word && queue_last[rd_ptr];
    wire output_fire = output_valid && output_ready;
    wire pop = output_fire && last_out_word;

    always_ff @(posedge clk) begin
        if (push) begin
            queue_row[wr_ptr]  <= digest[64*DIGEST_WORDS-1:0];
            queue_last[wr_ptr] <= push_last;
        end
    end

    always_ff @(posedge clk) begin
        if (rst) begin
            mode              <= MODE_RUN;
            word_idx          <= '0;
            in_flight         <= '0;
            rd_ptr            <= '0;
            wr_ptr            <= '0;
            queue_count       <= '0;
            out_word          <= '0;
            status_valid      <= 1'b0;
            status_error      <= 1'b0;
            status_error_code <= 8'd0;
        end else begin
            if (push) wr_ptr <= wr_ptr + 1'b1;
            if (pop) rd_ptr <= rd_ptr + 1'b1;
            queue_count <= queue_count + (QA+1)'(push) - (QA+1)'(pop);
            in_flight <= in_flight + (QA+1)'(row_fire) - (QA+1)'(pop);
            if (output_fire) out_word <= last_out_word ? '0 : out_word + 1'b1;
            if (input_fire) word_idx <= (last_word || torn) ? '0 : word_idx + 1'b1;

            case (mode)
                MODE_RUN: begin
                    if (torn) mode <= MODE_DRAIN;
                end
                MODE_DRAIN: begin
                    if (in_flight == '0) begin
                        status_valid      <= 1'b1;
                        status_error      <= 1'b1;
                        status_error_code <= ERR_STREAM;
                        mode              <= MODE_STATUS;
                    end
                end
                MODE_STATUS: begin
                    if (status_ready) begin
                        status_valid      <= 1'b0;
                        status_error      <= 1'b0;
                        status_error_code <= 8'd0;
                        mode              <= MODE_RUN;
                    end
                end
                default: mode <= MODE_RUN;
            endcase
        end
    end
endmodule

// The 64 rounds of one SHA-256 compression (FIPS 180-4), one round to a
// stage. A block, W[0..15] as words 0..15, and the state it starts from
// enter on in_valid, and the working state after the last round leaves 65
// cycles later, before the feed-forward. The pipeline never stalls and
// takes a block every cycle.
/* verilator lint_off DECLFILENAME */
module dau_sha256_compress (
    input  wire logic         clk,
    input  wire logic         rst,
    input  wire logic         in_valid,
    input  wire logic         in_last,
    input  wire logic [255:0] in_state,
    input  wire logic [511:0] in_block,
    output logic              out_valid,
    output logic              out_last,
    output logic [255:0]      out_state
);
    localparam int ROUNDS = 64;

    typedef logic [31:0] word_t;

    localparam word_t K [ROUNDS] = '{
        32'h428a2f98, 32'h71374491, 32'hb5c0fbcf, 32'he9b5dba5, 32'h3956c25b, 32'h59f111f1, 32'h923f82a4, 32'hab1c5ed5,
        32'hd807aa98, 32'h12835b01, 32'h243185be, 32'h550c7dc3, 32'h72be5d74, 32'h80deb1fe, 32'h9bdc06a7, 32'hc19bf174,
        32'he49b69c1, 32'hefbe4786, 32'h0fc19dc6, 32'h240ca1cc, 32'h2de92c6f, 32'h4a7484aa, 32'h5cb0a9dc, 32'h76f988da,
        32'h983e5152, 32'ha831c66d, 32'hb00327c8, 32'hbf597fc7, 32'hc6e00bf3, 32'hd5a79147, 32'h06ca6351, 32'h14292967,
        32'h27b70a85, 32'h2e1b2138, 32'h4d2c6dfc, 32'h53380d13, 32'h650a7354, 32'h766a0abb, 32'h81c2c92e, 32'h92722c85,
        32'ha2bfe8a1, 32'ha81a664b, 32'hc24b8b70, 32'hc76c51a3, 32'hd192e819, 32'hd6990624, 32'hf40e3585, 32'h106aa070,
        32'h19a4c116, 32'h1e376c08, 32'h2748774c, 32'h34b0bcb5, 32'h391c0cb3, 32'h4ed8aa4a, 32'h5b9cca4f, 32'h682e6ff3,
        32'h748f82ee, 32'h78a5636f, 32'h84c87814, 32'h8cc70208, 32'h90befffa, 32'ha4506ceb, 32'hbef9a3f7, 32'hc67178f2
    };

    function automatic word_t rotr(input word_t x, input int n);
        rotr = (x >> n) | (x << (32 - n));
    endfunction

    // the working variables a..h are words 0..7 of the packed state
    function automatic logic [255:0] round_step(input logic [255:0] s, input word_t k, input word_t w);
        word_t a, b, c, d, e, f, g, h, t1, t2;
        {h, g, f, e, d, c, b, a} = s;
        t1 = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + k + w;
        t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        round_step = {g, f, e, d + t1, c, b, a, t1 + t2};
    endfunction

    // W[r..r+15] as words 0..15, moved on to W[r+1..r+16]
    function automatic logic [511:0] schedule_step(input logic [511:0] w);
        word_t w0, w1, w9, w14;
        w0 = w[0 +: 32];
        w1 = w[32 +: 32];
        w9 = w[288 +: 32];
        w14 = w[448 +: 32];
        schedule_step = {(rotr(w14, 17) ^ rotr(w14, 19) ^ (w14 >> 10)) + w9 + (rotr(w1, 7) ^ rotr(w1, 18) ^ (w1 >> 3)) + w0, w[511:32]};
    endfunction

    // stage 0 holds a block and its starting state; stage r+1 the state
    // after round r
    logic         valid_p [ROUNDS+1];
    logic         last_p  [ROUNDS+1];
    logic [255:0] state_p [ROUNDS+1];
    logic [511:0] sched_p [ROUNDS+1];

    always_ff @(posedge clk) begin
        state_p[0] <= in_state;
        sched_p[0] <= in_block;
        last_p[0] <= in_last;
        for (int r = 0; r < ROUNDS; r++) begin
            state_p[r+1] <= round_step(state_p[r], K[r], sched_p[r][31:0]);
            sched_p[r+1] <= schedule_step(sched_p[r]);
            last_p[r+1] <= last_p[r];
        end
    end

    always_ff @(posedge clk) begin
        if (rst) begin
            for (int r = 0; r <= ROUNDS; r++) valid_p[r] <= 1'b0;
        end else begin
            valid_p[0] <= in_valid;
            for (int r = 0; r < ROUNDS; r++) valid_p[r+1] <= valid_p[r];
        end
    end

    assign out_valid = valid_p[ROUNDS];
    assign out_last  = last_p[ROUNDS];
    assign out_state = state_p[ROUNDS];
endmodule
/* verilator lint_on DECLFILENAME */

`default_nettype wire
