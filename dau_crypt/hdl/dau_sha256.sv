`default_nettype none

// SHA-256 (FIPS 180-4) of a fixed-width key in each row. The key is the row's
// KEY_WORDS 64-bit words, 8*KEY_WORDS bytes, and the row out is the leading
// DIGEST_WORDS words of its digest (dau_crypt.sha256:sha256_digest is the
// golden). One row in is one row out and no state is kept across rows, so
// the core sits anywhere in a lane's chain.
//
// Bytes are packed little-endian into the stream words, the way a host
// buffer of fixed-width keys reads as 64-bit words: key byte j is bits
// [8*(j%8) +: 8] of word j/8, and digest byte i goes out the same way. A key
// is at most 48 bytes, so it pads into one 512-bit block and a row costs one
// compression.
//
// A row enters a free-running pipeline of 64 rounds, one round to a stage, as
// its last word is accepted, and its digest leaves through a row queue.
// input_ready counts the rows in flight against the queue, so backpressure
// never stalls the pipeline and never drops a row. With a ready sink the core
// takes a row every max(KEY_WORDS, DIGEST_WORDS) cycles.
//
// Silent on success: output_last goes out on the last row's last word. A row
// torn by input_last before its last word is ERR_STREAM, reported once the
// rows already forwarded have left.
module dau_sha256 #(
    parameter int KEY_WORDS = 2,
    parameter int DIGEST_WORDS = 4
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
    localparam logic [7:0] ERR_STREAM = 8'd2;
    localparam int KEY_BYTES = 8 * KEY_WORDS;
    localparam int ROUNDS = 64;
    // rows in flight: the pipeline's 65 stages at one row a cycle, and the queue's
    localparam int QUEUE = 128;
    localparam int QA = $clog2(QUEUE);
    localparam int WA = (KEY_WORDS > 1) ? $clog2(KEY_WORDS) : 1;
    localparam int DA = (DIGEST_WORDS > 1) ? $clog2(DIGEST_WORDS) : 1;

    if (KEY_WORDS < 1 || KEY_WORDS > 6) begin : g_key_words_check
        $error("KEY_WORDS must be in [1, 6]: a longer key does not pad into one block");
    end
    if (DIGEST_WORDS < 1 || DIGEST_WORDS > 4) begin : g_digest_words_check
        $error("DIGEST_WORDS must be in [1, 4]");
    end

    typedef logic [31:0] word_t;

    localparam word_t IV [8] = '{
        32'h6a09e667, 32'hbb67ae85, 32'h3c6ef372, 32'ha54ff53a, 32'h510e527f, 32'h9b05688c, 32'h1f83d9ab, 32'h5be0cd19
    };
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

    // the padded block, W[0..15] as words 0..15: key bytes, 0x80, zeros and
    // the key's length in bits, big-endian
    function automatic logic [511:0] message_block(input logic [64*KEY_WORDS-1:0] key);
        logic [7:0] bytes [64];
        for (int j = 0; j < 64; j++) bytes[j] = 8'h00;
        for (int j = 0; j < KEY_BYTES; j++) bytes[j] = key[8*j +: 8];
        bytes[KEY_BYTES] = 8'h80;
        for (int j = 0; j < 8; j++) bytes[63-j] = 8'((8 * KEY_BYTES) >> (8 * j));
        for (int t = 0; t < 16; t++) message_block[32*t +: 32] = {bytes[4*t], bytes[4*t+1], bytes[4*t+2], bytes[4*t+3]};
    endfunction

    // H = state + IV, with digest byte i (H[i/4], most significant byte
    // first) at bits [8*i +: 8]
    function automatic logic [255:0] digest_bytes(input logic [255:0] s);
        word_t h;
        for (int i = 0; i < 8; i++) begin
            h = s[32*i +: 32] + IV[i];
            for (int b = 0; b < 4; b++) digest_bytes[8*(4*i+b) +: 8] = h[31-8*b -: 8];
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

    logic [64*KEY_WORDS-1:0] key;
    always_comb begin
        for (int i = 0; i < KEY_WORDS - 1; i++) key[64*i +: 64] = held[i];
        key[64*(KEY_WORDS-1) +: 64] = input_data;
    end

    // stage 0 holds a row's block; stage r+1 its state after round r
    logic         valid_p [ROUNDS+1];
    logic         last_p  [ROUNDS+1];
    logic [255:0] state_p [ROUNDS+1];
    logic [511:0] sched_p [ROUNDS+1];

    always_ff @(posedge clk) begin
        state_p[0] <= {IV[7], IV[6], IV[5], IV[4], IV[3], IV[2], IV[1], IV[0]};
        sched_p[0] <= message_block(key);
        last_p[0] <= input_last;
        for (int r = 0; r < ROUNDS; r++) begin
            state_p[r+1] <= round_step(state_p[r], K[r], sched_p[r][31:0]);
            sched_p[r+1] <= schedule_step(sched_p[r]);
            last_p[r+1] <= last_p[r];
        end
        if (input_fire && !last_word) held[word_idx] <= input_data;
    end

    wire push = valid_p[ROUNDS];
    wire [255:0] digest = digest_bytes(state_p[ROUNDS]);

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
            queue_last[wr_ptr] <= last_p[ROUNDS];
        end
    end

    always_ff @(posedge clk) begin
        if (rst) begin
            mode              <= MODE_RUN;
            word_idx          <= '0;
            in_flight         <= '0;
            for (int r = 0; r <= ROUNDS; r++) valid_p[r] <= 1'b0;
            rd_ptr            <= '0;
            wr_ptr            <= '0;
            queue_count       <= '0;
            out_word          <= '0;
            status_valid      <= 1'b0;
            status_error      <= 1'b0;
            status_error_code <= 8'd0;
        end else begin
            valid_p[0] <= row_fire;
            for (int r = 0; r < ROUNDS; r++) valid_p[r+1] <= valid_p[r];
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

`default_nettype wire
