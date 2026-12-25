`default_nettype none

// SHA-256 (FIPS 180-4) of a fixed-width key of 56 to 112 bytes in each row.
// The key is the row's KEY_WORDS 64-bit words, 8*KEY_WORDS bytes, and the row
// out is the leading DIGEST_WORDS words of its digest
// (dau_crypt.sha256:sha256_digest is the golden). One row in is one row out
// and no state is kept across rows, so the core sits anywhere in a lane's
// chain.
//
// Bytes are packed little-endian into the stream words, as for sha256. A key
// of 56 to 112 bytes pads into two 512-bit blocks, so a row costs two
// compressions: the first from the SHA-256 IV over the first block, the
// second from its result over the second block.
//
// Both compressions run in the one 64-round pipeline of dau_sha256_rows
// (dau_sha256_compress), and a row goes through it twice. When a row's first
// compression leaves the pipeline, it goes back in with the second block, and
// a new row waits that cycle. The second block and the row's last flag, then
// the state the second compression started from, travel beside the pipeline
// in a delay line of the same length. Rows come in at most every 7 cycles, so
// a new row waits at most one cycle and with a ready sink the core takes a
// row every max(KEY_WORDS, DIGEST_WORDS) cycles. dau_digest_rows is the
// intake and the row queue.
//
// Silent on success: output_last goes out on the last row's last word. A row
// torn by input_last before its last word is ERR_STREAM, reported once the
// rows already forwarded have left.
module dau_sha256_two_block #(
    parameter int KEY_WORDS = 8,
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
    localparam int KEY_BYTES = 8 * KEY_WORDS;
    // dau_sha256_compress's latency: its 65 stages
    localparam int DELAY = 65;

    // H0..H7 of FIPS 180-4, H0 in the low word
    localparam logic [255:0] IV = {
        32'h5be0cd19, 32'h1f83d9ab, 32'h9b05688c, 32'h510e527f, 32'ha54ff53a, 32'h3c6ef372, 32'hbb67ae85, 32'h6a09e667
    };

    if (KEY_WORDS < 7 || KEY_WORDS > 14) begin : g_key_words_check
        $error("KEY_WORDS must be in [7, 14]: a shorter key pads into one block (use sha256) and a longer one into three");
    end
    if (DIGEST_WORDS < 1 || DIGEST_WORDS > 4) begin : g_digest_words_check
        $error("DIGEST_WORDS must be in [1, 4]");
    end

    // the two padded blocks, each W[0..15] as words 0..15: key bytes, 0x80,
    // zeros and the key's length in bits, big-endian
    function automatic logic [1023:0] padded(input logic [64*KEY_WORDS-1:0] key);
        logic [7:0] bytes [128];
        for (int j = 0; j < 128; j++) bytes[j] = 8'h00;
        for (int j = 0; j < KEY_BYTES; j++) bytes[j] = key[8*j +: 8];
        bytes[KEY_BYTES] = 8'h80;
        for (int j = 0; j < 8; j++) bytes[127-j] = 8'((8 * KEY_BYTES) >> (8 * j));
        for (int t = 0; t < 32; t++) padded[32*t +: 32] = {bytes[4*t], bytes[4*t+1], bytes[4*t+2], bytes[4*t+3]};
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

    logic                       row_valid;
    logic                       row_ready;
    logic [64*KEY_WORDS-1:0]    row_message;
    logic                       row_last;
    logic                       digest_valid;
    logic                       digest_last;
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

    wire [1023:0] blocks = padded(row_message);

    // the pipeline's sideband bit marks a row's first compression
    logic         out_valid;
    logic         out_first;
    logic [255:0] out_rounds;

    // beside each compression: the row's last flag, and the second block
    // (first compression) or the state the compression started from (second)
    logic         delay_last [DELAY];
    logic [511:0] delay_data [DELAY];

    wire          again = out_valid && out_first;
    wire [255:0]  middle = chain(out_rounds, IV);
    wire          take = row_valid && row_ready;

    assign row_ready = !again;

    dau_sha256_compress u_compress (
        .clk(clk),
        .rst(rst),
        .in_valid(again || take),
        .in_last(!again),
        .in_state(again ? middle : IV),
        .in_block(again ? delay_data[DELAY-1] : blocks[511:0]),
        .out_valid(out_valid),
        .out_last(out_first),
        .out_state(out_rounds)
    );

    always_ff @(posedge clk) begin
        delay_last[0] <= again ? delay_last[DELAY-1] : row_last;
        delay_data[0] <= again ? {256'd0, middle} : blocks[1023:512];
        for (int i = 1; i < DELAY; i++) begin
            delay_last[i] <= delay_last[i-1];
            delay_data[i] <= delay_data[i-1];
        end
    end

    assign digest_valid = out_valid && !out_first;
    assign digest_last = delay_last[DELAY-1];
    wire [255:0] full_digest = digest_bytes(chain(out_rounds, delay_data[DELAY-1][255:0]));
    assign digest = full_digest[64*DIGEST_WORDS-1:0];
    // a row keeps only the leading DIGEST_WORDS words
    wire unused_digest = ^full_digest;
endmodule

`default_nettype wire
