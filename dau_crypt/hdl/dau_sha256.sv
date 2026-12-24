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
// takes a row every max(KEY_WORDS, DIGEST_WORDS) cycles. dau_sha256_rows is
// the row stage, started from the SHA-256 IV.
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
    // H0..H7 of FIPS 180-4, H0 in the low word
    localparam logic [255:0] IV = {
        32'h5be0cd19, 32'h1f83d9ab, 32'h9b05688c, 32'h510e527f, 32'ha54ff53a, 32'h3c6ef372, 32'hbb67ae85, 32'h6a09e667
    };

    dau_sha256_rows #(
        .KEY_WORDS(KEY_WORDS),
        .DIGEST_WORDS(DIGEST_WORDS),
        .HMAC(0)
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
        .inner_state(IV),
        .outer_state('0)
    );
endmodule

`default_nettype wire
