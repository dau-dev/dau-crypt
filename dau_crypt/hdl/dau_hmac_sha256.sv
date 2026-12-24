`default_nettype none

// HMAC-SHA256 (RFC 2104) of a fixed-width message in each row under a key
// fixed for the job. The message is the row's KEY_WORDS 64-bit words,
// 8*KEY_WORDS bytes, and the row out is the leading DIGEST_WORDS words of its
// HMAC (dau_crypt.hmac_sha256:hmac_sha256_digest is the golden). One row in
// is one row out and no state is kept across rows, so the core sits anywhere
// in a lane's chain.
//
// The key reaches the core as two config ports, each a SHA-256 state of
// eight 32-bit words with H[i] at bits [32*i +: 32]: cfg_inner, the state
// after compressing the key's ipad block, and cfg_outer, the state after its
// opad block (dau_crypt.hmac_sha256:hmac_sha256_midstates computes both on
// the host). A row then costs two compressions: the inner one from cfg_inner
// over the padded message, and the outer one from cfg_outer over the padded
// inner digest. The ports are read as each row passes, so they must not
// change while rows are in flight.
//
// Bytes are packed little-endian into the stream words, as for sha256. A
// message is at most 48 bytes, so it pads into one block. Two pipelines of 64
// rounds, one round to a stage, run in series behind a row queue; with a
// ready sink the core takes a row every max(KEY_WORDS, DIGEST_WORDS) cycles.
// dau_sha256_rows is the row stage.
//
// Silent on success: output_last goes out on the last row's last word. A row
// torn by input_last before its last word is ERR_STREAM, reported once the
// rows already forwarded have left.
module dau_hmac_sha256 #(
    parameter int KEY_WORDS = 2,
    parameter int DIGEST_WORDS = 4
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
    input  wire logic [255:0] cfg_inner,
    input  wire logic [255:0] cfg_outer
);
    dau_sha256_rows #(
        .KEY_WORDS(KEY_WORDS),
        .DIGEST_WORDS(DIGEST_WORDS),
        .HMAC(1)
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
        .inner_state(cfg_inner),
        .outer_state(cfg_outer)
    );
endmodule

`default_nettype wire
