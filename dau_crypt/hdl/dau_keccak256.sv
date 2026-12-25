`default_nettype none

// Keccak-256, the hash Ethereum uses, of a fixed-width key in each row. The
// key is the row's KEY_WORDS 64-bit words, 8*KEY_WORDS bytes, and the row out
// is the leading DIGEST_WORDS words of its digest
// (dau_crypt.keccak:keccak256_digest is the golden). One row in is one row
// out and no state is kept across rows, so the core sits anywhere in a lane's
// chain.
//
// Bytes are packed little-endian into the stream words, as for sha256. A key
// is at most 128 bytes, so it pads into one 136-byte block and a row costs one
// Keccak-f[1600] permutation. The 24 rounds run in a ring of 8 round units, 3
// laps to a row, behind a row queue; with a ready sink the core takes a row
// every max(KEY_WORDS, DIGEST_WORDS, 3) cycles. dau_keccak_rows is the row
// stage, with the padding byte 0x01.
//
// Silent on success: output_last goes out on the last row's last word. A row
// torn by input_last before its last word is ERR_STREAM, reported once the
// rows already forwarded have left.
module dau_keccak256 #(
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
    dau_keccak_rows #(
        .KEY_WORDS(KEY_WORDS),
        .DIGEST_WORDS(DIGEST_WORDS),
        .PAD(1)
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
        .status_error_code(status_error_code)
    );
endmodule

`default_nettype wire
