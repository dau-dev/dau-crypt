`default_nettype none

// The row intake and digest queue of a digest core: each row's KEY_WORDS
// 64-bit words go out to the core's hash as one message, and the leading
// DIGEST_WORDS words of each digest the hash returns leave in row order. One
// row in is one row out and no state is kept across rows.
//
// A row is offered on row_valid/row_message once its last word is accepted,
// and it stays offered until the hash takes it with row_ready, while the
// next row's words come in behind it. The hash returns digests in the order
// it took the rows, on digest_valid, at any pace. input_ready counts the
// rows in flight against the queue, so backpressure never stalls the hash
// and never drops a row.
//
// Bytes are packed little-endian into the stream words: message byte j is
// bits [8*(j%8) +: 8] of word j/8, and digest word i is bits [64*i +: 64] of
// digest.
//
// Silent on success: output_last goes out on the last row's last word. A row
// torn by input_last before its last word is ERR_STREAM, reported once the
// rows already forwarded have left.
module dau_digest_rows #(
    parameter int KEY_WORDS = 2,
    parameter int DIGEST_WORDS = 4
) (
    input  wire logic                        clk,
    input  wire logic                        rst,
    input  wire logic                        input_valid,
    output logic                             input_ready,
    input  wire logic [63:0]                 input_data,
    input  wire logic                        input_last,
    output logic                             output_valid,
    input  wire logic                        output_ready,
    output logic [63:0]                      output_data,
    output logic                             output_last,
    output logic                             status_valid,
    input  wire logic                        status_ready,
    output logic                             status_error,
    output logic [7:0]                       status_error_code,
    output logic                             row_valid,
    input  wire logic                        row_ready,
    output logic [64*KEY_WORDS-1:0]          row_message,
    output logic                             row_last,
    input  wire logic                        digest_valid,
    input  wire logic                        digest_last,
    input  wire logic [64*DIGEST_WORDS-1:0]  digest
);
    localparam logic [7:0] ERR_STREAM = 8'd2;
    // rows in flight: a hash holding more rows than this at its full rate
    // (its cycles inside over its cycles per row) is slowed by the queue.
    // keccak-rows holds about 30 cycles' worth at a row every 3 cycles, and
    // sha256-two-block about 130 cycles' worth at a row every 7 or more.
    localparam int QUEUE = 32;
    localparam int QA = $clog2(QUEUE);
    localparam int WA = (KEY_WORDS > 1) ? $clog2(KEY_WORDS) : 1;
    localparam int DA = (DIGEST_WORDS > 1) ? $clog2(DIGEST_WORDS) : 1;

    if (KEY_WORDS < 1) begin : g_key_words_check
        $error("KEY_WORDS must be at least 1");
    end
    if (DIGEST_WORDS < 1) begin : g_digest_words_check
        $error("DIGEST_WORDS must be at least 1");
    end

    typedef enum logic [1:0] {
        MODE_RUN,     // rows flow
        MODE_DRAIN,   // a torn row: let the rows in flight leave
        MODE_STATUS   // the error is offered until accepted
    } mode_t;

    mode_t mode;

    logic [WA-1:0] word_idx;
    logic [63:0]   held [KEY_WORDS];
    logic [QA:0]   in_flight;

    wire last_word = word_idx == WA'(KEY_WORDS - 1);
    // a last word is taken only when the offered row leaves this cycle or
    // none is offered
    assign input_ready = (mode == MODE_RUN) && (in_flight < (QA+1)'(QUEUE)) && (!last_word || !row_valid || row_ready);
    wire input_fire = input_valid && input_ready;
    wire torn = input_fire && input_last && !last_word;
    wire row_fire = input_fire && last_word;

    always_ff @(posedge clk) begin
        if (input_fire && !last_word) held[word_idx] <= input_data;
        if (row_fire) begin
            for (int i = 0; i < KEY_WORDS - 1; i++) row_message[64*i +: 64] <= held[i];
            row_message[64*(KEY_WORDS-1) +: 64] <= input_data;
            row_last <= input_last;
        end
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
        if (digest_valid) begin
            queue_row[wr_ptr]  <= digest;
            queue_last[wr_ptr] <= digest_last;
        end
    end

    always_ff @(posedge clk) begin
        if (rst) begin
            mode              <= MODE_RUN;
            word_idx          <= '0;
            in_flight         <= '0;
            row_valid         <= 1'b0;
            rd_ptr            <= '0;
            wr_ptr            <= '0;
            queue_count       <= '0;
            out_word          <= '0;
            status_valid      <= 1'b0;
            status_error      <= 1'b0;
            status_error_code <= 8'd0;
        end else begin
            if (row_fire) row_valid <= 1'b1;
            else if (row_ready) row_valid <= 1'b0;
            if (digest_valid) wr_ptr <= wr_ptr + 1'b1;
            if (pop) rd_ptr <= rd_ptr + 1'b1;
            queue_count <= queue_count + (QA+1)'(digest_valid) - (QA+1)'(pop);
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
