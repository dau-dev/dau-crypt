`default_nettype none

// Threshold similarity of 1,024-bit bit vectors, such as the Bloom filters of
// record linkage or molecular fingerprints, against a tile of library vectors
// in on-chip memory (dau_crypt.golden.popcount_similarity:popcount_similarity_records
// is the golden). With c = popcount(q & l), pq = popcount(q) and
// pl = popcount(l), query q and tile row l pass when
// ACOEF * c >= P * (pq + pl). Dice >= P/D is ACOEF = 2D and Tanimoto >= P/D
// is ACOEF = P + D. The arithmetic is integer and has no division. Two
// all-zero vectors pass, so unused query slots and tile rows are masked by
// count. A vector is 16 64-bit words, word 0 = bits 63..0.
//
// MEMORY-BACKED: a LOAD batch (cfg_load = 1) writes the tile. The image is an
// 8-word header, then count rows of 16 words. Header word 0 is ACOEF in bits
// 7..0 and P in bits 15..8, word 1 is count (0 to ROWS), word 2 is limit, and
// words 3 to 7 are reserved as zero. An image of any length other than
// 8 + 16 * count words, or with count above ROWS, is ERR_LOAD and leaves no
// tile row loaded. A good load closes out clean, and its tile and settings
// serve every row batch until the next LOAD.
//
// A row batch (cfg_load = 0) is query vectors, numbered from 0 in the order
// they arrive. The core gathers K queries in one half of a double buffer
// while the K before them are compared, shifts them into the engine, and
// replays tile rows 0 to count-1 past all K at one row a cycle. Each passing
// pair is one 64-bit record out, the query index in bits 31..0 and the tile
// row in bits 63..32, in no set order. The final group may have fewer than K
// queries; its unused slots emit no record. A group's compare costs
// K + count + 4 cycles against 16 * K cycles of input, so the input takes a
// word every cycle while count <= 15 * K - 4.
//
// Silent on success: output_last rides the batch's last record, which is
// held back until the batch's compares end, and a batch with no passing pair
// closes out with a success status instead. Errors close the batch out once
// the records already forwarded have left. A query torn by input_last is
// ERR_STREAM. A passing pair beyond the image's limit is ERR_LIMIT: the first
// limit records are forwarded, and the rest of the batch is consumed and
// dropped. A limit of 0 allows no record. A batch is accepted only once the
// one before it has closed out.
module dau_popcount_similarity #(
    parameter int K = 32,     // comparisons per cycle, the queries compared together
    parameter int G = 16,     // engines per hit group
    parameter int ROWS = 256  // tile memory depth
) (
    input  wire logic        clk,
    input  wire logic        rst,
    input  wire logic        cfg_load,       // 1 = this batch is a LOAD image, 0 = queries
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
    localparam logic [7:0] ERR_LOAD   = 8'd3;
    localparam logic [7:0] ERR_LIMIT  = 8'd4;
    localparam int RW = $clog2(ROWS);  // tile row bits
    localparam int SW = $clog2(K);     // query slot bits
    localparam int IDXW = 32 + RW;     // a compared row's {group's first query, tile row}

    if (G < 2 || (G & (G - 1)) != 0) begin : g_group
        $error("dau_popcount_similarity needs G a power of two, at least 2");
    end
    if (K < G || K % G != 0) begin : g_slots
        $error("dau_popcount_similarity needs K a multiple of G");
    end
    if (ROWS < 2 || (ROWS & (ROWS - 1)) != 0) begin : g_rows
        $error("dau_popcount_similarity needs ROWS a power of two, at least 2");
    end

    typedef enum logic [2:0] {
        S_IDLE,     // between batches: the next word opens one
        S_ROWS,     // a row batch's queries arrive
        S_FINISH,   // the batch's input is in: its compares and records finish
        S_LOAD,     // image words arrive
        S_DISCARD,  // a bad image: consume it to input_last
        S_STATUS    // a close-out is offered until accepted
    } state_t;

    // the compare feeder: shift a group's queries in, wait for them to
    // settle in the engine, replay the tile rows
    typedef enum logic [1:0] {
        C_IDLE,
        C_SHIFT,
        C_GAP,
        C_REPLAY
    } cstate_t;

    state_t      state;
    logic [7:0]  pending_code;
    logic        failed;  // the batch has an error: compares stop and records drop

    // the loaded tile's settings; count is 0 until a LOAD succeeds
    logic [7:0]  acoef;
    logic [7:0]  pcoef;
    logic [RW:0] count;
    logic [63:0] limit;

    // the LOAD path
    logic [3:0]  ld_header;  // header words taken, up to 8
    logic [RW:0] ld_count;
    logic [RW:0] ld_row;
    logic [3:0]  ld_word;

    // the query writer: half wh, slot wslot, word wword
    logic          wh;
    logic [SW-1:0] wslot;
    logic [3:0]    wword;
    logic [1:0]    full;      // a half has a group waiting for the compare
    logic [SW:0]   fill [2];  // the queries in each half's group

    // the feeder
    cstate_t       cstate;
    logic          rh;
    logic [SW-1:0] rslot;
    logic [SW:0]   slots;  // the queries of the group being compared
    logic [31:0]   base;   // its first query's index
    logic [RW-1:0] row;
    logic [1:0]    gap;

    // reads in flight through the two memory read stages
    logic [1:0]      qv_p;
    logic [1:0]      lv_p;
    logic [IDXW-1:0] li_p [2];
    logic [SW:0]     ls_p [2];

    // the newest record, held back until a newer one or the batch's end
    logic        held_valid;
    logic [63:0] held;
    logic [63:0] passed;  // records taken this batch

    logic            eng_o_valid;
    logic            eng_o_ready;
    logic [SW-1:0]   eng_o_slot;
    logic [IDXW-1:0] eng_o_index;
    logic            eng_busy;
    logic            l_room;
    logic [1023:0]   q_rd;
    logic [1023:0]   l_rd;

    always_comb begin
        unique case (state)
            S_IDLE, S_LOAD, S_DISCARD: input_ready = 1'b1;
            S_ROWS:                    input_ready = failed || !full[wh];
            default:                   input_ready = 1'b0;
        endcase
    end

    wire input_fire = input_valid && input_ready;
    wire load_fire = input_fire && (state == S_LOAD || (state == S_IDLE && cfg_load));
    wire row_fire = input_fire && !failed && (state == S_ROWS || (state == S_IDLE && !cfg_load));
    wire torn = row_fire && input_last && wword != 4'd15;
    wire group_end = row_fire && wword == 4'd15 && (wslot == SW'(K - 1) || input_last);

    wire in_header = ld_header != 4'd8;
    wire count_bad = ld_header == 4'd1 && ((|input_data[63:RW+1]) || input_data[RW:0] > (RW+1)'(ROWS));
    // the image's last word: header word 7 of an empty tile, or row count-1's word 15
    wire ld_end = in_header ? (ld_header == 4'd7 && ld_count == '0) : (ld_word == 4'd15 && ld_row == ld_count - 1'b1);
    wire tile_we = load_fire && !in_header;

    wire shift_go = cstate == C_SHIFT;
    wire replay_go = cstate == C_REPLAY && l_room;
    wire cmp_done = cstate == C_IDLE && full == 2'b00 && qv_p == 2'b00 && lv_p == 2'b00 && !eng_busy;

    wire over = eng_o_valid && !failed && passed == limit;
    assign output_last  = state == S_FINISH && cmp_done && !failed;
    assign output_valid = held_valid && (eng_o_valid || failed || output_last);
    assign output_data  = held;
    wire output_fire = output_valid && output_ready;
    assign eng_o_ready = failed || !held_valid || output_fire;
    wire take = eng_o_valid && eng_o_ready && !failed && !over;

    // the query double buffer, 16 banks of 64-bit words at {half, slot}
    for (genvar b = 0; b < 16; b++) begin : g_query
        logic [63:0] mem [1 << (SW + 1)];
        logic [63:0] rd;
        always_ff @(posedge clk) begin
            if (row_fire && wword == 4'(b)) mem[{wh, wslot}] <= input_data;
            rd <= mem[{rh, rslot}];
            q_rd[b*64 +: 64] <= rd;
        end
    end

    // the tile, 16 banks of 64-bit words at the row, written by a LOAD only
    for (genvar b = 0; b < 16; b++) begin : g_tile
        logic [63:0] mem [ROWS];
        logic [63:0] rd;
        always_ff @(posedge clk) begin
            if (tile_we && ld_word == 4'(b)) mem[ld_row[RW-1:0]] <= input_data;
            rd <= mem[row];
            l_rd[b*64 +: 64] <= rd;
        end
    end

    always_ff @(posedge clk) begin
        li_p[0] <= {base, row};
        li_p[1] <= li_p[0];
        ls_p[0] <= slots;
        ls_p[1] <= ls_p[0];
        if (take) held <= {32'(eng_o_index[RW-1:0]), eng_o_index[IDXW-1 -: 32] + 32'(eng_o_slot)};
    end

    dau_popcount_similarity_engine #(
        .K(K),
        .G(G),
        .ROWS(ROWS)
    ) u_engine (
        .clk(clk),
        .rst(rst),
        .cfg_acoef(acoef),
        .cfg_p(pcoef),
        .q_valid(qv_p[1]),
        .q_data(q_rd),
        .l_valid(lv_p[1]),
        .l_room(l_room),
        .l_data(l_rd),
        .l_index(li_p[1]),
        .l_slots(ls_p[1]),
        .o_valid(eng_o_valid),
        .o_ready(eng_o_ready),
        .o_slot(eng_o_slot),
        .o_index(eng_o_index),
        .busy(eng_busy)
    );

    always_ff @(posedge clk) begin
        if (rst) begin
            state             <= S_IDLE;
            acoef             <= 8'd0;
            pcoef             <= 8'd0;
            count             <= '0;
            limit             <= 64'd0;
            ld_count          <= '0;
            cstate            <= C_IDLE;
            slots             <= '0;
            rslot             <= '0;
            row               <= '0;
            gap               <= 2'd0;
            for (int h = 0; h < 2; h++) fill[h] <= '0;
            qv_p              <= 2'b00;
            lv_p              <= 2'b00;
            held_valid        <= 1'b0;
            status_valid      <= 1'b0;
            status_error      <= 1'b0;
            status_error_code <= 8'd0;
            close_batch();
        end else begin
            qv_p <= {qv_p[0], shift_go};
            lv_p <= {lv_p[0], replay_go};

            if (take) begin
                held_valid <= 1'b1;
                passed <= passed + 64'd1;
            end else if (output_fire) begin
                held_valid <= 1'b0;
            end
            if (over) begin
                failed <= 1'b1;
                pending_code <= ERR_LIMIT;
            end

            if (row_fire) begin
                wword <= wword + 4'd1;
                if (wword == 4'd15) wslot <= (wslot == SW'(K - 1)) ? '0 : wslot + 1'b1;
                if (group_end) begin
                    full[wh] <= 1'b1;
                    fill[wh] <= (SW+1)'(wslot) + 1'b1;
                    wh <= !wh;
                end
            end

            unique case (cstate)
                C_IDLE: begin
                    if (full[rh] && !failed) begin
                        slots  <= fill[rh];
                        rslot  <= SW'(fill[rh] - 1'b1);
                        cstate <= C_SHIFT;
                    end
                end
                C_SHIFT: begin
                    // the last query presented ends in slot 0
                    if (rslot == '0) begin
                        full[rh] <= 1'b0;
                        rh       <= !rh;
                        gap      <= 2'd3;
                        cstate   <= C_GAP;
                    end else begin
                        rslot <= rslot - 1'b1;
                    end
                end
                C_GAP: begin
                    // the first row must meet the queries settled in the chain
                    gap <= gap - 1'b1;
                    if (gap == 2'd1) begin
                        row <= '0;
                        if (count == '0) begin
                            base   <= base + 32'(K);
                            cstate <= C_IDLE;
                        end else begin
                            cstate <= C_REPLAY;
                        end
                    end
                end
                C_REPLAY: begin
                    if (l_room) begin
                        if ((RW+1)'(row) == count - 1'b1) begin
                            base   <= base + 32'(K);
                            cstate <= C_IDLE;
                        end else begin
                            row <= row + 1'b1;
                        end
                    end
                end
                default: cstate <= C_IDLE;
            endcase
            if (failed) begin
                full   <= 2'b00;
                cstate <= C_IDLE;
            end

            if (load_fire) begin
                if (in_header) begin
                    ld_header <= ld_header + 4'd1;
                    case (ld_header)
                        4'd0: begin
                            acoef <= input_data[7:0];
                            pcoef <= input_data[15:8];
                            count <= '0;
                        end
                        4'd1: ld_count <= input_data[RW:0];
                        4'd2: limit <= input_data;
                        default: ;
                    endcase
                end else begin
                    ld_word <= ld_word + 4'd1;
                    if (ld_word == 4'd15) ld_row <= ld_row + 1'b1;
                end
            end

            unique case (state)
                S_IDLE, S_ROWS: begin
                    if (load_fire) begin
                        state <= S_LOAD;
                    end
                    if (row_fire) begin
                        state <= input_last ? S_FINISH : S_ROWS;
                    end else if (state == S_ROWS && input_fire && input_last) begin
                        state <= S_FINISH;  // the rest of a failed batch, consumed
                    end
                    if (torn) begin
                        failed       <= 1'b1;
                        pending_code <= ERR_STREAM;
                    end
                end
                S_LOAD: ;
                S_FINISH: begin
                    if (cmp_done && !held_valid) raise(failed ? pending_code : 8'd0);
                    if (output_fire && output_last) begin
                        close_batch();
                        state <= S_IDLE;
                    end
                end
                S_DISCARD: begin
                    if (input_fire && input_last) raise(ERR_LOAD);
                end
                S_STATUS: begin
                    if (status_ready) begin
                        status_valid      <= 1'b0;
                        status_error      <= 1'b0;
                        status_error_code <= 8'd0;
                        state             <= S_IDLE;
                    end
                end
                default: state <= S_IDLE;
            endcase

            // a LOAD word's outcome: the image is short, long, or done
            if (load_fire) begin
                if (count_bad) begin
                    if (input_last) raise(ERR_LOAD);
                    else state <= S_DISCARD;
                end else if (input_last) begin
                    if (ld_end) count <= ld_count;
                    raise(ld_end ? 8'd0 : ERR_LOAD);
                end else if (ld_end) begin
                    state <= S_DISCARD;
                end
            end
        end
    end

    task automatic close_batch;
        begin
            failed       <= 1'b0;
            pending_code <= 8'd0;
            passed       <= 64'd0;
            wh           <= 1'b0;
            wslot        <= '0;
            wword        <= 4'd0;
            full         <= 2'b00;
            rh           <= 1'b0;
            base         <= 32'd0;
            ld_header    <= 4'd0;
            ld_row       <= '0;
            ld_word      <= 4'd0;
        end
    endtask

    task automatic raise(input logic [7:0] code);
        begin
            status_valid      <= 1'b1;
            status_error      <= code != 8'd0;
            status_error_code <= code;
            state             <= S_STATUS;
            close_batch();
        end
    endtask
endmodule

// The compare engine: K query vectors in a shift chain of registers, each
// compared every cycle with the tile row entering the engine. The product
// ACOEF * c is taken in a DSP; P * pq is computed once per query as it shifts
// in and P * pl once per row, so the one multiply per pair is that product.
//
// q_valid beats shift the chain: after n beats the first is in slot n-1 and
// the last in slot 0. A row presented at cycle t must follow the last query
// beat by at least 4 cycles, and a query beat must follow the last row of the
// group before it by at least 1. Rows presented with l_valid are all taken;
// l_room falls while a hit FIFO is near full, and the FIFOs keep headroom for
// the rows already in the memory read stages in front of the engine. Slots
// l_slots and above of a row are masked, so stale queries emit no hit.
//
// Passing pairs leave as (slot, index) through a valid/ready port. Engines
// are grouped G at a time; each group pushes its G-bit hit mask with the row
// index into a small FIFO, and one serializer drains the FIFOs.
/* verilator lint_off DECLFILENAME */
module dau_popcount_similarity_engine #(
    parameter int K = 32,
    parameter int G = 16,
    parameter int ROWS = 256
) (
    input  wire logic                  clk,
    input  wire logic                  rst,
    input  wire logic [7:0]            cfg_acoef,
    input  wire logic [7:0]            cfg_p,
    input  wire logic                  q_valid,
    input  wire logic [1023:0]         q_data,
    input  wire logic                  l_valid,
    output logic                       l_room,
    input  wire logic [1023:0]         l_data,
    input  wire logic [31+$clog2(ROWS):0] l_index,
    input  wire logic [$clog2(K):0]    l_slots,
    output logic                       o_valid,
    input  wire logic                  o_ready,
    output logic [$clog2(K)-1:0]       o_slot,
    output logic [31+$clog2(ROWS):0]   o_index,
    output logic                       busy
);
    localparam int IDXW = 32 + $clog2(ROWS);
    localparam int SW = $clog2(K);
    localparam int NG = K / G;
    localparam int BW = $clog2(G);
    localparam int PC_LAT = 4;          // popcount pipeline depth
    localparam int LAT = PC_LAT + 3;    // input register, broadcast, popcount, multiply, compare
    localparam int GW = (NG > 1) ? $clog2(NG) : 1;
    localparam int FIFO_DEPTH = 32;
    localparam int AW = $clog2(FIFO_DEPTH);
    // rows in flight once l_room falls: its register, two memory read
    // stages, the input register and the pipeline, with margin
    localparam int AFULL = FIFO_DEPTH - LAT - 6;

    // query load path: popcount, P * pq, then into the chain
    logic [1023:0] qd [PC_LAT];
    logic          qv [PC_LAT-1];
    logic [10:0]   q_pop;
    // one shift enable per 64 bits of each slot, so each enable drives the
    // part of the slot that feeds one part of its popcount tree
    (* keep = "true" *) logic [16:0] q_shift [K];
    (* keep = "true" *) logic [NG-1:0] q_shift_grp;   // one per group, feeding that group's enables
    logic [1023:0] q_in;
    logic [18:0]   ppa_in;

    dau_popcount_similarity_and1024 u_qpop (.clk(clk), .a(q_data), .b({1024{1'b1}}), .count(q_pop));

    always_ff @(posedge clk) begin
        qd[0] <= q_data;
        qv[0] <= q_valid & ~rst;
        for (int s = 1; s < PC_LAT; s++) qd[s] <= qd[s-1];
        for (int s = 1; s < PC_LAT - 1; s++) qv[s] <= qv[s-1] & ~rst;
        q_in    <= qd[PC_LAT-1];
        q_shift_grp <= {NG{qv[PC_LAT-2] & ~rst}};
        for (int k = 0; k < K; k++) q_shift[k] <= {17{q_shift_grp[k / G] & ~rst}};
        ppa_in  <= 19'(cfg_p) * 19'(q_pop);
    end

    logic [1023:0] q_reg   [K];
    logic [18:0]   ppa_reg [K];
    always_ff @(posedge clk) begin
        for (int c = 0; c < 16; c++) if (q_shift[0][c]) q_reg[0][c*64 +: 64] <= q_in[c*64 +: 64];
        if (q_shift[0][16]) ppa_reg[0] <= ppa_in;
        for (int k = 1; k < K; k++) begin
            for (int c = 0; c < 16; c++) if (q_shift[k][c]) q_reg[k][c*64 +: 64] <= q_reg[k-1][c*64 +: 64];
            if (q_shift[k][16]) ppa_reg[k] <= ppa_reg[k-1];
        end
    end

    // row input register and per-group broadcast copies
    logic            any_full;
    logic [1023:0]   l_r;
    logic            lv_r;
    logic [IDXW-1:0] li_r;
    logic [SW:0]     ls_r;
    assign l_room = ~any_full;

    always_ff @(posedge clk) begin
        l_r  <= l_data;
        lv_r <= l_valid & ~rst;
        li_r <= l_index;
        ls_r <= l_slots;
    end

    (* keep = "true" *) logic [1023:0] l_grp [NG];
    always_ff @(posedge clk) for (int g = 0; g < NG; g++) l_grp[g] <= l_r;

    // row popcount, P * pl, and the slot mask, aligned to the compare
    logic [10:0]     l_pop;
    logic [19:0]     ppb;
    logic [IDXW-1:0] li_d [LAT];
    logic            lv_d [LAT];
    logic [K-1:0]    allow_d [LAT];
    logic [K-1:0]    allow_now;

    dau_popcount_similarity_and1024 u_lpop (.clk(clk), .a(l_r), .b({1024{1'b1}}), .count(l_pop));

    always_comb begin
        for (int k = 0; k < K; k++) allow_now[k] = (SW+1)'(k) < ls_r;
    end

    always_ff @(posedge clk) begin
        li_d[0]    <= li_r;
        lv_d[0]    <= lv_r & ~rst;
        allow_d[0] <= allow_now;
        for (int s = 1; s < LAT; s++) begin
            li_d[s]    <= li_d[s-1];
            lv_d[s]    <= lv_d[s-1] & ~rst;
            allow_d[s] <= allow_d[s-1];
        end
        ppb <= 20'(cfg_p) * 20'(l_pop);   // ready at broadcast + PC_LAT + 1
    end

    // engines
    logic [K-1:0] hit;
    for (genvar k = 0; k < K; k++) begin : g_eng
        localparam int GI = k / G;
        logic [10:0] c;
        dau_popcount_similarity_and1024 u_pc (.clk(clk), .a(q_reg[k]), .b(l_grp[GI]), .count(c));
        (* use_dsp = "yes" *) logic [19:0] lhs;
        logic [19:0] rhs;
        always_ff @(posedge clk) begin
            lhs    <= 20'(cfg_acoef) * 20'(c);
            rhs    <= ppb + 20'(ppa_reg[k]);
            hit[k] <= lhs >= rhs;
        end
    end

    // per-group FIFOs of (index, mask)
    logic [NG-1:0]   g_full, g_empty, g_pop;
    logic [G-1:0]    g_mask [NG];
    logic [IDXW-1:0] g_idx  [NG];

    for (genvar g = 0; g < NG; g++) begin : g_fifo
        logic [G-1:0]    mem_m [FIFO_DEPTH];
        logic [IDXW-1:0] mem_i [FIFO_DEPTH];
        logic [AW:0]     wp, rp;
        logic [G-1:0]    m;
        assign m = hit[g*G +: G] & allow_d[LAT-1][g*G +: G];
        wire push = lv_d[LAT-1] & (|m);
        always_ff @(posedge clk) begin
            if (rst) begin
                wp <= '0;
                rp <= '0;
            end else begin
                if (push) begin
                    mem_m[wp[AW-1:0]] <= m;
                    mem_i[wp[AW-1:0]] <= li_d[LAT-1];
                    wp <= wp + 1'b1;
                end
                if (g_pop[g]) rp <= rp + 1'b1;
            end
        end
        assign g_empty[g] = (wp == rp);
        assign g_full[g]  = (wp - rp) >= (AW+1)'(AFULL);
        assign g_mask[g]  = mem_m[rp[AW-1:0]];
        assign g_idx[g]   = mem_i[rp[AW-1:0]];
    end

    always_ff @(posedge clk) any_full <= |g_full;

    // serializer: take the first non-empty group, emit its mask bit by bit
    logic [G-1:0]    cur_mask;
    logic [GW-1:0]   cur_grp;
    logic [IDXW-1:0] cur_idx;
    logic [GW-1:0]   pick;
    logic            pick_ok;
    logic [BW-1:0]   bit_sel;

    always_comb begin
        pick = '0;
        pick_ok = 1'b0;
        for (int g = NG - 1; g >= 0; g--) if (!g_empty[g]) begin
            pick = GW'(g);
            pick_ok = 1'b1;
        end
        bit_sel = '0;
        for (int b = G - 1; b >= 0; b--) if (cur_mask[b]) bit_sel = BW'(b);
    end

    wire load_next = pick_ok & ((cur_mask == '0) | (o_ready & ((cur_mask & (cur_mask - 1'b1)) == '0)));
    always_comb begin
        g_pop = '0;
        if (load_next) g_pop[pick] = 1'b1;
    end

    always_ff @(posedge clk) begin
        if (rst) begin
            cur_mask <= '0;
        end else if (load_next) begin
            cur_mask <= g_mask[pick];
            cur_grp  <= pick;
            cur_idx  <= g_idx[pick];
        end else if (o_valid & o_ready) begin
            cur_mask <= cur_mask & (cur_mask - 1'b1);
        end
    end

    assign o_valid = |cur_mask;
    assign o_index = cur_idx;
    // with one group, cur_grp is a constant 0 bit and the cast drops it
    assign o_slot = SW'({cur_grp, bit_sel});

    always_comb begin
        busy = lv_r || (g_empty != '1) || (cur_mask != '0);
        for (int s = 0; s < LAT; s++) busy = busy || lv_d[s];
    end
endmodule

// popcount(a & b) of 1,024 bits in 4 registered stages: 12-bit groups (86),
// sums of 4 (22), sums of 4 (6), the final sum.
module dau_popcount_similarity_and1024 (
    input  wire logic          clk,
    input  wire logic [1023:0] a,
    input  wire logic [1023:0] b,
    output logic [10:0]        count
);
    localparam int N1 = 86;   // ceil(1024 / 12)
    localparam int N2 = 22;   // ceil(86 / 4)
    localparam int N3 = 6;    // ceil(22 / 4)
    logic [1031:0] x;
    assign x = {8'b0, a & b};

    logic [3:0] s1 [N1];
    logic [5:0] s2 [N2];
    logic [7:0] s3 [N3];

    always_ff @(posedge clk) begin
        for (int i = 0; i < N1; i++) begin
            logic [3:0] t;
            t = '0;
            for (int j = 0; j < 12; j++) t = t + 4'(x[i*12 + j]);
            s1[i] <= t;
        end
        for (int i = 0; i < N2; i++) begin
            logic [5:0] t;
            t = '0;
            for (int j = 0; j < 4; j++) if (i*4 + j < N1) t = t + 6'(s1[i*4 + j]);
            s2[i] <= t;
        end
        for (int i = 0; i < N3; i++) begin
            logic [7:0] t;
            t = '0;
            for (int j = 0; j < 4; j++) if (i*4 + j < N2) t = t + 8'(s2[i*4 + j]);
            s3[i] <= t;
        end
        begin
            logic [10:0] t;
            t = '0;
            for (int i = 0; i < N3; i++) t = t + 11'(s3[i]);
            count <= t;
        end
    end
endmodule
/* verilator lint_on DECLFILENAME */

`default_nettype wire
