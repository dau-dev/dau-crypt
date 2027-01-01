"""The cocotb bench for ``popcount-similarity``: every batch's records against
the golden, compared as sets, under Dice and Tanimoto coefficients, random
backpressure on the output and random gaps on the input; tiles of 0, 1, a
non-power-of-two and ROWS rows; batches of a multiple of K queries, a partial
final group and one query; all-zero queries and rows beside unused slots and
rows; pairs exactly on the threshold; batches after one LOAD and a LOAD that
replaces it; each bad image, a torn query and the record limit closing out
with their error; the declared rate and the cycles a batch of queries costs.

The build's shape comes from ``DAU_POPCOUNT_SIMILARITY_K``,
``DAU_POPCOUNT_SIMILARITY_G`` and ``DAU_POPCOUNT_SIMILARITY_ROWS``, the
registry defaults when unset."""

from __future__ import annotations

import os
import random
from collections.abc import Sequence
from typing import NamedTuple

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ReadOnly, RisingEdge
from dau_core.config import load_config
from dau_core.registry import core
from dau_core.tests.cocotb_benches.rate_probe import assert_sustained_ingest

from dau_crypt.golden.popcount_similarity import popcount_similarity_image, popcount_similarity_records, vector_words

# the shape's defaults and the rate probe's floor are read from the registry
load_config(["+dau-crypt=cores"])
_DEFAULTS = {name: spec.default for name, spec in core("popcount-similarity").parameters.items()}
K = int(os.environ.get("DAU_POPCOUNT_SIMILARITY_K", _DEFAULTS["K"]))
G = int(os.environ.get("DAU_POPCOUNT_SIMILARITY_G", _DEFAULTS["G"]))
ROWS = int(os.environ.get("DAU_POPCOUNT_SIMILARITY_ROWS", _DEFAULTS["ROWS"]))
PARAMS = {"K": K, "G": G, "ROWS": ROWS}
ERR_STREAM = 2
ERR_LOAD = 3
ERR_LIMIT = 4
NO_LIMIT = 2**64 - 1

# (acoef, p): Dice >= 1/2 and >= 4/5, Tanimoto >= 7/10 and >= 17/20
DICE_HALF = (4, 1)
DICE_FOUR_FIFTHS = (10, 4)
TANIMOTO_SEVEN_TENTHS = (17, 7)
TANIMOTO_SEVENTEEN_TWENTIETHS = (37, 17)
# a pair passes only when c >= pq + pl, so only two all-zero vectors pass
ZEROS_ONLY = (1, 1)


class Tile(NamedTuple):
    acoef: int
    p: int
    rows: list[int]
    limit: int = NO_LIMIT

    def image(self) -> list[int]:
        return popcount_similarity_image(self.acoef, self.p, self.rows, self.limit)

    def records(self, queries: Sequence[int]) -> tuple[frozenset[int], bool]:
        return popcount_similarity_records(self.acoef, self.p, self.rows, queries, self.limit)


def _vector(rng: random.Random, density: float) -> int:
    return sum(1 << bit for bit in range(1024) if rng.random() < density)


def _rows(rng: random.Random, count: int) -> list[int]:
    return [_vector(rng, rng.choice((0.02, 0.1, 0.3, 0.5))) for _ in range(count)]


def _queries(rng: random.Random, rows: Sequence[int], count: int) -> list[int]:
    """Most queries a tile row with a few bits flipped, so pairs fall on both
    sides of the threshold; the rest random."""
    queries = []
    for _ in range(count):
        if rows and rng.random() < 0.7:
            queries.append(rng.choice(rows) ^ _vector(rng, rng.choice((0.0, 0.005, 0.02, 0.1))))
        else:
            queries.append(_vector(rng, rng.choice((0.02, 0.3))))
    return queries


def _pair(rng: random.Random, pq: int, pl: int, c: int) -> tuple[int, int]:
    """A query and a row with those popcounts and c bits in common."""
    bits = rng.sample(range(1024), pq + pl - c)
    shared, query_only, row_only = bits[:c], bits[c:pq], bits[pq:]
    return sum(1 << b for b in shared + query_only), sum(1 << b for b in shared + row_only)


def _boundary(rng: random.Random, acoef: int, p: int) -> tuple[int, int, int]:
    """Popcounts (pq, pl, c) with acoef * c == p * (pq + pl) exactly."""
    while True:
        c = rng.randint(1, 250)
        pq = rng.randint(c, 3 * c)
        total, remainder = divmod(acoef * c, p)
        pl = total - pq
        if remainder == 0 and pl >= c and pq + pl - c <= 1024:
            return pq, pl, c


async def _start(dut) -> None:
    cocotb.start_soon(Clock(dut.clk, 10, unit="ns").start(start_high=False))
    dut.rst.value = 1
    dut.cfg_load.value = 0
    dut.input_valid.value = 0
    dut.input_data.value = 0
    dut.input_last.value = 0
    dut.output_ready.value = 0
    dut.status_ready.value = 0
    await RisingEdge(dut.clk)
    await RisingEdge(dut.clk)
    dut.rst.value = 0
    await RisingEdge(dut.clk)


async def _send(dut, words: Sequence[int], rng: random.Random | None = None, gaps: float = 0.0) -> None:
    index = 0
    while index < len(words):
        offer = rng is None or rng.random() >= gaps
        dut.input_valid.value = int(offer)
        dut.input_data.value = words[index]
        dut.input_last.value = int(index == len(words) - 1)
        await ReadOnly()
        fired = offer and int(dut.input_ready.value) == 1
        await RisingEdge(dut.clk)
        if fired:
            index += 1
    dut.input_valid.value = 0
    dut.input_last.value = 0


async def _quiet(dut, cycles: int = 8) -> None:
    """No beat follows a batch's close-out."""
    dut.output_ready.value = 1
    dut.status_ready.value = 1
    for _ in range(cycles):
        await ReadOnly()
        assert int(dut.output_valid.value) == 0 and int(dut.status_valid.value) == 0, "beat after the batch closed out"
        await RisingEdge(dut.clk)
    dut.output_ready.value = 0
    dut.status_ready.value = 0


async def _collect(dut, rng: random.Random | None = None, stall: float = 0.0) -> tuple[list[int], tuple[int, int] | None]:
    """Records up to the one with output_last, or up to a close-out status,
    which is returned. A stalled record must stay offered and unchanged
    until it fires, and output_last rides only a batch's last record."""
    records: list[int] = []
    stalled = None
    dut.status_ready.value = 1
    for _ in range(1_000_000):
        ready = int(rng is None or rng.random() >= stall)
        dut.output_ready.value = ready
        await ReadOnly()
        valid = int(dut.output_valid.value) == 1
        beat = (int(dut.output_data.value), int(dut.output_last.value))
        status = int(dut.status_valid.value) == 1
        observed = (int(dut.status_error.value), int(dut.status_error_code.value))
        if stalled is not None:
            assert valid and beat == stalled, "a stalled record changed or was withdrawn"
        assert not (status and valid), "a close-out overtook a record"
        fired = ready == 1 and valid
        stalled = None if (fired or not valid) else beat
        await RisingEdge(dut.clk)
        if fired:
            records.append(beat[0])
            if beat[1]:
                await _quiet(dut)
                return records, None
        if status:
            dut.status_ready.value = 0
            dut.output_ready.value = 0
            assert observed[0] == 1 or not records, "a success close-out after records"
            await _quiet(dut)
            return records, observed
    raise AssertionError(f"timed out collecting records ({len(records)} so far)")


async def _load(dut, tile: Tile, rng: random.Random | None = None, gaps: float = 0.0) -> None:
    """Stream the image and take the clean close-out; no record leaves."""
    status = await _load_words(dut, tile.image(), rng, gaps)
    assert status == (0, 0), status


async def _load_words(dut, words: Sequence[int], rng: random.Random | None = None, gaps: float = 0.0) -> tuple[int, int] | None:
    dut.cfg_load.value = 1
    send = cocotb.start_soon(_send(dut, words, rng, gaps))
    records, status = await _collect(dut)
    await send
    dut.cfg_load.value = 0
    assert records == [], "a load forwarded a record"
    return status


async def _run(
    dut, queries: Sequence[int], rng: random.Random | None = None, gaps: float = 0.0, stall: float = 0.0, words: Sequence[int] | None = None
) -> tuple[list[int], tuple[int, int] | None]:
    send = cocotb.start_soon(_send(dut, vector_words(queries) if words is None else words, rng, gaps))
    records, status = await _collect(dut, rng, stall)
    await send
    return records, status


async def _check(dut, tile: Tile, queries: Sequence[int], rng: random.Random | None = None, gaps: float = 0.0, stall: float = 0.0) -> list[int]:
    """One row batch against the golden: every passing pair once, then
    output_last, or a success close-out when no pair passes; past the limit,
    that many of them and ERR_LIMIT."""
    expected, over = tile.records(queries)
    records, status = await _run(dut, queries, rng, gaps, stall)
    assert len(records) == len(set(records)), "a record was duplicated"
    if over:
        assert status == (1, ERR_LIMIT), status
        assert len(records) == tile.limit and set(records) <= expected
    elif expected:
        assert status is None, status
        assert sorted(records) == sorted(expected), (len(records), len(expected))
    else:
        assert (records, status) == ([], (0, 0)), (records, status)
    return records


@cocotb.test()
async def random_tiles_match_the_golden_under_backpressure(dut):
    await _start(dut)
    rng = random.Random(1)
    for acoef, p in (DICE_HALF, DICE_FOUR_FIFTHS, TANIMOTO_SEVEN_TENTHS, TANIMOTO_SEVENTEEN_TWENTIETHS):
        count = rng.choice([n for n in range(3, ROWS) if n & (n - 1)])
        tile = Tile(acoef, p, _rows(rng, count))
        await _load(dut, tile, rng, 0.3)
        for queries, gaps, stall in ((3 * K, 0.0, 0.0), (2 * K + 3, 0.3, 0.7), (1, 0.5, 0.5)):
            records = await _check(dut, tile, _queries(rng, tile.rows, queries), rng, gaps, stall)
            assert records or queries == 1


@cocotb.test()
async def tiles_of_no_row_one_row_and_rows_rows(dut):
    await _start(dut)
    rng = random.Random(2)
    for count in (0, 1, ROWS):
        tile = Tile(*TANIMOTO_SEVEN_TENTHS, _rows(rng, count))
        await _load(dut, tile)
        await _check(dut, tile, _queries(rng, tile.rows, 2 * K + 1), rng, 0.2, 0.5)


@cocotb.test()
async def all_zero_vectors_beside_unused_slots_and_rows(dut):
    """Every pair of all-zero vectors passes, so a slot or a row past its
    count that compared would emit a record. The zeros of the first tile
    stay in memory past the second tile's count, and the zero queries of
    the first batch stay in the engine's slots past the last group's."""
    await _start(dut)
    rng = random.Random(3)
    zeros = Tile(*ZEROS_ONLY, [0] * ROWS)
    await _load(dut, zeros)
    # every slot passes every row: the hit FIFOs fill under backpressure
    await _check(dut, zeros, [0] * (K + 1), rng, 0.0, 0.8)
    await _check(dut, zeros, [0] * (2 * K), rng)
    tile = Tile(*DICE_HALF, [0, _vector(rng, 0.3), 0, _vector(rng, 0.1), 0])
    await _load(dut, tile)
    queries = [tile.rows[1], 0, tile.rows[3] ^ 1, _vector(rng, 0.3)]
    records = await _check(dut, tile, queries, rng, 0.2, 0.5)
    assert {1 | (0 << 32), 1 | (2 << 32), 1 | (4 << 32)} <= set(records)
    await _check(dut, tile, [0], rng)


@cocotb.test()
async def pairs_on_the_threshold_pass_and_one_bit_more_misses(dut):
    await _start(dut)
    rng = random.Random(4)
    for acoef, p in (DICE_HALF, DICE_FOUR_FIFTHS, TANIMOTO_SEVEN_TENTHS, TANIMOTO_SEVENTEEN_TWENTIETHS):
        rows, queries = [], []
        for _ in range(min(ROWS, 12)):
            query, row = _pair(rng, *_boundary(rng, acoef, p))
            rows.append(row)
            outside = rng.choice([b for b in range(1024) if not (query | row) >> b & 1])
            queries += [query, query | (1 << outside)]
        tile = Tile(acoef, p, rows)
        on = sum(acoef * (q & r).bit_count() == p * (q.bit_count() + r.bit_count()) for q in queries for r in rows)
        assert on >= len(rows)
        await _load(dut, tile)
        records = await _check(dut, tile, queries, rng, 0.2, 0.5)
        for index in range(len(rows)):
            assert (2 * index) | (index << 32) in records and (2 * index + 1) | (index << 32) not in records


@cocotb.test()
async def batches_share_a_load_and_a_reload_replaces_it(dut):
    await _start(dut)
    rng = random.Random(5)
    first = Tile(*DICE_FOUR_FIFTHS, _rows(rng, min(ROWS, 40)))
    second = Tile(*TANIMOTO_SEVEN_TENTHS, _rows(rng, min(ROWS, 23)))
    queries = _queries(rng, first.rows + second.rows, K + 5)
    await _load(dut, first)
    before = await _check(dut, first, queries, rng, 0.3, 0.3)
    await _check(dut, first, queries[: K - 1], rng, 0.3, 0.3)
    await _load(dut, second)
    after = await _check(dut, second, queries, rng, 0.3, 0.3)
    assert sorted(before) != sorted(after)
    await _check(dut, second, queries[::-1], rng)


@cocotb.test()
async def bad_images_report_a_load_error_and_leave_no_row(dut):
    await _start(dut)
    rng = random.Random(6)
    tile = Tile(*DICE_HALF, _rows(rng, 3))
    image = tile.image()
    queries = tile.rows + _queries(rng, tile.rows, 4)
    header = image[:8]
    bad = [
        image[:-1],
        [*image, 0],
        image + image[8:24],
        image[:1],
        header,
        [header[0], 0, *header[2:], 0],
        [header[0], ROWS + 1, *header[2:], *[0] * (16 * (ROWS + 1))],
        [header[0], 1 << 63, *header[2:]],
    ]
    for words in bad:
        await _load(dut, tile)
        status = await _load_words(dut, words, rng, 0.2)
        assert status == (1, ERR_LOAD), status
        # the failed load left no row: no pair passes
        assert await _run(dut, queries) == ([], (0, 0))
    await _load(dut, tile)
    await _check(dut, tile, queries, rng)


@cocotb.test()
async def a_torn_query_reports_stream_and_recovers(dut):
    await _start(dut)
    rng = random.Random(7)
    tile = Tile(*DICE_HALF, _rows(rng, min(ROWS, 30)))
    await _load(dut, tile)
    queries = _queries(rng, tile.rows, 2 * K + 5)
    expected, _ = tile.records(queries)
    for cut in (1, 15, 16 * (K + 2) + 7, 16 * len(queries) - 1):
        records, status = await _run(dut, queries, rng, 0.2, 0.5, words=vector_words(queries)[:cut])
        assert status == (1, ERR_STREAM), (cut, status)
        assert len(records) == len(set(records)) and set(records) <= expected
    await _check(dut, tile, queries, rng, 0.2, 0.5)


@cocotb.test()
async def the_record_limit_stops_the_batch_one_record_past_it(dut):
    await _start(dut)
    rng = random.Random(8)
    rows = _rows(rng, min(ROWS, 20))
    queries = _queries(rng, rows, 2 * K + 3)
    matches = len(Tile(*DICE_HALF, rows).records(queries)[0])
    assert matches > 2
    for limit in (matches, matches - 1, 1, 0):
        tile = Tile(*DICE_HALF, rows, limit)
        await _load(dut, tile)
        # each batch counts its records from zero
        await _check(dut, tile, queries, rng, 0.2, 0.5)
        await _check(dut, tile, queries, rng)


@cocotb.test()
async def sustained_ingest_meets_registry_floor(dut):
    """The core meets the rate the registry declares while the compare of K
    queries fits in the cycles their words take."""
    await _start(dut)
    rng = random.Random(9)
    tile = Tile(*ZEROS_ONLY, _rows(rng, min(ROWS, 8 * K)))
    await _load(dut, tile)
    words = vector_words([_vector(rng, 0.3) | 1 for _ in range(256)])
    await assert_sustained_ingest(dut, "popcount-similarity", send=lambda: _send(dut, words), input_beats=len(words), beats_per_row=16, params=PARAMS)
    assert await _collect(dut) == ([], (0, 0))


async def _batch_cycles(dut, tile: Tile, queries: Sequence[int]) -> int:
    """Cycles from a batch's first accepted word to its close-out, with the
    input always valid and the sink always ready."""
    send = cocotb.start_soon(_send(dut, vector_words(queries)))
    dut.output_ready.value = 1
    dut.status_ready.value = 1
    first = None
    for cycle in range(1_000_000):
        await ReadOnly()
        if first is None and int(dut.input_valid.value) and int(dut.input_ready.value):
            first = cycle
        closed = int(dut.status_valid.value) == 1
        await RisingEdge(dut.clk)
        if closed:
            await send
            assert first is not None
            return cycle - first + 1
    raise AssertionError("the batch never closed out")


@cocotb.test()
async def a_batch_costs_the_slower_of_its_input_and_its_compare(dut):
    """K queries cost max(16 * K, K + count + 4) cycles: the next K arrive
    while the current K are compared."""
    await _start(dut)
    rng = random.Random(10)
    groups = 8
    queries = [_vector(rng, 0.3) | 1 for _ in range(groups * K)]
    for count in sorted({min(ROWS, K), ROWS}):
        tile = Tile(*ZEROS_ONLY, _rows(rng, count))
        await _load(dut, tile)
        cycles = await _batch_cycles(dut, tile, queries)
        per_group = max(16 * K, K + count + 4)
        # the first group's words come before any compare, and the last
        # group's compare and the pipeline after the last word
        bound = 16 * K + groups * per_group + 32
        dut._log.info(
            "CYCLES K=%d G=%d ROWS=%d count=%d queries=%d cycles=%d per_query=%.3f max(16K, K+count)/K=%.3f",
            K, G, ROWS, count, len(queries), cycles, cycles / len(queries), max(16 * K, K + count) / K,
        )  # fmt: skip
        assert cycles <= bound, (count, cycles, bound)
