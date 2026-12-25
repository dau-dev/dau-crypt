"""The cocotb bench for ``sha256-two-block``: every row against hashlib over
edge and random keys, under backpressure on both sides, batches back to back,
a row arriving as the pipeline takes another row's second block, a torn row
closing out once the rows before it have left, and the declared rate.

The build's shape comes from ``DAU_SHA256_TWO_BLOCK_KEY_WORDS`` and
``DAU_SHA256_TWO_BLOCK_DIGEST_WORDS``, the registry defaults when unset."""

from __future__ import annotations

import os
import random
from collections.abc import Sequence

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ReadOnly, RisingEdge
from dau_core.config import load_config
from dau_core.registry import core
from dau_core.tests.cocotb_benches.rate_probe import assert_sustained_ingest

from dau_crypt.golden.sha256 import pack_keys, sha256_digest, unpack_digests

# the shape's defaults and the rate probe's floor are read from the registry
load_config(["+dau-crypt=cores"])
_PARAMETERS = core("sha256-two-block").parameters
_DEFAULTS = {name: spec.default for name, spec in _PARAMETERS.items()}
KEY_WORDS = int(os.environ.get("DAU_SHA256_TWO_BLOCK_KEY_WORDS", _DEFAULTS["KEY_WORDS"]))
DIGEST_WORDS = int(os.environ.get("DAU_SHA256_TWO_BLOCK_DIGEST_WORDS", _DEFAULTS["DIGEST_WORDS"]))
ERR_STREAM = 2

_RNG = random.Random(0x2B256)


def _key(rng: random.Random = _RNG) -> bytes:
    return rng.randbytes(8 * KEY_WORDS)


_KEYS = [bytes(8 * KEY_WORDS), b"\xff" * 8 * KEY_WORDS, bytes(range(8 * KEY_WORDS))] + [_key() for _ in range(29)]


async def _start(dut) -> None:
    cocotb.start_soon(Clock(dut.clk, 10, unit="ns").start(start_high=False))
    dut.rst.value = 1
    dut.input_valid.value = 0
    dut.input_data.value = 0
    dut.input_last.value = 0
    dut.output_ready.value = 0
    dut.status_ready.value = 0
    await RisingEdge(dut.clk)
    dut.rst.value = 0
    await RisingEdge(dut.clk)


async def _send(dut, words: Sequence[int], *, valid_pattern: Sequence[int] = (1,)) -> None:
    index = 0
    tick = 0
    while index < len(words):
        offer = valid_pattern[tick % len(valid_pattern)] == 1
        tick += 1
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
    """Nothing follows a batch's last row: the downstream core closes it out."""
    dut.output_ready.value = 1
    dut.status_ready.value = 1
    for _ in range(cycles):
        await ReadOnly()
        assert int(dut.output_valid.value) == 0 and int(dut.status_valid.value) == 0, "beat after the batch completed"
        await RisingEdge(dut.clk)


async def _collect(dut, *, ready_pattern: Sequence[int] = (1,)) -> list[int]:
    """Output words up to the one carrying output_last. A stalled beat must
    stay asserted and unchanged until it fires."""
    words: list[int] = []
    held = None
    for index in range(100_000):
        ready = ready_pattern[index % len(ready_pattern)]
        dut.output_ready.value = ready
        await ReadOnly()
        valid = int(dut.output_valid.value) == 1
        beat = (int(dut.output_data.value), int(dut.output_last.value))
        assert int(dut.status_valid.value) == 0, f"unexpected status after {len(words)} words"
        if held is not None:
            assert valid and beat == held, "output beat changed while stalled"
        fired = ready == 1 and valid
        held = None if (fired or not valid) else beat
        await RisingEdge(dut.clk)
        if fired:
            words.append(beat[0])
            if beat[1]:
                assert len(words) % DIGEST_WORDS == 0, "output_last inside a row"
                dut.output_ready.value = 0
                await _quiet(dut)
                return words
    raise AssertionError(f"timed out collecting output ({len(words)} words)")


async def _hash(dut, keys: Sequence[bytes], *, ready_pattern: Sequence[int] = (1,), valid_pattern: Sequence[int] = (1,)) -> None:
    send = cocotb.start_soon(_send(dut, pack_keys(keys, KEY_WORDS), valid_pattern=valid_pattern))
    words = await _collect(dut, ready_pattern=ready_pattern)
    await send
    assert unpack_digests(words, DIGEST_WORDS) == [sha256_digest(key, DIGEST_WORDS) for key in keys]


@cocotb.test()
async def every_row_matches_hashlib(dut):
    await _start(dut)
    await _hash(dut, _KEYS)
    await _hash(dut, _KEYS[:1])


@cocotb.test()
async def backpressure_on_both_sides(dut):
    await _start(dut)
    for ready, valid in (((1, 0, 0, 1, 0), (1,)), ((1,), (1, 0, 1, 1, 0)), ((0, 1), (0, 0, 1)), ((0, 0, 0, 0, 0, 0, 0, 1), (1,))):
        await _hash(dut, _KEYS, ready_pattern=ready, valid_pattern=valid)


@cocotb.test()
async def batches_follow_back_to_back(dut):
    """The next batch's rows enter behind the last row of the one before,
    and each batch ends on its own last row."""
    await _start(dut)
    first, second = _KEYS[:7], _KEYS[7:]
    send = cocotb.start_soon(_send(dut, pack_keys(first, KEY_WORDS)))
    words = await _collect(dut)
    await send
    send = cocotb.start_soon(_send(dut, pack_keys(second, KEY_WORDS)))
    words += await _collect(dut)
    await send
    assert unpack_digests(words, DIGEST_WORDS) == [sha256_digest(key, DIGEST_WORDS) for key in first + second]


@cocotb.test()
async def a_row_waits_while_another_takes_its_second_block(dut):
    """A row whose first compression leaves the pipeline goes back in with its
    second block, and a row arriving that cycle waits. Some gap between two
    rows lines the second up with the first's second block."""
    await _start(dut)
    for gap in range(40, 80):
        keys = [_key(), _key()]
        words = pack_keys(keys, KEY_WORDS)
        send = cocotb.start_soon(_send(dut, words, valid_pattern=(1,) * KEY_WORDS + (0,) * gap + (1,) * KEY_WORDS))
        collected = await _collect(dut)
        await send
        assert unpack_digests(collected, DIGEST_WORDS) == [sha256_digest(key, DIGEST_WORDS) for key in keys], gap


@cocotb.test()
async def a_torn_row_reports_stream_and_recovers(dut):
    await _start(dut)
    if KEY_WORDS == 1:
        dut._log.info("a one-word key cannot be torn")
        return
    rows = _KEYS[:9]
    send = cocotb.start_soon(_send(dut, pack_keys(rows, KEY_WORDS)[:-1]))
    words: list[int] = []
    dut.output_ready.value = 1
    dut.status_ready.value = 1
    for _ in range(10_000):
        await ReadOnly()
        if int(dut.output_valid.value) == 1:
            assert int(dut.output_last.value) == 0, "output_last ahead of an error close-out"
            words.append(int(dut.output_data.value))
        status = int(dut.status_valid.value) == 1
        observed = (int(dut.status_error.value), int(dut.status_error_code.value))
        await RisingEdge(dut.clk)
        if status:
            break
    else:
        raise AssertionError("timed out waiting for the close-out")
    await send
    assert observed == (1, ERR_STREAM), observed
    assert unpack_digests(words, DIGEST_WORDS) == [sha256_digest(key, DIGEST_WORDS) for key in rows[:-1]]
    await _quiet(dut)
    await _hash(dut, rows)


@cocotb.test()
async def constrained_random_batches_match_hashlib(dut):
    await _start(dut)
    rng = random.Random(0xC0FFEE)
    for _ in range(25):
        keys = [_key(rng) for _ in range(rng.randint(1, 12))]
        ready = tuple(rng.choice((0, 1)) for _ in range(rng.randint(1, 5))) + (1,)
        valid = tuple(rng.choice((0, 1)) for _ in range(rng.randint(1, 5))) + (1,)
        await _hash(dut, keys, ready_pattern=ready, valid_pattern=valid)


@cocotb.test()
async def sustained_ingest_meets_registry_floor(dut):
    await _start(dut)
    if (KEY_WORDS, DIGEST_WORDS) != (_DEFAULTS["KEY_WORDS"], _DEFAULTS["DIGEST_WORDS"]):
        dut._log.info("the declared rate is the default shape's")
        return
    words = pack_keys([_key() for _ in range(256)], KEY_WORDS)
    await assert_sustained_ingest(dut, "sha256-two-block", send=lambda: _send(dut, words), input_beats=len(words), beats_per_row=KEY_WORDS)
