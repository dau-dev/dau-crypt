"""The cocotb bench for ``hmac-sha256``: every row against the golden, which
the unit tests check against ``hmac``, over edge and random messages under
keys shorter than, equal to and longer than a block, under backpressure on
both sides, batches back to back with the key changed between them, a torn
row closing out once the rows before it have left, and the declared rate.

The build's shape comes from ``DAU_HMAC_SHA256_KEY_WORDS`` and
``DAU_HMAC_SHA256_DIGEST_WORDS``, the registry defaults when unset."""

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

from dau_crypt.golden.hmac_sha256 import hmac_sha256_digest, hmac_sha256_midstates
from dau_crypt.golden.sha256 import pack_keys, unpack_digests

# the shape's defaults and the rate probe's floor are read from the registry
load_config(["+dau-crypt=cores"])
_PARAMETERS = core("hmac-sha256").parameters
_DEFAULTS = {name: spec.default for name, spec in _PARAMETERS.items()}
KEY_WORDS = int(os.environ.get("DAU_HMAC_SHA256_KEY_WORDS", _DEFAULTS["KEY_WORDS"]))
DIGEST_WORDS = int(os.environ.get("DAU_HMAC_SHA256_DIGEST_WORDS", _DEFAULTS["DIGEST_WORDS"]))
ERR_STREAM = 2

_RNG = random.Random(0x4AC256)


def _message(rng: random.Random = _RNG) -> bytes:
    return rng.randbytes(8 * KEY_WORDS)


_MESSAGES = [bytes(8 * KEY_WORDS), b"\xff" * 8 * KEY_WORDS, bytes(range(8 * KEY_WORDS))] + [_message() for _ in range(29)]
# shorter than a block, exactly a block, and longer, which is hashed first
_KEYS = [b"", b"customer-id-key", _RNG.randbytes(64), _RNG.randbytes(100)]


def _use_key(dut, key: bytes) -> tuple[int, int]:
    """Set the key's midstates on the config ports, between batches."""
    inner, outer = hmac_sha256_midstates(key)
    dut.cfg_inner.value = inner
    dut.cfg_outer.value = outer
    return inner, outer


def _expected(messages: Sequence[bytes], midstates: tuple[int, int]) -> list[bytes]:
    return [hmac_sha256_digest(message, *midstates, DIGEST_WORDS) for message in messages]


async def _start(dut) -> tuple[int, int]:
    cocotb.start_soon(Clock(dut.clk, 10, unit="ns").start(start_high=False))
    dut.rst.value = 1
    dut.input_valid.value = 0
    dut.input_data.value = 0
    dut.input_last.value = 0
    dut.output_ready.value = 0
    dut.status_ready.value = 0
    midstates = _use_key(dut, _KEYS[1])
    await RisingEdge(dut.clk)
    dut.rst.value = 0
    await RisingEdge(dut.clk)
    return midstates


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
    """Output words up to the one with output_last. A stalled beat must stay
    asserted and unchanged until it fires."""
    words: list[int] = []
    stalled = None
    for index in range(100_000):
        ready = ready_pattern[index % len(ready_pattern)]
        dut.output_ready.value = ready
        await ReadOnly()
        valid = int(dut.output_valid.value) == 1
        beat = (int(dut.output_data.value), int(dut.output_last.value))
        assert int(dut.status_valid.value) == 0, f"unexpected status after {len(words)} words"
        if stalled is not None:
            assert valid and beat == stalled, "output beat changed while stalled"
        fired = ready == 1 and valid
        stalled = None if (fired or not valid) else beat
        await RisingEdge(dut.clk)
        if fired:
            words.append(beat[0])
            if beat[1]:
                assert len(words) % DIGEST_WORDS == 0, "output_last inside a row"
                dut.output_ready.value = 0
                await _quiet(dut)
                return words
    raise AssertionError(f"timed out collecting output ({len(words)} words)")


async def _hash(
    dut, messages: Sequence[bytes], midstates: tuple[int, int], *, ready_pattern: Sequence[int] = (1,), valid_pattern: Sequence[int] = (1,)
) -> None:
    send = cocotb.start_soon(_send(dut, pack_keys(messages, KEY_WORDS), valid_pattern=valid_pattern))
    words = await _collect(dut, ready_pattern=ready_pattern)
    await send
    assert unpack_digests(words, DIGEST_WORDS) == _expected(messages, midstates)


@cocotb.test()
async def every_row_matches_the_golden_under_each_key(dut):
    await _start(dut)
    for key in _KEYS:
        midstates = _use_key(dut, key)
        await _hash(dut, _MESSAGES, midstates)
        await _hash(dut, _MESSAGES[:1], midstates)


@cocotb.test()
async def backpressure_on_both_sides(dut):
    midstates = await _start(dut)
    for ready, valid in (((1, 0, 0, 1, 0), (1,)), ((1,), (1, 0, 1, 1, 0)), ((0, 1), (0, 0, 1)), ((0, 0, 0, 0, 0, 0, 0, 1), (1,))):
        await _hash(dut, _MESSAGES, midstates, ready_pattern=ready, valid_pattern=valid)


@cocotb.test()
async def batches_follow_back_to_back(dut):
    """The next batch's rows enter behind the last row of the one before,
    under the key set between them, and each batch ends on its own last
    row."""
    await _start(dut)
    first, second = _MESSAGES[:7], _MESSAGES[7:]
    first_midstates = _use_key(dut, _KEYS[2])
    send = cocotb.start_soon(_send(dut, pack_keys(first, KEY_WORDS)))
    words = await _collect(dut)
    await send
    second_midstates = _use_key(dut, _KEYS[3])
    send = cocotb.start_soon(_send(dut, pack_keys(second, KEY_WORDS)))
    words += await _collect(dut)
    await send
    assert unpack_digests(words, DIGEST_WORDS) == _expected(first, first_midstates) + _expected(second, second_midstates)


@cocotb.test()
async def a_torn_row_reports_stream_and_recovers(dut):
    midstates = await _start(dut)
    if KEY_WORDS == 1:
        dut._log.info("a one-word message cannot be torn")
        return
    rows = _MESSAGES[:9]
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
    assert unpack_digests(words, DIGEST_WORDS) == _expected(rows[:-1], midstates)
    await _quiet(dut)
    await _hash(dut, rows, midstates)


@cocotb.test()
async def constrained_random_batches_match_the_golden(dut):
    await _start(dut)
    rng = random.Random(0xC0FFEE)
    for _ in range(25):
        midstates = _use_key(dut, rng.randbytes(rng.choice((1, 32, 64, 65, 130))))
        messages = [_message(rng) for _ in range(rng.randint(1, 12))]
        ready = tuple(rng.choice((0, 1)) for _ in range(rng.randint(1, 5))) + (1,)
        valid = tuple(rng.choice((0, 1)) for _ in range(rng.randint(1, 5))) + (1,)
        await _hash(dut, messages, midstates, ready_pattern=ready, valid_pattern=valid)


@cocotb.test()
async def sustained_ingest_meets_registry_floor(dut):
    await _start(dut)
    if (KEY_WORDS, DIGEST_WORDS) != (_DEFAULTS["KEY_WORDS"], _DEFAULTS["DIGEST_WORDS"]):
        dut._log.info("the declared rate is the default shape's")
        return
    words = pack_keys([_message() for _ in range(256)], KEY_WORDS)
    await assert_sustained_ingest(dut, "hmac-sha256", send=lambda: _send(dut, words), input_beats=len(words), beats_per_row=KEY_WORDS)
