import hashlib
import hmac
import json
import pickle
import random
from importlib import import_module

import polars as pl
import pytest

import dau_crypt
from dau_crypt import expressions
from dau_crypt.hmac_sha256 import hmac_sha256_digest, hmac_sha256_midstates
from dau_crypt.keccak import KECCAK256_PAD, SHA3_256_PAD, _permute, keccak256_digest, sha3_256_digest
from dau_crypt.sha256 import sha256_digest

KEYS = [b"", b"customer-id-key", bytes(range(64)), b"k" * 100]
IDS = [0, 1, -1, 2**63 - 1, -(2**63), 1234567890123]


def _sponge(data: bytes, pad: int) -> bytes:
    """Keccak-256 or SHA3-256 of a message of any length, absorbed block by
    block through the golden's permutation."""
    padded = bytearray(data + bytes([pad]) + bytes(-(len(data) + 1) % 136))
    padded[-1] |= 0x80
    lanes = [0] * 25
    for start in range(0, len(padded), 136):
        for i in range(17):
            lanes[i] ^= int.from_bytes(padded[start + 8 * i : start + 8 * i + 8], "little")
        lanes = _permute(lanes)
    return b"".join(lane.to_bytes(8, "little") for lane in lanes[:4])


def _keccak256(data: bytes) -> bytes:
    # the golden digests a row that pads into one block; the sponge the rest
    return keccak256_digest(data) if len(data) < 136 else _sponge(data, KECCAK256_PAD)


def _hmac_sha256(key: bytes):
    def digest(data: bytes) -> bytes:
        expected = hmac.new(key, data, hashlib.sha256).digest()
        if len(data) <= 55:
            assert hmac_sha256_digest(data, *hmac_sha256_midstates(key)) == expected
        return expected

    return digest


def _values(seed: int, rows: int = 400) -> list[bytes | None]:
    rng = random.Random(seed)
    return [None if rng.random() < 0.1 else rng.randbytes(rng.randrange(201)) for _ in range(rows)] + [bytes(length) for length in range(201)]


CASES = [
    ("sha256", dau_crypt.sha256, sha256_digest),
    ("keccak256", dau_crypt.keccak256, _keccak256),
    ("sha3_256", dau_crypt.sha3_256, sha3_256_digest),
] + [(f"hmac_sha256-{len(key)}", lambda expr, key=key: dau_crypt.hmac_sha256(expr, key), _hmac_sha256(key)) for key in KEYS]


def test_the_sponge_matches_hashlib_through_sha3_256() -> None:
    for length in range(201):
        data = random.Random(length).randbytes(length)
        assert _sponge(data, SHA3_256_PAD) == hashlib.sha3_256(data).digest()


@pytest.mark.parametrize(("function", "golden"), [case[1:] for case in CASES], ids=[case[0] for case in CASES])
def test_a_binary_value_is_hashed_as_its_bytes(function, golden) -> None:
    frame = pl.DataFrame({"id": pl.Series(_values(len(golden(b""))), dtype=pl.Binary)})
    out = frame.select(function("id")).to_series()
    assert out.name == "id" and out.dtype == pl.Binary
    assert out.to_list() == [None if value is None else golden(value) for value in frame["id"]]


@pytest.mark.parametrize(("function", "golden"), [case[1:] for case in CASES], ids=[case[0] for case in CASES])
@pytest.mark.parametrize("dtype", [pl.Int64, pl.UInt64])
def test_a_64_bit_integer_is_the_word_the_core_reads(function, golden, dtype) -> None:
    """An integer is hashed as the eight little-endian bytes of the one
    stream word a row of it stages to."""
    values = [value & (2**64 - 1) for value in IDS] if dtype == pl.UInt64 else IDS
    frame = pl.DataFrame({"id": pl.Series([*values, None], dtype=dtype)})
    out = frame.select(function(pl.col("id"))).to_series()
    assert out.dtype == pl.Binary
    assert out.to_list() == [golden((value & (2**64 - 1)).to_bytes(8, "little")) for value in IDS] + [None]


@pytest.mark.parametrize(("function", "golden"), [case[1:] for case in CASES], ids=[case[0] for case in CASES])
def test_an_empty_column_is_an_empty_digest_column(function, golden) -> None:
    for dtype in (pl.Binary, pl.Int64, pl.UInt64):
        out = pl.DataFrame({"id": pl.Series([], dtype=dtype)}).select(function("id")).to_series()
        assert out.dtype == pl.Binary and out.len() == 0


@pytest.mark.parametrize("name", ["sha256", "hmac_sha256", "keccak256", "sha3_256"])
def test_another_dtype_is_refused_by_name(name: str) -> None:
    function = getattr(dau_crypt, name)
    expr = function("id", b"key") if name == "hmac_sha256" else function("id")
    with pytest.raises(pl.exceptions.ComputeError, match=f"dau_crypt.{name} hashes a Binary, Int64 or UInt64 column, not i32"):
        pl.DataFrame({"id": pl.Series([1], dtype=pl.Int32)}).select(expr)


def _plugins(lazy: pl.LazyFrame) -> list[dict]:
    found = []

    def walk(node) -> None:
        if isinstance(node, dict):
            if "FfiPlugin" in node:
                found.append(node["FfiPlugin"])
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(json.loads(lazy.serialize(format="json")))
    return found


@pytest.mark.filterwarnings("ignore:'json' serialization format")
def test_the_plan_names_the_function_and_the_key() -> None:
    """What a compiler reads from the plan: a plugin node whose symbol is the
    function, and for HMAC the key among its keyword arguments."""
    lazy = pl.LazyFrame({"id": pl.Series([b"row"], dtype=pl.Binary)})
    for name in ("sha256", "keccak256", "sha3_256"):
        (plugin,) = _plugins(lazy.select(getattr(dau_crypt, name)("id")))
        assert plugin["symbol"] == name and plugin["kwargs"] == []
    (plugin,) = _plugins(lazy.select(dau_crypt.hmac_sha256("id", b"secret key")))
    assert plugin["symbol"] == "hmac_sha256"
    assert pickle.loads(bytes(plugin["kwargs"])) == {"key": b"secret key"}


def test_the_expressions_shadow_the_golden_modules() -> None:
    import_module("dau_crypt.sha256")
    import_module("dau_crypt.hmac_sha256")
    assert dau_crypt.sha256 is expressions.sha256
    assert dau_crypt.hmac_sha256 is expressions.hmac_sha256


def test_calling_without_the_library_says_it_is_not_built(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(expressions, "_PACKAGE", tmp_path)
    with pytest.raises(ImportError, match="native library is not built"):
        dau_crypt.sha256("id")
