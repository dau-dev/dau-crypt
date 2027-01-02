import hashlib
import hmac
import json
import pickle
import random
import subprocess
import sys

import polars as pl
import pytest

import dau_crypt
from dau_crypt import expressions
from dau_crypt.golden.hmac_sha256 import hmac_sha256_digest, hmac_sha256_midstates
from dau_crypt.golden.keccak import KECCAK256_PAD, SHA3_256_PAD, _permute, keccak256_digest, sha3_256_digest
from dau_crypt.golden.sha256 import sha256_digest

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

# (id, algorithm, key, golden), in the order of CASES
DIRECT = [
    ("sha256", "sha256", None, sha256_digest),
    ("keccak256", "keccak256", None, _keccak256),
    ("sha3_256", "sha3_256", None, sha3_256_digest),
] + [(f"hmac_sha256-{len(key)}", "hmac_sha256", key, _hmac_sha256(key)) for key in KEYS]
# each expression beside the algorithm and key of its direct call
PAIRED = [(case[1], *direct[1:]) for case, direct in zip(CASES, DIRECT, strict=True)]
PAIRED_IDS = [case[0] for case in DIRECT]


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


def test_calling_without_the_library_says_it_is_not_built(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(expressions, "_PACKAGE", tmp_path)
    with pytest.raises(ImportError, match="native library is not built"):
        dau_crypt.sha256("id")


def _buffers(seed: int) -> list[bytes | bytearray | None]:
    """Values around every block boundary of both hashes, longer ones, and
    nulls, in a shuffled order, some of them as bytearray."""
    values = _values(seed) + [random.Random(length).randbytes(length) for length in (255, 256, 1000, 4096)]
    random.Random(seed).shuffle(values)
    return [bytearray(value) if value is not None and i % 3 == 0 else value for i, value in enumerate(values)]


@pytest.mark.parametrize(("function", "algorithm", "key", "golden"), PAIRED, ids=PAIRED_IDS)
def test_buffers_give_the_bytes_of_the_golden_and_the_expression_in_order(function, algorithm, key, golden) -> None:
    values = _buffers(len(algorithm) + len(key or b""))
    out = dau_crypt.digests(values, algorithm, key)
    assert out == [None if value is None else golden(bytes(value)) for value in values]
    frame = pl.DataFrame({"id": pl.Series([None if value is None else bytes(value) for value in values], dtype=pl.Binary)})
    assert out == frame.select(function("id")).to_series().to_list()


@pytest.mark.parametrize(("function", "algorithm", "key", "golden"), PAIRED, ids=PAIRED_IDS)
@pytest.mark.parametrize("dtype", [pl.Binary, pl.Int64, pl.UInt64])
def test_a_series_gives_what_the_expression_gives(function, algorithm, key, golden, dtype) -> None:
    if dtype == pl.Binary:
        values = [None if value is None else bytes(value) for value in _buffers(7)]
    else:
        values = [*(value & (2**64 - 1) for value in IDS), None] if dtype == pl.UInt64 else [*IDS, None]
    series = pl.Series("id", values, dtype=dtype)
    out = dau_crypt.digests(series, algorithm, key)
    assert out.name == "id" and out.dtype == pl.Binary
    assert out.to_list() == pl.DataFrame([series]).select(function("id")).to_series().to_list()


@pytest.mark.parametrize("algorithm", ["sha256", "hmac_sha256", "keccak256", "sha3_256"])
def test_no_values_give_no_digests(algorithm: str) -> None:
    key = b"key" if algorithm == "hmac_sha256" else None
    assert dau_crypt.digests([], algorithm, key) == []
    out = dau_crypt.digests(pl.Series([], dtype=pl.Binary), algorithm, key)
    assert out.dtype == pl.Binary and out.len() == 0


def test_a_direct_call_refuses_what_the_expressions_do_not_take() -> None:
    with pytest.raises(ValueError, match='no digest "md5"'):
        dau_crypt.digests([b"a"], "md5")
    with pytest.raises(ValueError, match="hmac_sha256 takes a key"):
        dau_crypt.digests([b"a"], "hmac_sha256")
    with pytest.raises(ValueError, match="sha256 takes no key"):
        dau_crypt.digests([b"a"], "sha256", b"key")
    with pytest.raises(TypeError):
        dau_crypt.digests(["text"], "sha256")  # ty: ignore[no-matching-overload]
    with pytest.raises(ValueError, match="sha256 hashes a Binary, Int64 or UInt64 column, not i32"):
        dau_crypt.digests(pl.Series([1], dtype=pl.Int32), "sha256")


def test_a_direct_call_without_the_library_says_it_is_not_built(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(expressions, "_PACKAGE", tmp_path)
    with pytest.raises(ImportError, match="native library is not built"):
        dau_crypt.digests([b"a"], "sha256")


def test_the_config_and_a_buffer_call_work_without_polars() -> None:
    """Hydra's discovery imports ``dau_crypt.config``, which imports the
    package; neither it nor a digest of buffers needs polars."""
    script = """
import hashlib, hmac, sys
sys.modules["polars"] = None
import dau_crypt.config
import dau_crypt
values = [b"", b"abc", None, bytearray(64)]
assert dau_crypt.digests(values, "sha256") == [None if v is None else hashlib.sha256(v).digest() for v in values]
assert dau_crypt.digests(values, "hmac_sha256", b"k") == [None if v is None else hmac.new(b"k", v, hashlib.sha256).digest() for v in values]
assert dau_crypt.digests(values, "sha3_256") == [None if v is None else hashlib.sha3_256(v).digest() for v in values]
assert sys.modules["polars"] is None
"""
    subprocess.run([sys.executable, "-c", script], check=True)


@pytest.mark.parametrize("key", [3, 0, "secret key", [1, 2]], ids=["int", "zero", "str", "list"])
def test_a_key_that_is_not_bytes_is_refused(key) -> None:
    """``bytes(3)`` is three zero bytes, so an integer key would hash silently."""
    with pytest.raises(TypeError, match="hmac_sha256 takes a key of bytes, bytearray or memoryview"):
        dau_crypt.digests([b"a"], "hmac_sha256", key)


@pytest.mark.parametrize("key", [b"secret key", bytearray(b"secret key"), memoryview(b"secret key")], ids=["bytes", "bytearray", "memoryview"])
def test_a_key_buffer_gives_the_hmac_of_its_bytes(key) -> None:
    values = [b"", b"abc", None]
    expected = [None if value is None else hmac.new(b"secret key", value, hashlib.sha256).digest() for value in values]
    assert dau_crypt.digests(values, "hmac_sha256", key) == expected
    frame = pl.DataFrame({"id": pl.Series(values, dtype=pl.Binary)})
    assert frame.select(dau_crypt.hmac_sha256("id", key)).to_series().to_list() == expected


@pytest.mark.parametrize(
    "values",
    [b"abc", b"", bytearray(b"abc"), bytearray(), memoryview(b"abc")],
    ids=["bytes", "empty-bytes", "bytearray", "empty-bytearray", "memoryview"],
)
def test_one_buffer_is_not_a_batch(values) -> None:
    with pytest.raises(TypeError, match="takes a sequence of values, not one"):
        dau_crypt.digests(values, "sha256")
    # the same value in a list is a batch of one
    assert dau_crypt.digests([bytes(values)], "sha256") == [hashlib.sha256(bytes(values)).digest()]
