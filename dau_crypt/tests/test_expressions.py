import pickle
import random

import polars as pl
import pytest
from dau_core.composition import sized_literal

from dau_crypt import (
    HmacSha256Digest,
    Keccak256Digest,
    Sha3_256Digest,
    Sha256Digest,
    Sha256TwoBlockDigest,
    hmac_sha256_expression,
    keccak256_expression,
    sha3_256_expression,
    sha256_expression,
    sha256_two_block_expression,
)
from dau_crypt.hmac_sha256 import hmac_sha256_digest, hmac_sha256_midstates
from dau_crypt.keccak import keccak256_digest, sha3_256_digest
from dau_crypt.sha256 import pack_keys, sha256_digest

KEYS = [b"", b"customer-id-key", bytes(range(64)), b"k" * 100]


def _frame(rng: random.Random, key_words: int, rows: int = 50) -> pl.DataFrame:
    values = [None if rng.random() < 0.1 else rng.randbytes(8 * key_words) for _ in range(rows)]
    return pl.DataFrame({"id": pl.Series(values, dtype=pl.Binary)})


@pytest.mark.parametrize("key_words", range(1, 7))
@pytest.mark.parametrize("digest_words", range(1, 5))
def test_the_sha256_expression_matches_the_golden(key_words: int, digest_words: int) -> None:
    frame = _frame(random.Random(10 * key_words + digest_words), key_words)
    out = frame.select(sha256_expression(pl.col("id"), key_words, digest_words)).to_series()
    assert out.name == "id" and out.dtype == pl.Binary
    assert out.to_list() == [None if value is None else sha256_digest(value, digest_words) for value in frame["id"]]


@pytest.mark.parametrize("key_words", range(7, 15))
def test_the_sha256_two_block_expression_matches_the_golden(key_words: int) -> None:
    frame = _frame(random.Random(key_words), key_words, rows=20)
    out = frame.select(sha256_two_block_expression(pl.col("id"), key_words, key_words % 4 + 1)).to_series()
    assert out.to_list() == [None if value is None else sha256_digest(value, key_words % 4 + 1) for value in frame["id"]]


@pytest.mark.parametrize("key", KEYS)
@pytest.mark.parametrize("key_words", range(1, 7))
@pytest.mark.parametrize("digest_words", range(1, 5))
def test_the_hmac_sha256_expression_matches_the_golden(key: bytes, key_words: int, digest_words: int) -> None:
    frame = _frame(random.Random(len(key) + 10 * key_words + digest_words), key_words)
    out = frame.select(hmac_sha256_expression(pl.col("id"), key, key_words, digest_words)).to_series()
    inner, outer = hmac_sha256_midstates(key)
    assert out.to_list() == [None if value is None else hmac_sha256_digest(value, inner, outer, digest_words) for value in frame["id"]]


@pytest.mark.parametrize(("expression", "golden"), [(keccak256_expression, keccak256_digest), (sha3_256_expression, sha3_256_digest)])
@pytest.mark.parametrize(("key_words", "digest_words"), [(1, 1), (2, 4), (5, 2), (16, 3)])
def test_the_keccak_expressions_match_the_goldens(expression, golden, key_words: int, digest_words: int) -> None:
    frame = _frame(random.Random(10 * key_words + digest_words), key_words, rows=20)
    out = frame.select(expression(pl.col("id"), key_words, digest_words)).to_series()
    assert out.name == "id" and out.dtype == pl.Binary
    assert out.to_list() == [None if value is None else golden(value, digest_words) for value in frame["id"]]


def test_a_64_bit_integer_is_the_word_the_core_reads() -> None:
    """An integer column is hashed as the little-endian bytes of the one
    stream word a row of it stages to."""
    ids = [0, 1, -1, 2**63 - 1, -(2**63), 1234567890123]
    rows = [value.to_bytes(8, "little", signed=True) for value in ids]
    assert pack_keys(rows, 1) == [value & (2**64 - 1) for value in ids]
    for dtype in (pl.Int64, pl.UInt64):
        values = [value & (2**64 - 1) for value in ids] if dtype == pl.UInt64 else ids
        frame = pl.DataFrame({"id": pl.Series(values + [None], dtype=dtype)})
        out = frame.select(sha256_expression(pl.col("id"), 1, 2).alias("digest"), hmac_sha256_expression(pl.col("id"), b"key", 1).alias("mac"))
        assert out["digest"].to_list() == [sha256_digest(row, 2) for row in rows] + [None]
        assert out["mac"].to_list() == [hmac_sha256_digest(row, *hmac_sha256_midstates(b"key")) for row in rows] + [None]


def test_a_value_that_is_not_one_row_is_refused() -> None:
    with pytest.raises(ValueError, match="15 bytes, not 16"):
        pl.DataFrame({"id": [bytes(15)]}).select(sha256_expression(pl.col("id"), 2))
    with pytest.raises(ValueError, match="one word, not 2"):
        pl.DataFrame({"id": [1]}).select(sha256_expression(pl.col("id"), 2))
    with pytest.raises(TypeError, match="not a row of 64-bit words"):
        pl.DataFrame({"id": ["text"]}).select(sha256_expression(pl.col("id"), 1))
    with pytest.raises(ValueError, match="key_words must be in"):
        Sha256Digest(7)
    with pytest.raises(ValueError, match="digest_words must be in"):
        HmacSha256Digest(1, 5, key=b"key")
    with pytest.raises(ValueError, match=r"key_words must be in \[1, 16\] for keccak256"):
        Keccak256Digest(17)
    with pytest.raises(ValueError, match=r"key_words must be in \[7, 14\] for sha256-two-block"):
        Sha256TwoBlockDigest(6)
    with pytest.raises(ValueError, match=r"key_words must be in \[7, 14\]"):
        Sha256TwoBlockDigest(15)
    Sha3_256Digest(16)


def test_the_function_in_the_plan_names_its_core() -> None:
    """What a compiler reads from the plan: the function pickles with the
    plan, and it names the core, the parameters and the config literals."""
    digest = Sha256Digest(3, 2)
    assert (digest.core, digest.parameters, digest.config) == ("sha256", {"KEY_WORDS": 3, "DIGEST_WORDS": 2}, {})
    keyed = HmacSha256Digest(1, 4, key=b"key")
    inner, outer = hmac_sha256_midstates(b"key")
    assert keyed.core == "hmac-sha256" and keyed.parameters == {"KEY_WORDS": 1, "DIGEST_WORDS": 4}
    assert {port: sized_literal(value) for port, value in keyed.config.items()} == {"cfg_inner": (256, inner), "cfg_outer": (256, outer)}
    assert pickle.loads(pickle.dumps(keyed)) == keyed
    assert "key" not in repr(keyed).replace("key_words", "")
    hmac_sha256_expression(pl.col("id"), b"key", 1).meta.serialize()
    two_block = Sha256TwoBlockDigest(14, 2)
    assert (two_block.core, two_block.parameters, two_block.config) == ("sha256-two-block", {"KEY_WORDS": 14, "DIGEST_WORDS": 2}, {})
    for keccak, name in ((Keccak256Digest(16, 1), "keccak256"), (Sha3_256Digest(16, 1), "sha3-256")):
        assert (keccak.core, keccak.parameters, keccak.config) == (name, {"KEY_WORDS": 16, "DIGEST_WORDS": 1}, {})
        assert pickle.loads(pickle.dumps(keccak)) == keccak
