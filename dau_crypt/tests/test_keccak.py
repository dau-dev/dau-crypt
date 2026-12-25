import hashlib
import random

import pytest

from dau_crypt.golden.keccak import keccak256_digest, sha3_256_digest
from dau_crypt.golden.sha256 import pack_keys

# published Keccak-256 digests: of no bytes, of b"abc", and of 32 zero bytes
KECCAK256_VECTORS = {
    b"": "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
    b"abc": "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
    bytes(32): "290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e563",
}


@pytest.mark.parametrize(("key", "digest"), KECCAK256_VECTORS.items())
def test_keccak256_matches_published_digests(key: bytes, digest: str) -> None:
    for digest_words in range(1, 5):
        assert keccak256_digest(key, digest_words) == bytes.fromhex(digest)[: 8 * digest_words]


def test_the_permutation_matches_hashlib_through_sha3_256() -> None:
    """The Python permutation with SHA3-256's padding byte gives hashlib's
    SHA3-256, at every length that pads into one block."""
    from dau_crypt.golden.keccak import SHA3_256_PAD, _keccak_digest

    rng = random.Random(0x5A3)
    for length in range(136):
        key = rng.randbytes(length)
        assert _keccak_digest(key, SHA3_256_PAD) == hashlib.sha3_256(key).digest()


@pytest.mark.parametrize("key_words", range(1, 17))
def test_a_row_is_the_lanes_the_core_absorbs(key_words: int) -> None:
    """Stream word i of a row is lane i of the absorbed state, so the goldens
    hash the row's bytes as they are."""
    key = random.Random(key_words).randbytes(8 * key_words)
    assert pack_keys([key], key_words) == [int.from_bytes(key[8 * i : 8 * i + 8], "little") for i in range(key_words)]
    assert sha3_256_digest(key) == hashlib.sha3_256(key).digest()
    assert keccak256_digest(key) != sha3_256_digest(key)


def test_a_key_that_does_not_pad_into_one_block_is_refused() -> None:
    with pytest.raises(ValueError, match="136 bytes do not pad into one block"):
        keccak256_digest(bytes(136))
