import hashlib
import hmac
import random

import pytest

from dau_crypt.golden.hmac_sha256 import hmac_sha256_digest, hmac_sha256_midstates


@pytest.mark.parametrize("key_bytes", [0, 1, 20, 32, 63, 64, 65, 100, 200])
@pytest.mark.parametrize("key_words", range(1, 7))
def test_the_digest_from_midstates_matches_hmac(key_bytes: int, key_words: int) -> None:
    """Keys shorter than, equal to and longer than a block, and messages at
    each width a row allows."""
    rng = random.Random(1000 * key_bytes + key_words)
    for _ in range(4):
        key = rng.randbytes(key_bytes)
        inner, outer = hmac_sha256_midstates(key)
        message = rng.randbytes(8 * key_words)
        expected = hmac.new(key, message, hashlib.sha256).digest()
        for digest_words in range(1, 5):
            assert hmac_sha256_digest(message, inner, outer, digest_words) == expected[: 8 * digest_words]


def test_a_message_that_does_not_pad_into_one_block_is_refused() -> None:
    inner, outer = hmac_sha256_midstates(b"key")
    with pytest.raises(ValueError, match="56 bytes do not pad into one block"):
        hmac_sha256_digest(bytes(56), inner, outer)
