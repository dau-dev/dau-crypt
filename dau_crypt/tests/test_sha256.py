import hashlib

import pytest

from dau_crypt.golden.sha256 import pack_keys, sha256_digest, unpack_digests


def test_a_key_packs_little_endian_into_words() -> None:
    assert pack_keys([bytes(range(16))], 2) == [0x0706050403020100, 0x0F0E0D0C0B0A0908]


def test_a_digest_unpacks_to_the_leading_bytes() -> None:
    key = b"dau-crypt-key-16"
    digest = hashlib.sha256(key).digest()
    for words in range(1, 5):
        packed = [int.from_bytes(digest[8 * i : 8 * i + 8], "little") for i in range(words)]
        assert unpack_digests(packed, words) == [sha256_digest(key, words)] == [digest[: 8 * words]]


def test_a_key_of_the_wrong_width_is_refused() -> None:
    with pytest.raises(ValueError, match="15 bytes, not 16"):
        pack_keys([bytes(15)], 2)
    with pytest.raises(ValueError, match="whole number"):
        unpack_digests([0, 0, 0], 2)
