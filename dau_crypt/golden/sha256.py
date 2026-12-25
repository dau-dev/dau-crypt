"""The ``sha256`` core's golden and its row layout.

A row's key is ``8 * key_words`` bytes packed little-endian into 64-bit
stream words, the way a host buffer of fixed-width keys reads as ``uint64``,
and the row out is the leading ``8 * digest_words`` bytes of the key's
SHA-256 digest, packed the same way.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

__all__ = ("pack_keys", "sha256_digest", "unpack_digests")


def sha256_digest(key: bytes, digest_words: int = 4) -> bytes:
    """The leading ``8 * digest_words`` bytes of ``SHA-256(key)``."""
    return hashlib.sha256(key).digest()[: 8 * digest_words]


def pack_keys(keys: Sequence[bytes], key_words: int) -> list[int]:
    """The stream words for ``keys``, each exactly ``8 * key_words`` bytes."""
    words = []
    for key in keys:
        if len(key) != 8 * key_words:
            raise ValueError(f"a key is {len(key)} bytes, not {8 * key_words}")
        words.extend(int.from_bytes(key[8 * i : 8 * i + 8], "little") for i in range(key_words))
    return words


def unpack_digests(words: Sequence[int], digest_words: int) -> list[bytes]:
    """The digests in ``words``, ``digest_words`` words to a row."""
    if len(words) % digest_words:
        raise ValueError(f"{len(words)} words is not a whole number of {digest_words}-word rows")
    flat = b"".join(word.to_bytes(8, "little") for word in words)
    return [flat[8 * digest_words * i : 8 * digest_words * (i + 1)] for i in range(len(words) // digest_words)]
