"""The goldens of the ``keccak256`` and ``sha3-256`` cores.

Keccak-256 and SHA3-256 (FIPS 202) absorb a message into the 1,600-bit
Keccak state at a rate of 136 bytes and squeeze 32 bytes out. They differ
only in the byte that starts the padding: 0x01 for Keccak-256, the hash
Ethereum uses, and 0x06 for SHA3-256. A key of at most 135 bytes pads into
one block, so a digest costs one Keccak-f[1600] permutation.

Rows are packed as for ``sha256`` (:mod:`dau_crypt.golden.sha256`). The state's
lanes are little-endian 64-bit words, so stream word ``i`` of a row is lane
``i`` of the absorbed state and digest word ``i`` is lane ``i`` of the
permuted one.

``hashlib`` computes SHA3-256. It has no Keccak-256, so
:func:`keccak256_digest` runs the permutation in Python, and the tests check
that permutation against ``hashlib`` through SHA3-256.
"""

from __future__ import annotations

import hashlib

__all__ = ("KECCAK256_PAD", "SHA3_256_PAD", "keccak256_digest", "sha3_256_digest")

KECCAK256_PAD = 0x01
SHA3_256_PAD = 0x06

_RATE = 136
_MASK = (1 << 64) - 1
_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)  # fmt: skip
# the rotation of lane x + 5*y in rho
_ROT = (
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
)  # fmt: skip


def _rotl(lane: int, n: int) -> int:
    return ((lane << n) | (lane >> (64 - n))) & _MASK


def _permute(a: list[int]) -> list[int]:
    """Keccak-f[1600]: 24 rounds over the 25 lanes, lane x + 5*y at index
    x + 5*y."""
    for rc in _RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x + 4) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl(a[x + 5 * y] ^ d[x], _ROT[x + 5 * y])
        a = [b[i] ^ (~b[5 * (i // 5) + (i + 1) % 5] & b[5 * (i // 5) + (i + 2) % 5]) for i in range(25)]
        a[0] ^= rc
    return a


def _keccak_digest(key: bytes, pad: int) -> bytes:
    """The 32-byte digest of ``key`` padded into one block with ``pad``."""
    if len(key) > _RATE - 1:
        raise ValueError(f"{len(key)} bytes do not pad into one block")
    block = bytearray(key + bytes([pad]) + bytes(_RATE - 1 - len(key)))
    block[-1] |= 0x80
    lanes = [int.from_bytes(block[8 * i : 8 * i + 8], "little") for i in range(_RATE // 8)] + [0] * (25 - _RATE // 8)
    return b"".join(lane.to_bytes(8, "little") for lane in _permute(lanes)[:4])


def keccak256_digest(key: bytes, digest_words: int = 4) -> bytes:
    """The leading ``8 * digest_words`` bytes of ``Keccak-256(key)``, for a
    key of at most 135 bytes."""
    return _keccak_digest(key, KECCAK256_PAD)[: 8 * digest_words]


def sha3_256_digest(key: bytes, digest_words: int = 4) -> bytes:
    """The leading ``8 * digest_words`` bytes of ``SHA3-256(key)``."""
    return hashlib.sha3_256(key).digest()[: 8 * digest_words]
