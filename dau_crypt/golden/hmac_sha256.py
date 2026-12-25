"""The ``hmac-sha256`` core's golden and the key's two midstates.

HMAC-SHA256 (RFC 2104) is ``SHA-256((K ^ opad) || SHA-256((K ^ ipad) || m))``
with the key ``K`` padded to one 64-byte block. The two key blocks are the
same for every row, so the host compresses each once and the core starts
each row from those two states: an inner compression over the padded
message, then an outer one over the padded inner digest.

A state is eight 32-bit words packed into one integer, ``H[i]`` at bits
``32 * i``, which is how the core's ``cfg_inner`` and ``cfg_outer`` ports
read it. Rows are packed as for ``sha256`` (:mod:`dau_crypt.golden.sha256`).
"""

from __future__ import annotations

import hashlib

__all__ = ("hmac_sha256_digest", "hmac_sha256_midstates")

_IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
_K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)  # fmt: skip
_MASK = 0xFFFFFFFF
_BLOCK = 64


def _rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & _MASK


def _compress(state: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    """One SHA-256 compression of a 64-byte block, feed-forward included."""
    w = [int.from_bytes(block[4 * t : 4 * t + 4], "big") for t in range(16)]
    for t in range(16, 64):
        s0 = _rotr(w[t - 15], 7) ^ _rotr(w[t - 15], 18) ^ (w[t - 15] >> 3)
        s1 = _rotr(w[t - 2], 17) ^ _rotr(w[t - 2], 19) ^ (w[t - 2] >> 10)
        w.append((w[t - 16] + s0 + w[t - 7] + s1) & _MASK)
    a, b, c, d, e, f, g, h = state
    for t in range(64):
        t1 = (h + (_rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)) + ((e & f) ^ (~e & g)) + _K[t] + w[t]) & _MASK
        t2 = ((_rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) & _MASK
        a, b, c, d, e, f, g, h = (t1 + t2) & _MASK, a, b, c, (d + t1) & _MASK, e, f, g
    return tuple((x + y) & _MASK for x, y in zip(state, (a, b, c, d, e, f, g, h), strict=True))


def _pack(state: tuple[int, ...]) -> int:
    return sum(word << (32 * i) for i, word in enumerate(state))


def _unpack(packed: int) -> tuple[int, ...]:
    return tuple((packed >> (32 * i)) & _MASK for i in range(8))


def _padded(data: bytes, prefix_bytes: int) -> bytes:
    """``data`` padded into one block, its length counting the
    ``prefix_bytes`` already compressed."""
    if len(data) > _BLOCK - 9:
        raise ValueError(f"{len(data)} bytes do not pad into one block")
    return data + b"\x80" + bytes(_BLOCK - 9 - len(data)) + (8 * (prefix_bytes + len(data))).to_bytes(8, "big")


def hmac_sha256_midstates(key: bytes) -> tuple[int, int]:
    """The states after compressing the key's ipad block and its opad
    block, packed for the core's ``cfg_inner`` and ``cfg_outer``. A key
    longer than a block is hashed first, as RFC 2104 says."""
    if len(key) > _BLOCK:
        key = hashlib.sha256(key).digest()
    key = key.ljust(_BLOCK, b"\x00")
    inner = _compress(_IV, bytes(byte ^ 0x36 for byte in key))
    outer = _compress(_IV, bytes(byte ^ 0x5C for byte in key))
    return _pack(inner), _pack(outer)


def hmac_sha256_digest(message: bytes, inner: int, outer: int, digest_words: int = 4) -> bytes:
    """The leading ``8 * digest_words`` bytes of a message's HMAC-SHA256,
    computed as the core computes it: from the key's midstates
    (:func:`hmac_sha256_midstates`), one compression for the message and one
    for the inner digest."""
    inner_digest = _compress(_unpack(inner), _padded(message, _BLOCK))
    digest = _compress(_unpack(outer), _padded(b"".join(word.to_bytes(4, "big") for word in inner_digest), _BLOCK))
    return b"".join(word.to_bytes(4, "big") for word in digest)[: 8 * digest_words]
