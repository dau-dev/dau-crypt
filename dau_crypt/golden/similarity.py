"""The golden for Dice matching of 1,024-bit Bloom filters.

A filter is 128 bytes. With ``c`` the number of bits set in both filters,
``pa`` and ``pb`` the number set in each, and the threshold
``numerator / denominator``, a pair matches when
``2 * denominator * c >= numerator * (pa + pb)``. Two all-zero filters match.
This is the rule :func:`dau_crypt.dice_matches` applies.
"""

from __future__ import annotations

from collections.abc import Sequence

__all__ = ("dice_matches",)


def _bits(value: bytes) -> int:
    if len(value) != 128:
        raise ValueError(f"a filter is {len(value)} bytes, not 128")
    return int.from_bytes(value, "little")


def dice_matches(queries: Sequence[bytes], library: Sequence[bytes], numerator: int, denominator: int) -> list[list[int]]:
    """For each of ``queries``, the indices of the filters in ``library``
    whose Dice coefficient with it is at least ``numerator / denominator``,
    ascending."""
    rows = [_bits(value) for value in library]
    matches = []
    for query in queries:
        a = _bits(query)
        matches.append([j for j, b in enumerate(rows) if 2 * denominator * (a & b).bit_count() >= numerator * (a.bit_count() + b.bit_count())])
    return matches
