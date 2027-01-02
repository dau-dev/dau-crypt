"""Dice matching of 1,024-bit Bloom filters, as a native polars expression.

This is the comparison step of privacy-preserving record linkage: each
record's identifiers are encoded into a 128-byte Bloom filter, and two records
are a candidate match when the Dice coefficient of their filters is at least a
threshold. :func:`dice_matches` returns an expression polars runs through the
compiled library built from ``rust/``, on the host, on all cores.

With ``c`` the number of bits set in both filters, ``pa`` and ``pb`` the number
set in each, and the threshold ``P/D`` in lowest terms, a pair matches when
``2 * D * c >= P * (pa + pb)``. The rule uses integers only, so every
implementation gives the same answer. Two all-zero filters match.
``dau_crypt.golden.similarity`` is the plain Python form of the rule.
"""

from __future__ import annotations

import math
from fractions import Fraction
from typing import TYPE_CHECKING

from dau_crypt.expressions import _library

if TYPE_CHECKING:
    import polars as pl

__all__ = ("dice_matches",)


def _ratio(threshold: float | Fraction) -> Fraction:
    """``threshold`` as a fraction, if it is one the rule accepts."""
    ratio = None
    if isinstance(threshold, Fraction):
        ratio = threshold
    elif isinstance(threshold, (int, float)) and not isinstance(threshold, bool) and math.isfinite(threshold):
        ratio = Fraction(threshold).limit_denominator(127)
        if float(ratio) != threshold:
            ratio = None
    if ratio is None or not (0 < ratio <= 1 and ratio.denominator <= 127):
        raise ValueError(
            f"the threshold must be a fraction P/D with 0 < P/D <= 1 and D <= 127, given as a Fraction or as a float equal to one, not {threshold!r}"
        )
    return ratio


def dice_matches(expr: pl.Expr | str, library: pl.Series, threshold: float | Fraction) -> pl.Expr:
    """For each filter of ``expr``, the rows of ``library`` whose Dice
    coefficient with it is at least ``threshold``.

    ``expr`` and ``library`` are Binary, and each value is a 128-byte filter.
    The result is a ``List(UInt32)`` column of row indices into ``library``,
    ascending. A null filter gives a null. A value of another length, another
    dtype, or a null in ``library`` is an error when the query runs.

    ``threshold`` is a :class:`~fractions.Fraction` ``P/D`` with
    ``0 < P/D <= 1`` and ``D <= 127``, or a float equal to such a fraction,
    such as 0.75 (3/4) or 0.8 (4/5). Any other threshold raises
    :class:`ValueError`.
    """
    import polars as pl
    from polars.plugins import register_plugin_function

    ratio = _ratio(threshold)
    return register_plugin_function(
        plugin_path=_library(),
        function_name="dice_matches",
        args=[expr, pl.lit(library).implode()],
        kwargs={"numerator": ratio.numerator, "denominator": ratio.denominator},
        is_elementwise=True,
    )
