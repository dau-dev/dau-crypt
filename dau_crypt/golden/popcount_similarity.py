"""The ``popcount-similarity`` core's golden, its LOAD image and its query words.

A vector is 1,024 bits, a non-negative int below ``2**1024``, streamed as 16
64-bit words with word 0 the low 64 bits. With ``c = popcount(q & l)``,
``pq = popcount(q)`` and ``pl = popcount(l)``, a query ``q`` and a tile row
``l`` pass when ``acoef * c >= p * (pq + pl)``. Dice >= P/D is
``acoef = 2 * D`` and Tanimoto >= P/D is ``acoef = P + D``. Two all-zero
vectors pass.

Each passing pair is one 64-bit record, the query's index in its batch in
bits 31..0 and the tile row in bits 63..32. The core emits records in the
order its compares find them, so the golden returns them as a set.
"""

from __future__ import annotations

from collections.abc import Sequence

__all__ = ("popcount_similarity_image", "popcount_similarity_records", "vector_words")

VECTOR_BITS = 1024
VECTOR_WORDS = 16
HEADER_WORDS = 8
_WORD_MASK = (1 << 64) - 1


def _check_vector(vector: int) -> None:
    if not 0 <= vector < 1 << VECTOR_BITS:
        raise ValueError(f"a vector is a non-negative int below 2**{VECTOR_BITS}, got {vector.bit_length()} bits")


def _check_settings(acoef: int, p: int, limit: int) -> None:
    if not 0 <= acoef <= 255 or not 0 <= p <= 255:
        raise ValueError(f"acoef and p are 8-bit, got acoef={acoef} and p={p}")
    if not 0 <= limit <= _WORD_MASK:
        raise ValueError(f"limit is a 64-bit word, got {limit}")


def vector_words(vectors: Sequence[int]) -> list[int]:
    """The stream words for ``vectors``, 16 words each, word 0 the low 64 bits."""
    words = []
    for vector in vectors:
        _check_vector(vector)
        words.extend((vector >> (64 * i)) & _WORD_MASK for i in range(VECTOR_WORDS))
    return words


def popcount_similarity_image(acoef: int, p: int, rows: Sequence[int], limit: int) -> list[int]:
    """The LOAD image for a tile of ``rows``: an 8-word header, ``acoef`` in
    bits 7..0 and ``p`` in bits 15..8 of word 0, the row count in word 1 and
    ``limit`` in word 2, then each row's 16 words."""
    _check_settings(acoef, p, limit)
    return [acoef | (p << 8), len(rows), limit, 0, 0, 0, 0, 0, *vector_words(rows)]


def popcount_similarity_records(acoef: int, p: int, rows: Sequence[int], queries: Sequence[int], limit: int) -> tuple[frozenset[int], bool]:
    """Every record a row batch of ``queries`` yields against the tile of
    ``rows``, and whether there are more than ``limit`` of them, which the
    core reports as ERR_LIMIT after forwarding ``limit`` of the records."""
    _check_settings(acoef, p, limit)
    if len(queries) > 1 << 32:
        raise ValueError(f"a batch numbers its queries in 32 bits, got {len(queries)}")
    for vector in (*rows, *queries):
        _check_vector(vector)
    row_counts = [row.bit_count() for row in rows]
    records = frozenset(
        index | (number << 32)
        for index, query in enumerate(queries)
        for number, (row, row_count) in enumerate(zip(rows, row_counts, strict=True))
        if acoef * (query & row).bit_count() >= p * (query.bit_count() + row_count)
    )
    return records, len(records) > limit
