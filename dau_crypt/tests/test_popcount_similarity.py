import random
from fractions import Fraction

import pytest

from dau_crypt.golden.popcount_similarity import popcount_similarity_image, popcount_similarity_records, vector_words


def _vector(rng: random.Random, density: float) -> int:
    return sum(1 << bit for bit in range(1024) if rng.random() < density)


def _dice(q: int, row: int) -> Fraction:
    total = q.bit_count() + row.bit_count()
    return Fraction(1) if total == 0 else Fraction(2 * (q & row).bit_count(), total)


def _tanimoto(q: int, row: int) -> Fraction:
    union = (q | row).bit_count()
    return Fraction(1) if union == 0 else Fraction((q & row).bit_count(), union)


def test_a_vector_streams_low_word_first() -> None:
    vector = sum((i + 1) << (64 * i) for i in range(16))
    assert vector_words([vector, 0]) == [*range(1, 17), *[0] * 16]


def test_the_image_is_the_header_then_the_rows() -> None:
    rows = [1, (1 << 1023) | 5]
    image = popcount_similarity_image(17, 7, rows, 99)
    assert image[:8] == [17 | (7 << 8), 2, 99, 0, 0, 0, 0, 0]
    assert image[8:] == vector_words(rows)
    assert len(popcount_similarity_image(4, 1, [], 0)) == 8


@pytest.mark.parametrize(("p", "d"), [(1, 2), (4, 5), (7, 10), (17, 20)])
def test_the_rule_is_dice_and_tanimoto_at_p_over_d(p: int, d: int) -> None:
    rng = random.Random(100 * p + d)
    rows = [_vector(rng, rng.choice((0.05, 0.2, 0.5))) for _ in range(12)]
    # queries near the rows, so both sides of the threshold are hit
    queries = [rows[rng.randrange(12)] ^ _vector(rng, rng.choice((0.0, 0.01, 0.05, 0.2))) for _ in range(30)] + [0]
    threshold = Fraction(p, d)
    for acoef, similarity in ((2 * d, _dice), (p + d, _tanimoto)):
        records, over = popcount_similarity_records(acoef, p, rows, queries, 2**64 - 1)
        expected = {i | (j << 32) for i, q in enumerate(queries) for j, row in enumerate(rows) if similarity(q, row) >= threshold}
        assert records == expected
        assert 0 < len(records) < len(rows) * len(queries)
        assert not over


def test_two_all_zero_vectors_pass() -> None:
    """At acoef = p a pair passes only when c >= pq + pl, which two equal
    non-zero vectors miss."""
    records, _ = popcount_similarity_records(255, 255, [0, 1], [0, 1], 10)
    assert records == {0}


def test_the_limit_is_exceeded_by_one_more_record() -> None:
    rows = [0, 0, 0]
    queries = [0, 0]
    assert popcount_similarity_records(4, 1, rows, queries, 6) == (frozenset(i | (j << 32) for i in range(2) for j in range(3)), False)
    assert popcount_similarity_records(4, 1, rows, queries, 5)[1]
    assert popcount_similarity_records(4, 1, rows, [1 << 5], 0) == (frozenset(), False)


def test_out_of_range_inputs_are_refused() -> None:
    with pytest.raises(ValueError, match="8-bit"):
        popcount_similarity_image(256, 1, [], 0)
    with pytest.raises(ValueError, match="64-bit word"):
        popcount_similarity_records(4, 1, [], [], 1 << 64)
    with pytest.raises(ValueError, match="below 2\\*\\*1024"):
        vector_words([1 << 1024])
    with pytest.raises(ValueError, match="below 2\\*\\*1024"):
        popcount_similarity_records(4, 1, [0], [-1], 0)
