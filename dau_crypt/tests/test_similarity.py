import json
import pickle
import random
from fractions import Fraction

import polars as pl
import pytest
from polars.plugins import register_plugin_function

import dau_crypt
from dau_crypt.expressions import _library
from dau_crypt.golden.similarity import dice_matches as golden

ENGINES = ["in-memory", "streaming"]
THRESHOLDS = [(Fraction(1, 127), 1, 127), (0.5, 1, 2), (0.75, 3, 4), (0.8, 4, 5), (Fraction(2, 3), 2, 3), (1, 1, 1)]


def _filter(bits: int) -> bytes:
    return bits.to_bytes(128, "little")


def _near(rng: random.Random, value: bytes, flips: int) -> bytes:
    bits = int.from_bytes(value, "little")
    for _ in range(flips):
        bits ^= 1 << rng.randrange(1024)
    return _filter(bits)


def _data(seed: int = 0) -> tuple[list[bytes | None], list[bytes]]:
    """A library of 600 filters at about 25% density, which is two tiles of
    256 and a tail, and queries of which some are near library rows."""
    rng = random.Random(seed)
    library = [_filter(rng.getrandbits(1024) & rng.getrandbits(1024)) for _ in range(600)]
    queries: list[bytes | None] = [_filter(rng.getrandbits(1024) & rng.getrandbits(1024)) for _ in range(40)]
    queries += [_near(rng, library[rng.randrange(600)], rng.randrange(80)) for _ in range(40)]
    queries += [library[0], library[599], _filter(0), None]
    return queries, library + [_filter(0)]


def _expected(queries: list[bytes | None], library: list[bytes], numerator: int, denominator: int) -> list[list[int] | None]:
    present = golden([query for query in queries if query is not None], library, numerator, denominator)
    return [None if query is None else present.pop(0) for query in queries]


@pytest.mark.parametrize("engine", ENGINES)
@pytest.mark.parametrize(("threshold", "numerator", "denominator"), THRESHOLDS, ids=[str(case[0]) for case in THRESHOLDS])
def test_the_matches_are_the_golden(engine, threshold, numerator, denominator) -> None:
    queries, library = _data()
    expected = _expected(queries, library, numerator, denominator)
    assert any(expected[40:80]), "the queries near library rows match something"
    frame = pl.LazyFrame({"q": pl.Series(queries, dtype=pl.Binary)})
    out = frame.select(dau_crypt.dice_matches("q", pl.Series(library, dtype=pl.Binary), threshold)).collect(engine=engine).to_series()
    assert out.name == "q" and out.dtype == pl.List(pl.UInt32)
    assert out.to_list() == expected


@pytest.mark.parametrize("engine", ENGINES)
def test_select_with_columns_and_filter(engine) -> None:
    queries, library = _data(1)
    expected = _expected(queries, library, 3, 4)
    frame = pl.LazyFrame({"q": pl.Series(queries, dtype=pl.Binary), "id": range(len(queries))})
    matches = dau_crypt.dice_matches(pl.col("q"), pl.Series(library, dtype=pl.Binary), 0.75)
    assert frame.select(matches.alias("m")).collect(engine=engine)["m"].to_list() == expected
    out = frame.with_columns(m=matches).collect(engine=engine)
    assert out.columns == ["q", "id", "m"] and out["m"].to_list() == expected
    out = frame.filter(pl.col("id") % 3 == 0).select("id", matches).collect(engine=engine)
    assert out["q"].to_list() == expected[::3]


@pytest.mark.parametrize("engine", ENGINES)
def test_a_column_longer_than_the_library_in_many_morsels(engine) -> None:
    queries, library = _data(2)
    expected = _expected(queries, library, 4, 5)
    frame = pl.LazyFrame({"q": pl.Series(queries * 300, dtype=pl.Binary)})
    out = frame.select(dau_crypt.dice_matches("q", pl.Series(library, dtype=pl.Binary), 0.8)).collect(engine=engine)
    assert out["q"].to_list() == expected * 300


def test_the_result_explodes_to_query_library_pairs() -> None:
    queries, library = _data(3)
    expected = _expected(queries, library, 3, 4)
    frame = pl.DataFrame({"id": range(len(queries)), "q": pl.Series(queries, dtype=pl.Binary)})
    pairs = frame.select("id", row=dau_crypt.dice_matches("q", pl.Series(library, dtype=pl.Binary), 0.75)).explode("row").drop_nulls()
    assert sorted(pairs.iter_rows()) == [(query, row) for query, rows in enumerate(expected) if rows for row in rows]


def test_two_all_zero_filters_match() -> None:
    zero, one = _filter(0), _filter(1)
    frame = pl.DataFrame({"q": pl.Series([zero, one], dtype=pl.Binary)})
    out = frame.select(dau_crypt.dice_matches("q", pl.Series([one, zero, zero], dtype=pl.Binary), 1))
    assert out["q"].to_list() == [[1, 2], [0]]


def test_an_empty_column_or_library() -> None:
    library = pl.Series(_data()[1], dtype=pl.Binary)
    out = pl.DataFrame({"q": pl.Series([], dtype=pl.Binary)}).select(dau_crypt.dice_matches("q", library, 0.75)).to_series()
    assert out.dtype == pl.List(pl.UInt32) and out.len() == 0
    frame = pl.DataFrame({"q": pl.Series([_filter(0), None], dtype=pl.Binary)})
    out = frame.select(dau_crypt.dice_matches("q", pl.Series([], dtype=pl.Binary), 0.75))
    assert out["q"].to_list() == [[], None]


def test_a_null_in_the_library_is_refused() -> None:
    frame = pl.DataFrame({"q": pl.Series([_filter(0)], dtype=pl.Binary)})
    with pytest.raises(pl.exceptions.ComputeError, match="dau_crypt.dice_matches takes a library with no nulls"):
        frame.select(dau_crypt.dice_matches("q", pl.Series([_filter(0), None], dtype=pl.Binary), 0.75))


@pytest.mark.parametrize("length", [0, 127, 129, 256])
def test_a_filter_of_another_length_is_refused(length: int) -> None:
    good, bad = pl.Series([_filter(0)], dtype=pl.Binary), pl.Series([bytes(length)], dtype=pl.Binary)
    message = f"dau_crypt.dice_matches compares filters of 128 bytes, not a {{}} value of {length} bytes"
    with pytest.raises(pl.exceptions.ComputeError, match=message.format("column")):
        pl.DataFrame({"q": bad}).select(dau_crypt.dice_matches("q", good, 0.75))
    with pytest.raises(pl.exceptions.ComputeError, match=message.format("library")):
        pl.DataFrame({"q": good}).select(dau_crypt.dice_matches("q", bad, 0.75))


def test_another_dtype_is_refused() -> None:
    good = pl.Series([_filter(0)], dtype=pl.Binary)
    with pytest.raises(pl.exceptions.ComputeError, match="dau_crypt.dice_matches compares Binary filters, not a column of i32"):
        pl.DataFrame({"q": pl.Series([1], dtype=pl.Int32)}).select(dau_crypt.dice_matches("q", good, 0.75))
    with pytest.raises(pl.exceptions.ComputeError, match="dau_crypt.dice_matches compares Binary filters, not a library of str"):
        pl.DataFrame({"q": good}).select(dau_crypt.dice_matches("q", pl.Series(["x" * 128]), 0.75))


@pytest.mark.parametrize(
    "threshold",
    [0, 0.0, -0.5, 1.5, Fraction(0), Fraction(-1, 2), Fraction(128, 127), Fraction(1, 128), 0.1234, 1e-9, float("nan"), float("inf"), "0.75", True],
)
def test_a_bad_threshold_is_rejected(threshold) -> None:
    with pytest.raises(ValueError, match=r"the threshold must be a fraction P/D with 0 < P/D <= 1 and D <= 127"):
        dau_crypt.dice_matches("q", pl.Series([], dtype=pl.Binary), threshold)


def _plugin(lazy: pl.LazyFrame) -> dict:
    found = []

    def walk(node) -> None:
        if isinstance(node, dict):
            if "FfiPlugin" in node:
                found.append(node["FfiPlugin"])
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(json.loads(lazy.serialize(format="json")))
    (plugin,) = found
    return plugin


@pytest.mark.filterwarnings("ignore:'json' serialization format")
@pytest.mark.parametrize(
    ("threshold", "numerator", "denominator"),
    [
        (0.75, 3, 4),
        (0.8, 4, 5),
        (1 / 3, 1, 3),
        (1, 1, 1),
        (1.0, 1, 1),
        (Fraction(6, 8), 3, 4),
        (Fraction(1, 127), 1, 127),
        (Fraction(126, 127), 126, 127),
    ],
)
def test_a_threshold_is_passed_as_its_fraction(threshold, numerator, denominator) -> None:
    lazy = pl.LazyFrame({"q": pl.Series([_filter(0)], dtype=pl.Binary)})
    plugin = _plugin(lazy.select(dau_crypt.dice_matches("q", pl.Series([_filter(0)], dtype=pl.Binary), threshold)))
    assert plugin["symbol"] == "dice_matches"
    assert pickle.loads(bytes(plugin["kwargs"])) == {"numerator": numerator, "denominator": denominator}


@pytest.mark.parametrize(("numerator", "denominator"), [(0, 4), (5, 4), (1, 0), (1, 128)])
def test_the_plugin_rejects_a_ratio_outside_the_rule(numerator: int, denominator: int) -> None:
    filters = pl.Series([bytes(128)], dtype=pl.Binary)
    call = register_plugin_function(
        plugin_path=_library(),
        function_name="dice_matches",
        args=["q", pl.lit(filters).implode()],
        kwargs={"numerator": numerator, "denominator": denominator},
        is_elementwise=True,
    )
    with pytest.raises(pl.exceptions.ComputeError, match="takes a threshold P/D with 0 < P/D <= 1 and D <= 127"):
        pl.DataFrame({"q": filters}).select(call)
