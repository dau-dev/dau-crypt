"""Each of this package's cores against its golden in its cocotb bench, on
Verilator."""

from __future__ import annotations

from pathlib import Path

import pytest
from dau_core.config import load_config
from dau_core.cores import CoreKind
from dau_core.registry import core, core_group, loaded_cores, sources_for
from dau_sim.integrations.verilator import find_verilator

pytestmark = pytest.mark.skipif(find_verilator() is None, reason="verilator not found")

load_config(["+dau-crypt=cores"])
# the operators: the row stage they share is simulated inside each
CORES = sorted(name for name, definition in loaded_cores().items() if core_group(name) == "dau-crypt" and definition.kind is CoreKind.OPERATOR)


def _core(tmp_path: Path, name: str, parameters: dict[str, int] | None = None) -> None:
    cocotb_integration = pytest.importorskip("dau_sim.integrations.cocotb", reason="dau-sim cocotb integration not installed")
    definition = core(name)
    assert definition.bench is not None, name
    cocotb_integration.run_cocotb_testbench(
        sources=sources_for(name),
        hdl_toplevel=definition.module,
        test_module=definition.bench,
        build_dir=tmp_path / definition.module,
        results_xml=tmp_path / f"{definition.module}-cocotb-results.xml",
        build_args=(
            "--timing",
            "-Wno-fatal",
            "-Werror-USERFATAL",
            "-Werror-SELRANGE",
            "-Werror-MULTIDRIVEN",
            "--output-split",
            "0",
        ),
        parameters=parameters,
    )


@pytest.mark.parametrize("name", CORES)
def test_core(tmp_path: Path, name: str) -> None:
    _core(tmp_path, name)


@pytest.mark.parametrize(("key_words", "digest_words"), [(1, 1), (3, 2), (6, 4)])
def test_sha256_shapes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, key_words: int, digest_words: int) -> None:
    """The shortest key and digest, an odd middle shape, and the longest key
    that pads into one block with the whole digest."""
    monkeypatch.setenv("DAU_SHA256_KEY_WORDS", str(key_words))
    monkeypatch.setenv("DAU_SHA256_DIGEST_WORDS", str(digest_words))
    _core(tmp_path, "sha256", {"KEY_WORDS": key_words, "DIGEST_WORDS": digest_words})


@pytest.mark.parametrize(("key_words", "digest_words"), [(1, 1), (3, 2), (5, 3), (6, 4)])
def test_hmac_sha256_shapes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, key_words: int, digest_words: int) -> None:
    """Each digest width from one word to four, from the shortest message to
    the longest that pads into one block."""
    monkeypatch.setenv("DAU_HMAC_SHA256_KEY_WORDS", str(key_words))
    monkeypatch.setenv("DAU_HMAC_SHA256_DIGEST_WORDS", str(digest_words))
    _core(tmp_path, "hmac-sha256", {"KEY_WORDS": key_words, "DIGEST_WORDS": digest_words})


@pytest.mark.parametrize(("name", "key_words", "digest_words"), [("keccak256", 1, 1), ("sha3-256", 5, 2), ("keccak256", 16, 3), ("sha3-256", 16, 4)])
def test_keccak_shapes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, key_words: int, digest_words: int) -> None:
    """Each digest width from one word to four, from the shortest key to the
    longest that pads into one block."""
    monkeypatch.setenv("DAU_KECCAK_KEY_WORDS", str(key_words))
    monkeypatch.setenv("DAU_KECCAK_DIGEST_WORDS", str(digest_words))
    _core(tmp_path, name, {"KEY_WORDS": key_words, "DIGEST_WORDS": digest_words})


@pytest.mark.parametrize(("key_words", "digest_words"), [(7, 1), (11, 2), (14, 3)])
def test_sha256_two_block_shapes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, key_words: int, digest_words: int) -> None:
    """The shortest key that needs two blocks, an odd middle shape, and the
    longest key that pads into two blocks, with each digest width the default
    shape does not cover."""
    monkeypatch.setenv("DAU_SHA256_TWO_BLOCK_KEY_WORDS", str(key_words))
    monkeypatch.setenv("DAU_SHA256_TWO_BLOCK_DIGEST_WORDS", str(digest_words))
    _core(tmp_path, "sha256-two-block", {"KEY_WORDS": key_words, "DIGEST_WORDS": digest_words})


@pytest.mark.parametrize(("k", "g", "rows"), [(8, 4, 64), (8, 8, 256), (16, 8, 64), (16, 16, 256)])
def test_popcount_similarity_shapes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, k: int, g: int, rows: int) -> None:
    """One hit group and several, at two tile depths. At K 8 and 256 rows a
    full tile's compare takes longer than the group's input."""
    monkeypatch.setenv("DAU_POPCOUNT_SIMILARITY_K", str(k))
    monkeypatch.setenv("DAU_POPCOUNT_SIMILARITY_G", str(g))
    monkeypatch.setenv("DAU_POPCOUNT_SIMILARITY_ROWS", str(rows))
    _core(tmp_path, "popcount-similarity", {"K": k, "G": g, "ROWS": rows})
