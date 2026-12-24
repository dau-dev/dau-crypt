"""Each of this package's cores against its golden in its cocotb bench, on
Verilator."""

from __future__ import annotations

from pathlib import Path

import pytest
from dau_core.config import load_config
from dau_core.registry import core, core_group, loaded_cores
from dau_sim.integrations.verilator import find_verilator

pytestmark = pytest.mark.skipif(find_verilator() is None, reason="verilator not found")

load_config(["+dau-crypt=cores"])
CORES = sorted(name for name in loaded_cores() if core_group(name) == "dau-crypt")


@pytest.mark.parametrize("name", CORES)
def test_core(tmp_path: Path, name: str) -> None:
    cocotb_integration = pytest.importorskip("dau_sim.integrations.cocotb", reason="dau-sim cocotb integration not installed")
    definition = core(name)
    assert definition.bench is not None, name
    cocotb_integration.run_cocotb_testbench(
        sources=(definition.source_path(),),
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
    )
