"""This package's cores and tiles compose into dau-core's registry as the
``dau-crypt`` group, and each core declares the parameters of its HDL."""

from __future__ import annotations

import re
from importlib import import_module
from importlib.util import find_spec

import pytest

# dau_crypt.sha256 and dau_crypt.hmac_sha256 name the expressions; these are the golden modules
sha256 = import_module("dau_crypt.sha256")
hmac_sha256 = import_module("dau_crypt.hmac_sha256")
keccak = import_module("dau_crypt.keccak")

CORES = {"sha256": sha256, "sha256-two-block": sha256, "hmac-sha256": hmac_sha256, "keccak256": keccak, "sha3-256": keccak}
# the row stages the cores share, each with the stages it depends on: no
# golden or bench of their own, since each core's bench simulates them
SHARED = {"sha256-rows": (), "digest-rows": (), "keccak-rows": ("digest-rows",)}
# the row stages each core is built on
DEPENDS = {
    "sha256": ("sha256-rows",),
    "sha256-two-block": ("sha256-rows", "digest-rows"),
    "hmac-sha256": ("sha256-rows",),
    "keccak256": ("keccak-rows",),
    "sha3-256": ("keccak-rows",),
}
# cores with no synthesis point yet: they price no design until measured, and
# this set only shrinks
UNMEASURED = frozenset({"sha256-two-block", "keccak256", "sha3-256"})


def test_the_group_composes_from_the_installed_entry_point() -> None:
    """The ``hydra.lernaplugins`` entry point puts the group on the search
    path, and hydra honours it only when lerna is installed. Without it
    ``+dau-crypt=cores`` composes to the plain string ``cores`` and loads
    nothing."""
    from dau_core.config import compose_config
    from omegaconf import OmegaConf

    composed = compose_config(["+dau-crypt=cores"]).cfg
    assert OmegaConf.is_dict(composed["dau-crypt"]), composed["dau-crypt"]
    assert set(CORES) | set(SHARED) == set(composed["dau-crypt"])


@pytest.mark.parametrize("name", sorted(CORES))
def test_the_cores_compose_under_this_packages_group(name: str) -> None:
    from dau_core.config import load_config
    from dau_core.registry import core_group, loaded_cores

    load_config(["+dau-crypt=cores"])
    definition = loaded_cores()[name]
    assert core_group(name) == "dau-crypt"
    assert definition.source_package == "dau_crypt.hdl"
    assert definition.source_path().is_file()
    golden = definition.golden_callable()
    assert golden is getattr(CORES[name], golden.__name__)
    assert definition.bench is not None and find_spec(definition.bench) is not None
    expected = None if name in UNMEASURED else definition.hdl_closure_digest(loaded_cores().get)
    assert definition.measured_from == expected
    assert (definition.resources is None) == (name in UNMEASURED)
    source = definition.source_path().read_text()
    assert set(re.findall(r"parameter\s+int\s+(\w+)", source)) == set(definition.parameters)


def test_the_cores_share_their_row_stages() -> None:
    from dau_core.config import load_config
    from dau_core.registry import core_group, loaded_cores

    load_config(["+dau-crypt=cores"])
    cores = loaded_cores()
    for name, depends in SHARED.items():
        assert core_group(name) == "dau-crypt"
        assert cores[name].depends == depends
        assert cores[name].source_path().is_file()
        source = cores[name].source_path().read_text()
        assert set(re.findall(r"parameter\s+int\s+(\w+)", source)) == set(cores[name].parameters)
    for name in CORES:
        assert cores[name].depends == DEPENDS[name]
