"""This package's cores and tiles compose into dau-core's registry as the
``dau-crypt`` group, and each core declares the parameters of its HDL."""

from __future__ import annotations

import re
from importlib.util import find_spec

import pytest

from dau_crypt.golden import hmac_sha256, keccak, popcount_similarity, sha256

CORES = {
    "sha256": sha256,
    "sha256-two-block": sha256,
    "hmac-sha256": hmac_sha256,
    "keccak256": keccak,
    "sha3-256": keccak,
    "popcount-similarity": popcount_similarity,
}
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
    "popcount-similarity": (),
}
# the tiles, each with the core it puts behind a host expression
TILES = {"sha256-digest": "sha256", "hmac-sha256-digest": "hmac-sha256"}
# cores with no synthesis point yet: they price no design until measured, and
# this set only shrinks
UNMEASURED: frozenset[str] = frozenset({"popcount-similarity"})


def test_the_group_composes_from_the_installed_entry_point() -> None:
    """The ``hydra.lernaplugins`` entry point puts the group on the search
    path, and hydra honours it only when lerna is installed. Without it
    ``+dau-crypt=cores`` composes to the plain string ``cores`` and loads
    nothing."""
    from dau_core.config import compose_config
    from omegaconf import OmegaConf

    composed = compose_config(["+dau-crypt=cores"]).cfg
    assert OmegaConf.is_dict(composed["dau-crypt"]), composed["dau-crypt"]
    assert set(CORES) | set(SHARED) | set(TILES) == set(composed["dau-crypt"])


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


@pytest.mark.parametrize("name", sorted(TILES))
def test_a_tile_maps_a_column_through_its_core_as_the_host_expression_does(name: str) -> None:
    """The tile's shape is the host expression as a query writes it. The
    column is the whole record its core reads and the core's output record
    is the result, so the tile wires no config port."""
    import polars as pl
    from dau_core.config import load_config
    from dau_core.registry import contributed_tiles, core
    from dau_core.tiles import InputSource

    import dau_crypt

    load_config(["+dau-crypt=cores"])
    declared = contributed_tiles()[name]
    (shape,) = declared.expressions
    (used,) = declared.cores
    assert used.core == TILES[name] and core(used.core).golden_callable() is not None
    arguments = dict.fromkeys(declared.arguments, b"a key")
    assert shape.evaluate(**arguments).meta.eq(getattr(dau_crypt, used.core.replace("-", "_"))(pl.col("message"), **arguments))
    assert used.taken("message").source is InputSource.ROW_RECORD
    assert used.output is not None and used.output.record
    assert used.parameters() == ()
    # an argument is no part of the design: a function turns it into what a
    # job sets the core's ports to
    assert set(used.wired_ports()) == {port for argument in declared.arguments for port in used.taken(argument).ports}
    assert all(used.taken(argument).function is not None for argument in declared.arguments)
    assert set(used.wired_ports()) <= set(core(used.core).job_config)


def test_the_keyed_tile_sets_the_key_s_two_states_for_a_job() -> None:
    """The key is an argument of the host expression. The core takes its
    two midstates, on ports a job sets, and the tile names the function
    that computes them: the key is in no design."""
    import hashlib
    import hmac

    from dau_core.config import load_config
    from dau_core.registry import contributed_tiles, core

    load_config(["+dau-crypt=cores"])
    (used,) = contributed_tiles()["hmac-sha256-digest"].cores
    definition = core(used.core)
    assert definition.job_config == ("cfg_inner", "cfg_outer")
    assert dict(definition.config_widths) == {"cfg_inner": 256, "cfg_outer": 256}
    for key in (b"k", bytes(range(32)), bytes(range(100))):
        states = used.taken("key").job_values(key)
        assert tuple(states) == definition.job_config
        assert states == dict(zip(definition.job_config, hmac_sha256.hmac_sha256_midstates(key), strict=True))
        message = b"sixteen byte msg"
        assert definition.golden_callable()(message, states["cfg_inner"], states["cfg_outer"]) == hmac.new(key, message, hashlib.sha256).digest()
