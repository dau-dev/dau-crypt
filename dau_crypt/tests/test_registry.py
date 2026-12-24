"""This package's cores and tiles compose into dau-core's registry as the
``dau-crypt`` group."""

from __future__ import annotations


def test_the_group_composes_from_the_installed_entry_point() -> None:
    """The ``hydra.lernaplugins`` entry point puts the group on the search
    path, and hydra honours it only when lerna is installed. Without it
    ``+dau-crypt=cores`` composes to the plain string ``cores`` and loads
    nothing."""
    from dau_core.config import compose_config
    from omegaconf import OmegaConf

    composed = compose_config(["+dau-crypt=cores"]).cfg
    assert OmegaConf.is_dict(composed["dau-crypt"]), composed["dau-crypt"]
