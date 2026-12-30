"""Hiding the secrets in configuration modules before anything reads them."""

import dataclasses
from collections.abc import Mapping

from pyvelo.core.json import Json
from pyvelo.core.masking import masked_object
from pyvelo.manage.snapshot import EdgeWire, ProfileWire


def masked_modules(
    modules: Mapping[str, dict[str, Json]],
) -> dict[str, dict[str, Json]]:
    """A copy of *modules*, by name, with `***` for each secret."""
    return {name: masked_object(module) for name, module in modules.items()}


def masked_profile(wire: ProfileWire) -> ProfileWire:
    """*wire* with its secrets hidden."""
    return dataclasses.replace(wire, modules=masked_modules(wire.modules))


def masked_edge(wire: EdgeWire) -> EdgeWire:
    """*wire* and its profile with their secrets hidden."""
    return dataclasses.replace(
        wire,
        modules=masked_modules(wire.modules),
        profile=None if wire.profile is None else masked_profile(wire.profile),
    )
