"""Reads of a profile's per-family port settings: switched, routed and disabled."""

from collections.abc import Callable, Iterator, Mapping
from typing import Final

from pyvelo.core.json import Json, is_dict
from pyvelo.manage.bindings.base import Binding, Names, Read, Unrepresentable
from pyvelo.manage.bindings.helpers import built, module_data, rows_at, segment_ids
from pyvelo.manage.bindings.interface_rows import (
    UNMODELLED_TYPES,
    RowContext,
    read_routed,
    read_switched,
)
from pyvelo.manage.bindings.vlans_get import vlan_names
from pyvelo.manage.model.common import lan_ports
from pyvelo.manage.model.profile import Disabled, Interface, ModelSettings
from pyvelo.manage.snapshot import EdgeWire, ProfileWire
from pyvelo.wire.families import FAMILIES, also_stored, ignored, ports

type _Reader = Callable[[str, dict[str, Json], RowContext], Read[Interface]]


def _unmodelled(family: str, row: dict[str, Json]) -> bool:
    known = {port.name for port in ports(family)} | set(also_stored(family))
    return row.get("type") in UNMODELLED_TYPES or row.get("name") in known


def read_ports(
    family: str, block: dict[str, Json], at: RowContext
) -> Iterator[tuple[str, Read[Interface]]]:
    """Each wired and SFP port row of *family*'s settings *block*, or why not."""
    lan = lan_ports(family)
    rows: list[tuple[dict[str, Json], _Reader]] = [
        *((row, read_switched) for row in rows_at(block, "lan", "interfaces")),
        *((row, read_routed) for row in rows_at(block, "routedInterfaces")),
    ]
    seen: set[str] = set()
    for row, read in rows:
        port = row.get("name")
        label = f"models.{family} port {port}"
        if not isinstance(port, str) or port not in lan:
            if not _unmodelled(family, row):
                reason = f"{label}: no {family} port has this name"
                yield str(port), Unrepresentable(reason)
        elif port in seen:
            yield port, Unrepresentable(f"{label}: listed twice")
        else:
            seen.add(port)
            disabled = row.get("disabled") is True
            yield port, Disabled(mode="disabled") if disabled else read(label, row, at)


def _family(family: str, block: dict[str, Json], at: RowContext) -> Read[ModelSettings]:
    lan = lan_ports(family)
    found: dict[str, Interface] = {}
    for port, interface in read_ports(family, block, at):
        if isinstance(interface, Unrepresentable):
            return interface
        found[port] = interface
    if missing := [port for port in lan if port not in found]:
        return Unrepresentable(f"models.{family}: no row for {', '.join(missing)}")
    return built(
        f"models.{family}",
        lambda: ModelSettings(interfaces={port: found[port] for port in lan}),
    )


def row_context(wire: ProfileWire) -> RowContext:
    """The names the port rows of *wire* refer to by ID."""
    return RowContext(vlan_names(wire), segment_ids(wire))


def _models(wire: ProfileWire, names: Names) -> Read[dict[str, ModelSettings]]:
    """The profile's port settings by family; one unreadable family holds them all."""
    del names
    models = module_data(wire, "deviceSettings").get("models")
    blocks = models if is_dict(models) else {}
    if unknown := sorted(set(blocks) - FAMILIES):
        return Unrepresentable(f"models: no known device family {', '.join(unknown)}")
    at = row_context(wire)
    found: dict[str, ModelSettings] = {}
    for family, block in sorted(blocks.items()):
        if ignored(family) is not None:
            continue
        settings = _family(family, block if is_dict(block) else {}, at)
        if isinstance(settings, Unrepresentable):
            return settings
        found[family] = settings
    return found


INTERFACES: Final = Binding[ProfileWire, dict[str, ModelSettings]](
    "models", _models, "deviceSettings"
)


def edge_profile_ports(
    wire: EdgeWire, names: Names, family: str
) -> Read[Mapping[str, Interface]]:
    """The ports of *wire*'s profile for *family*, or why they cannot be read."""
    models = INTERFACES.get(wire.profile, names) if wire.profile else None
    if models is None or isinstance(models, Unrepresentable):
        return Unrepresentable("the profile's ports cannot be read")
    if family not in models:
        return Unrepresentable(f"the profile has no {family} ports")
    return models[family].interfaces
