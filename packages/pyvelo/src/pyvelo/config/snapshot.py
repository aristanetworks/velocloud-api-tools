"""What one VCO read holds: profiles, edges and objects, as raw JSON."""

from collections.abc import Mapping
from dataclasses import dataclass

from pyvelo.core.json import Json, is_dict, is_list


@dataclass(frozen=True)
class ProfileWire:
    """A profile's record and its modules, by module name."""

    record: dict[str, Json]
    modules: Mapping[str, dict[str, Json]]


@dataclass(frozen=True)
class EdgeWire:
    """An edge's record, its modules by module name, and its profile."""

    record: dict[str, Json]
    modules: Mapping[str, dict[str, Json]]
    profile: ProfileWire | None


@dataclass(frozen=True)
class Snapshot:
    """Profiles and edges by name, address groups by name, services, applications."""

    profiles: Mapping[str, ProfileWire]
    edges: Mapping[str, EdgeWire]
    address_groups: Mapping[str, dict[str, Json]]
    services: tuple[dict[str, Json], ...]
    applications: Mapping[int, str]


def _object(value: Json) -> dict[str, Json]:
    if not is_dict(value):
        raise TypeError(f"expected a JSON object, got {value!r}")
    return value


def _rows(value: Json) -> list[dict[str, Json]]:
    if not is_list(value):
        raise TypeError(f"expected a JSON array, got {value!r}")
    return [_object(row) for row in value]


def _modules(entry: dict[str, Json]) -> dict[str, dict[str, Json]]:
    return {name: _object(module) for name, module in _object(entry["modules"]).items()}


def snapshot_from_json(
    stage: Mapping[str, Json], applications: Mapping[int, str]
) -> Snapshot:
    """A snapshot from *stage*, with modules inlined in its entries."""
    profiles = {
        name: ProfileWire(_object(entry["record"]), _modules(entry))
        for name, entry in (
            (n, _object(e)) for n, e in _object(stage["profiles"]).items()
        )
    }
    edges: dict[str, EdgeWire] = {}
    for name, value in _object(stage["edges"]).items():
        entry = _object(value)
        profile = entry.get("profile")
        edges[name] = EdgeWire(
            _object(entry["record"]),
            _modules(entry),
            profiles[profile] if isinstance(profile, str) else None,
        )
    groups = _rows(stage["address_groups"])
    return Snapshot(
        profiles=profiles,
        edges=edges,
        address_groups={str(row["name"]): row for row in groups},
        services=tuple(_rows(stage["services"])),
        applications=dict(applications),
    )
