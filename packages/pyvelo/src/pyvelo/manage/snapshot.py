"""What one VCO read holds: profiles, edges and objects, as raw JSON."""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Literal

from pyvelo.client.enums.enterprise import ObjectGroupType
from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.manage.ownership import ObjectGroupKind
from pyvelo.wire.families import family_of

PROFILE_RECORD: Final = frozenset(
    {"id", "logicalId", "name", "configurationType", "schemaVersion"}
)
EDGE_RECORD: Final = frozenset(
    {
        "id",
        "logicalId",
        "name",
        "modelNumber",
        "deviceFamily",
        "activationState",
        "edgeState",
        "licenses",
        "ha",
        "haState",
    }
)
HA_BLOCK: Final = frozenset({"type"})
LICENCE: Final = frozenset({"id", "name"})
OBJECT_ROW: Final = frozenset(
    {"id", "logicalId", "name", "type", "object", "edgeId", "parentGroupId", "data"}
)
OBJECT_GROUP_TYPES: Final[Mapping[ObjectGroupKind, ObjectGroupType]] = {
    "AddressGroup": ObjectGroupType.ADDRESS_GROUP,
    "ServiceGroup": ObjectGroupType.PORT_GROUP,
}
"""The VCO object group type of each object group kind."""
type Module = Literal["deviceSettings", "QOS", "firewall", "WAN"]
MODULE_NAMES: Final[Mapping[Module, str]] = {
    "deviceSettings": "device settings",
    "QOS": "business policy",
    "firewall": "firewall",
    "WAN": "WAN links",
}
"""What a VeloCloud user calls each module; for text a person reads, never the wire."""

PROFILE_MODULES: Final[frozenset[Module]] = frozenset(
    {"deviceSettings", "QOS", "firewall"}
)
type RuleModule = Literal["firewall", "QOS"]
RULE_MODULES: Final[tuple[RuleModule, ...]] = ("firewall", "QOS")
EDGE_MODULES: Final[frozenset[Module]] = frozenset({"deviceSettings", "firewall"})
EDGE_MODULES_IF_PRESENT: Final[frozenset[Module]] = frozenset({"QOS", "WAN"})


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
    """Profiles, edges and object groups by name, services, the catalogue, names."""

    profiles: Mapping[str, ProfileWire]
    edges: Mapping[str, EdgeWire]
    address_groups: Mapping[str, dict[str, Json]]
    service_groups: Mapping[str, dict[str, Json]]
    services: tuple[dict[str, Json], ...]
    applications: Mapping[int, str]
    """Application names by application ID."""
    categories: Mapping[int, str]
    """Application category names by category ID."""
    application_categories: Mapping[int, int]
    """Each application's own category ID, by application ID."""
    edge_names: Mapping[str, str]
    """Every listed edge's name by logical ID, read or not."""
    address_group_names: Mapping[str, str]
    """Every listed address group's name by logical ID, read or not."""
    service_group_names: Mapping[str, str]
    """Every listed service group's name by logical ID, read or not."""
    edge_families: Mapping[str, str]
    """Every listed edge's device family by edge name, read or not."""
    enterprise_id: int | None = None
    """The enterprise the snapshot was read from, when read from a VCO."""
    release: str | None = None
    """The VCO's release, such as ``7.0.1.2``, when read from a VCO."""
    raw: "Snapshot | None" = None
    """The read before `identity.followed` followed renames; a `replace` keeps it."""

    @property
    def object_groups(self) -> Mapping[ObjectGroupKind, Mapping[str, dict[str, Json]]]:
        """The object groups of each kind, by name."""
        return {
            "AddressGroup": self.address_groups,
            "ServiceGroup": self.service_groups,
        }

    @property
    def as_read(self) -> "Snapshot":
        """The snapshot as the VCO showed it, before any rename was followed."""
        return self if self.raw is None else self.raw


NOTHING_READ: Final = Snapshot({}, {}, {}, {}, (), {}, {}, {}, {}, {}, {}, {})
"""What an offline plan reads: nothing, and no release."""


def _object(value: Json) -> dict[str, Json]:
    if not is_dict(value):
        raise TypeError(f"expected a JSON object, got {value!r}")
    return value


def _rows(value: Json) -> list[dict[str, Json]]:
    if not is_list(value):
        raise TypeError(f"expected a JSON array, got {value!r}")
    return [_object(row) for row in value]


def _kept(row: Mapping[str, Json], keys: frozenset[str]) -> dict[str, Json]:
    return {key: value for key, value in row.items() if key in keys}


def vco_id(row: Mapping[str, Json]) -> int:
    """The VCO ID of a record or object row."""
    found = row["id"]
    if not isinstance(found, int):
        raise TypeError(f"expected an integer id, got {found!r}")
    return found


def vco_name(row: Mapping[str, Json]) -> str:
    """The name of a record or object row."""
    return str(row["name"])


def modules_by_name(rows: Iterable[Json]) -> dict[str, dict[str, Json]]:
    """Module rows, by module name."""
    return by_name(map(_object, rows))


def _shown(names: Iterable[Module]) -> str:
    return ", ".join(MODULE_NAMES[name] for name in sorted(names))


def _named(
    modules: Mapping[str, dict[str, Json]], names: frozenset[Module]
) -> dict[str, dict[str, Json]]:
    """The modules *names*; ValueError when one is missing."""
    missing: list[Module] = [n for n in names if n not in modules]
    if missing:
        raise ValueError(f"its configuration lacks module {_shown(missing)}")
    return {name: modules[name] for name in names}


def _required(
    modules: Mapping[str, dict[str, Json]], names: frozenset[Module]
) -> dict[str, dict[str, Json]]:
    found = _named(modules, names)
    empty: list[Module] = [n for n in names if not is_dict(found[n].get("data"))]
    if empty:
        raise ValueError(f"its module {_shown(empty)} holds no data object")
    return found


def profile_wire(
    record: Mapping[str, Json], modules: Mapping[str, dict[str, Json]]
) -> ProfileWire:
    """A profile from its record and the modules read; ValueError if one is missing."""
    return ProfileWire(
        _kept(record, PROFILE_RECORD), _required(modules, PROFILE_MODULES)
    )


def edge_wire(
    record: Mapping[str, Json],
    modules: Mapping[str, dict[str, Json]],
    profile: ProfileWire | None,
) -> EdgeWire:
    """An edge from its record, modules and profile; ValueError if a module is gone."""
    kept = _kept(record, EDGE_RECORD)
    if "licenses" in kept:
        kept["licenses"] = [_kept(row, LICENCE) for row in _rows(kept["licenses"])]
    if is_dict(block := kept.get("ha")):
        kept["ha"] = _kept(block, HA_BLOCK)
    own = _required(modules, EDGE_MODULES) | {
        name: modules[name] for name in EDGE_MODULES_IF_PRESENT if name in modules
    }
    return EdgeWire(kept, own, profile)


def _listed_modules(configuration: Mapping[str, Json]) -> dict[str, dict[str, Json]]:
    if "modules" not in configuration:
        raise ValueError(
            f"configuration {configuration.get('name')!r} lists no modules"
        )
    return modules_by_name(_rows(configuration["modules"]))


def profile_rule_modules(row: Mapping[str, Json]) -> dict[str, dict[str, Json]]:
    """The modules with rules of a profile listed with its modules and their refs."""
    modules = _required(_listed_modules(row), frozenset(RULE_MODULES))
    without: list[Module] = [
        name for name in RULE_MODULES if not is_dict(modules[name].get("refs"))
    ]
    if without:
        raise ValueError(f"its module {_shown(without)} holds no references")
    return modules


def edge_rule_modules(row: Mapping[str, Json]) -> dict[str, dict[str, Json]]:
    """The modules with rules that an edge listed with its configuration has of its own.

    One that is listed as not the edge's own is left out: it has no such rules.
    """
    configuration = row.get("configuration")
    listed = configuration.get("enterprise") if is_dict(configuration) else None
    if not is_dict(listed):
        raise ValueError("its configuration is not in the answer")
    modules = _named(_listed_modules(listed), frozenset(RULE_MODULES))
    own: dict[str, dict[str, Json]] = {}
    for name in RULE_MODULES:
        module = modules[name]
        if is_dict(data := module.get("edgeSpecificData")):
            own[name] = {"data": data}
        elif module.get("isEdgeSpecific") != 0:
            raise ValueError(f"its module {MODULE_NAMES[name]} holds no data object")
    return own


def edge_from_stack(
    record: Mapping[str, Json],
    stack: Sequence[Mapping[str, Json]],
    profiles: Mapping[str, ProfileWire],
) -> EdgeWire:
    """An edge from its record and configuration stack.

    Its profile is the one in *profiles* of that name, else the stack's.
    """
    match stack:
        case [own, profile]:
            pass
        case _:
            raise ValueError(
                f"its configuration stack holds {len(stack)} configurations"
            )
    found = profiles.get(vco_name(profile))
    if found is None:
        found = profile_wire(profile, _listed_modules(profile))
    return edge_wire(record, _listed_modules(own), found)


def by_name(rows: Iterable[dict[str, Json]]) -> dict[str, dict[str, Json]]:
    """Object rows, by name."""
    return {vco_name(row): row for row in rows}


def names_by_logical_id(rows: Iterable[Mapping[str, Json]]) -> dict[str, str]:
    """Each row's name, by its logical ID."""
    return {str(row["logicalId"]): vco_name(row) for row in rows}


def edge_record_family(row: Mapping[str, Json]) -> str:
    """The device family an edge row's model number names; an unknown one is its own."""
    return family_of(str(row.get("modelNumber")))


def families_by_name(rows: Iterable[Mapping[str, Json]]) -> dict[str, str]:
    """Each edge row's device family, by its name."""
    return {vco_name(row): edge_record_family(row) for row in rows}


def object_rows(rows: Iterable[Json]) -> list[dict[str, Json]]:
    """Object rows, each keeping what the read uses."""
    return [_kept(_object(row), OBJECT_ROW) for row in rows]


def _modules(entry: dict[str, Json]) -> dict[str, dict[str, Json]]:
    return {name: _object(module) for name, module in _object(entry["modules"]).items()}


def snapshot_from_json(
    stage: Mapping[str, Json],
    applications: Mapping[int, str],
    categories: Mapping[int, str],
    application_categories: Mapping[int, int],
) -> Snapshot:
    """A snapshot from *stage*, with modules inlined in its entries."""
    profiles = {
        name: profile_wire(_object(entry["record"]), _modules(entry))
        for name, entry in (
            (n, _object(e)) for n, e in _object(stage["profiles"]).items()
        )
    }
    edges: dict[str, EdgeWire] = {}
    for name, value in _object(stage["edges"]).items():
        entry = _object(value)
        profile = entry.get("profile")
        edges[name] = edge_wire(
            _object(entry["record"]),
            _modules(entry),
            profiles[profile] if isinstance(profile, str) else None,
        )
    groups = object_rows(_rows(stage["address_groups"]))
    service_groups = object_rows(_rows(stage["service_groups"]))
    return Snapshot(
        profiles=profiles,
        edges=edges,
        address_groups=by_name(groups),
        service_groups=by_name(service_groups),
        services=tuple(object_rows(_rows(stage["services"]))),
        applications=dict(applications),
        categories=dict(categories),
        application_categories=dict(application_categories),
        edge_names=names_by_logical_id(edge.record for edge in edges.values()),
        address_group_names=names_by_logical_id(groups),
        service_group_names=names_by_logical_id(service_groups),
        edge_families=families_by_name(edge.record for edge in edges.values()),
    )
