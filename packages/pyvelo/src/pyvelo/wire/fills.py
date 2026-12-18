"""The blocks a UI save adds to a profile module or an edge's rows, per API contract.

Legend:
- contract: the API contract a release keeps, named x.y.z (x.y for 6.1 and 6.4);
  one fill file per contract, named by it.
- level: where in a module a fill's keys go: `top`, `lan`, each entry of
  `segments` or a segment's `vpn` or `dns`, each VLAN row (`vlan`) or routed
  port row (`routed`, `models.routed` for a profile's per-family rows), or an
  object under such a row. A key goes only where its parent object exists and
  the key is absent.
- profile row: the profile's row an edge row inherits, found by VLAN ID; keys
  named in `from_profile_row` take its value when it has one.
"""

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import date
from functools import cache
from importlib.resources import files
from typing import Final, Literal, NamedTuple, TypeIs, get_args

from pyvelo.core.json import Json, copy_json, is_dict, is_list, whole
from pyvelo.wire import resource_json
from pyvelo.wire.routed_rows import (
    IF_PRESENT_BY_ROLE,
    IF_PRESENT_ROUTED,
    LAG_ONLY,
    ROLES,
)

type FilledModule = Literal["deviceSettings", "QOS"]
type EdgeModule = Literal["deviceSettings"]
type Level = Literal[
    "top",
    "lan",
    "segment",
    "segment.vpn",
    "segment.dns",
    "vlan",
    "vlan.dhcp",
    "vlan.ospf",
    "routed",
    "routed.l2",
    "routed.ospf",
    "routed.v6Detail",
    "routed.v6Detail.addressing",
    "routed.v6Detail.ospf",
    "models.routed",
    "models.routed.l2",
    "models.routed.ospf",
    "models.routed.v6Detail",
    "models.routed.v6Detail.addressing",
    "models.routed.v6Detail.ospf",
]
type Contract = tuple[int, ...]
type WirePath = tuple[str, ...]
"""A path into a module's wire data, such as `segments[0]`, `bfd`."""
type Block = tuple[str, ...]
"""A block of a fill named by level, such as `segments.vpn.backHaulEdges`."""
type Blocks = Mapping[Level, Mapping[str, Json]]

FILLED_MODULES: Final[tuple[FilledModule, ...]] = get_args(FilledModule.__value__)
_EDGE_MODULES: Final[tuple[EdgeModule, ...]] = get_args(EdgeModule.__value__)
_LEVELS: Final[tuple[Level, ...]] = get_args(Level.__value__)
_RELEASE: Final = re.compile(r"(\d+)\.(\d+)\.(\d+)\.(\d+)([FM]?)")
_TWO_PART: Final[frozenset[Contract]] = frozenset({(6, 1), (6, 4)})
_FOLDER: Final = files("pyvelo.wire").joinpath("fills")
_FROM_PROFILE_ROW: Final = "from_profile_row"
_FILE_KEYS: Final = frozenset({"release", "captured", "modules"})
_EDGE_KEY: Final = "edge_modules"
# GE and SFP rows store a null clientPrefixDelegation where newer rows hold the object.
_NULL_IS_ABSENT: Final = frozenset({"clientPrefixDelegation"})
_ROUTED_COMMON: Final[Mapping[str, Json]] = {
    key: IF_PRESENT_ROUTED[key]
    for key in ("trusted", "rpf", "evdslModemAttached", "radiusAuthentication")
}
_FROM_ROW_TABLES: Final = _ROUTED_COMMON.keys() | {
    key for keys in IF_PRESENT_BY_ROLE.values() for key in keys
}


class _Place(NamedTuple):
    rows: WirePath = ()
    """The row list the level's parents are under, `*` for each key; none if empty."""
    under: WirePath = ()
    """The object under the module or each row that the keys go into."""
    skips_overrides: bool = False
    """Rows with `override: true` get nothing."""
    matched_by: str | None = None
    """The key that finds a row's profile row, for `from_profile_row` keys."""
    by_role: bool = False
    """Rows also get the common routed keys and those of their role (`wanOverlay`)."""


_VLAN_ROWS: Final = ("lan", "networks")
_ROUTED_ROWS: Final = ("routedInterfaces",)
_MODEL_ROWS: Final = ("models", "*", "routedInterfaces")
_PLACES: Final[Mapping[Level, _Place]] = {
    "top": _Place(),
    "lan": _Place(under=("lan",)),
    "segment": _Place(rows=("segments",)),
    "segment.vpn": _Place(rows=("segments",), under=("vpn",)),
    "segment.dns": _Place(rows=("segments",), under=("dns",)),
    "vlan": _Place(rows=_VLAN_ROWS, skips_overrides=True, matched_by="vlanId"),
    "vlan.dhcp": _Place(rows=_VLAN_ROWS, under=("dhcp",), skips_overrides=True),
    "vlan.ospf": _Place(rows=_VLAN_ROWS, under=("ospf",), skips_overrides=True),
    "routed": _Place(rows=_ROUTED_ROWS, by_role=True),
    "routed.l2": _Place(rows=_ROUTED_ROWS, under=("l2",)),
    "routed.ospf": _Place(rows=_ROUTED_ROWS, under=("ospf",)),
    "routed.v6Detail": _Place(rows=_ROUTED_ROWS, under=("v6Detail",)),
    "routed.v6Detail.addressing": _Place(
        rows=_ROUTED_ROWS, under=("v6Detail", "addressing")
    ),
    "routed.v6Detail.ospf": _Place(rows=_ROUTED_ROWS, under=("v6Detail", "ospf")),
    "models.routed": _Place(rows=_MODEL_ROWS, by_role=True),
    "models.routed.l2": _Place(rows=_MODEL_ROWS, under=("l2",)),
    "models.routed.ospf": _Place(rows=_MODEL_ROWS, under=("ospf",)),
    "models.routed.v6Detail": _Place(rows=_MODEL_ROWS, under=("v6Detail",)),
    "models.routed.v6Detail.addressing": _Place(
        rows=_MODEL_ROWS, under=("v6Detail", "addressing")
    ),
    "models.routed.v6Detail.ospf": _Place(rows=_MODEL_ROWS, under=("v6Detail", "ospf")),
}


@dataclass(frozen=True)
class EdgeFill:
    """The keys a UI save adds to the rows of one edge module."""

    levels: Blocks
    """Per level, each added key and its default value."""
    from_profile_row: frozenset[str]
    """Row keys whose value is the profile row's, when the profile row has one."""


@dataclass(frozen=True)
class Fill:
    """The blocks a UI save adds to profile modules and edge rows, for one contract."""

    release: str
    """The VCO release the blocks were captured on."""
    captured: date
    """The day of the capture."""
    modules: Mapping[FilledModule, Blocks]
    """Per profile module and level, each added key and its default value."""
    edge_modules: Mapping[EdgeModule, EdgeFill]
    """Per edge module, the keys added to its rows."""


class _Gap(NamedTuple):
    level: Level
    path: WirePath
    parent: dict[str, Json]
    key: str
    value: Json


def _is_level(name: str) -> TypeIs[Level]:
    return name in _LEVELS


def is_filled_module(name: str) -> TypeIs[FilledModule]:
    """*name* is a module a fill covers."""
    return name in FILLED_MODULES


def _is_edge_module(name: str) -> TypeIs[EdgeModule]:
    return name in _EDGE_MODULES


def _contract_named(source: str) -> Contract:
    return tuple(int(part) for part in source.removesuffix(".json").split("."))


@cache
def _available() -> frozenset[Contract]:
    return frozenset(
        _contract_named(entry.name)
        for entry in _FOLDER.iterdir()
        if entry.name.endswith(".json")
    )


def contract_of(release: str) -> Contract | None:
    """The API contract a release string names, or None when it names none known."""
    match = _RELEASE.fullmatch(release)
    if match is None:
        return None
    major, minor, patch = int(match[1]), int(match[2]), int(match[3])
    if (major, minor) in _TWO_PART:
        return (major, minor)
    if match[5] != "M":
        return (major, minor, patch)
    earlier = [c for c in _available() if c[:2] == (major, minor) and c[2:] < (patch,)]
    return max(earlier, default=None)


def _levels(source: str, name: str, raw: Mapping[str, Json]) -> Blocks:
    found: dict[Level, Mapping[str, Json]] = {}
    for level, blocks in raw.items():
        if not _is_level(level):
            raise ValueError(f"fill {source}: {name} has no level {level!r}")
        if not is_dict(blocks):
            raise ValueError(f"fill {source}: {name} {level} is not an object")
        if lag_only := sorted(LAG_ONLY & blocks.keys()):
            raise ValueError(f"fill {source}: {name} {level} fills LAG-only {lag_only}")
        if _PLACES[level].by_role and (
            declared := sorted(_FROM_ROW_TABLES & blocks.keys())
        ):
            raise ValueError(
                f"fill {source}: {name} {level} states {declared}, which the"
                " routed row tables declare"
            )
        found[level] = blocks
    return found


def _object(source: str, name: str, raw: Json) -> dict[str, Json]:
    if not is_dict(raw):
        raise ValueError(f"fill {source}: {name} is not an object")
    return raw


def _edge(source: str, name: str, raw: Json) -> EdgeFill:
    held = dict(_object(source, name, raw))
    named = held.pop(_FROM_PROFILE_ROW, [])
    if not is_list(named) or not all(isinstance(key, str) for key in named):
        raise ValueError(f"fill {source}: {name} {_FROM_PROFILE_ROW} is not names")
    keys = frozenset(key for key in named if isinstance(key, str))
    levels = _levels(source, name, held)
    matched = {
        key
        for level, blocks in levels.items()
        if _PLACES[level].matched_by is not None
        for key in blocks
    }
    if unknown := sorted(keys - matched):
        raise ValueError(
            f"fill {source}: {name} {_FROM_PROFILE_ROW} names {unknown}, which no"
            " level with profile rows holds"
        )
    return EdgeFill(levels, keys)


def parse_fill(source: str, raw: Json) -> Fill:
    """The fill that fill file *source*, parsed as *raw*, states, or ValueError."""
    if not is_dict(raw) or not _FILE_KEYS <= raw.keys() <= _FILE_KEYS | {_EDGE_KEY}:
        raise ValueError(f"fill {source}: not release, captured, modules and edges")
    release, captured = raw["release"], raw["captured"]
    if not isinstance(release, str) or not isinstance(captured, str):
        raise TypeError(f"fill {source}: release and captured are not text")
    if contract_of(release) != _contract_named(source):
        raise ValueError(f"fill {source}: release {release} is of another contract")
    modules: dict[FilledModule, Blocks] = {}
    for name, levels in _object(source, "modules", raw["modules"]).items():
        if not is_filled_module(name):
            raise ValueError(f"fill {source}: {name} is not a filled module")
        modules[name] = _levels(source, name, _object(source, name, levels))
    edges: dict[EdgeModule, EdgeFill] = {}
    for name, held in _object(source, _EDGE_KEY, raw.get(_EDGE_KEY, {})).items():
        if not _is_edge_module(name):
            raise ValueError(f"fill {source}: {name} is not a filled edge module")
        edges[name] = _edge(source, name, held)
    return Fill(release, date.fromisoformat(captured), modules, edges)


@cache
def _load(contract: Contract) -> Fill:
    source = ".".join(map(str, contract)) + ".json"
    return parse_fill(source, resource_json("fills", source))


def fill_for(release: str) -> Fill | None:
    """The fill for VCO release *release*, or None when none is known.

    An F release, or one with no suffix, uses its own contract's fill; an M
    release uses the newest earlier fill of the same x.y.
    """
    contract = contract_of(release)
    if contract is None or contract not in _available():
        return None
    return _load(contract)


def newest_fill() -> Fill:
    """The fill of the highest API contract pyvelo has."""
    return _load(max(_available()))


def _rows_at(
    data: Mapping[str, Json], rows: WirePath
) -> Iterator[tuple[WirePath, dict[str, Json]]]:
    *objects, listed = rows
    bases: list[tuple[WirePath, Mapping[str, Json]]] = [((), data)]
    for part in objects:
        bases = [
            ((*path, key), child)
            for path, base in bases
            for key, child in (
                base.items() if part == "*" else [(part, base.get(part))]
            )
            if is_dict(child)
        ]
    for path, base in bases:
        entries = base.get(listed)
        for n, entry in enumerate(entries if is_list(entries) else []):
            if is_dict(entry):
                yield (*path, f"{listed}[{n}]"), entry


def _parents(
    data: dict[str, Json], place: _Place
) -> Iterator[tuple[WirePath, dict[str, Json]]]:
    bases = _rows_at(data, place.rows) if place.rows else iter([((), data)])
    for path, base in bases:
        if place.skips_overrides and base.get("override") is True:
            continue
        parent: Json = base
        for part in place.under:
            parent = parent.get(part) if is_dict(parent) else None
        if is_dict(parent):
            yield (*path, *place.under), parent


def _absent(parent: Mapping[str, Json], key: str) -> bool:
    return key not in parent or (key in _NULL_IS_ABSENT and parent[key] is None)


class _Source(NamedTuple):
    profile: Mapping[str, Json]
    from_profile_row: frozenset[str]


def _profile_rows(
    place: _Place, source: _Source | None
) -> Mapping[int, Mapping[str, Json]]:
    if place.matched_by is None or source is None:
        return {}
    return {
        number: row
        for _, row in _rows_at(source.profile, place.rows)
        if (number := whole(row.get(place.matched_by))) is not None
    }


def _gaps(
    level: Level,
    blocks: Mapping[str, Json],
    data: dict[str, Json],
    source: _Source | None,
) -> Iterator[_Gap]:
    place = _PLACES[level]
    profile_rows = _profile_rows(place, source)
    taken = source.from_profile_row & blocks.keys() if profile_rows and source else ()
    for path, parent in _parents(data, place):
        found = dict(blocks)
        if place.by_role:
            found.update(_ROUTED_COMMON)
            if (role := ROLES.get(parent.get("wanOverlay"))) is not None:
                found.update(IF_PRESENT_BY_ROLE[role])
        if place.matched_by is not None:
            number = whole(parent.get(place.matched_by))
            row = profile_rows.get(number, {}) if number is not None else {}
            found.update(
                (key, value) for key in taken if (value := row.get(key)) is not None
            )
        for key, value in found.items():
            if _absent(parent, key):
                yield _Gap(level, (*path, key), parent, key, value)


def _all_gaps(levels: Blocks, data: dict[str, Json]) -> Iterator[_Gap]:
    for level in _LEVELS:
        if level in levels:
            yield from _gaps(level, levels[level], data, None)


def _complete(
    levels: Blocks, data: Mapping[str, Json], source: _Source | None
) -> dict[str, Json]:
    copy = copy_json(dict(data))
    # A level fills objects an earlier level may have just added (a VLAN row's ospf).
    for level in _LEVELS:
        if level in levels:
            for gap in list(_gaps(level, levels[level], copy, source)):
                gap.parent[gap.key] = copy_json(gap.value)
    return copy


def missing(
    module: FilledModule, data: Mapping[str, Json], fill: Fill
) -> tuple[WirePath, ...]:
    """The wire paths of the fill's blocks *data* lacks, as `segments[n]` paths."""
    return tuple(
        gap.path for gap in _all_gaps(fill.modules.get(module, {}), dict(data))
    )


def _named(level: Level, key: str) -> Block:
    place = _PLACES[level]
    return (*(part for part in place.rows if part != "*"), *place.under, key)


def blocks_added(
    module: FilledModule, data: Mapping[str, Json], fill: Fill
) -> tuple[Block, ...]:
    """The fill's blocks *data* lacks, each named once."""
    gaps = _all_gaps(fill.modules.get(module, {}), dict(data))
    return tuple(dict.fromkeys(_named(gap.level, gap.key) for gap in gaps))


def completed(
    module: FilledModule, data: Mapping[str, Json], fill: Fill
) -> dict[str, Json]:
    """A copy of *data* with the fill's missing blocks added, nothing else changed."""
    return _complete(fill.modules.get(module, {}), data, None)


def completed_edge(
    module: EdgeModule,
    data: Mapping[str, Json],
    profile: Mapping[str, Json],
    fill: Fill,
) -> dict[str, Json]:
    """A copy of edge module *data* with the keys its rows lack added.

    *profile* is the profile's wire data for the same module: a key the fill
    takes from the profile row gets that row's value, copied, when it has one.
    VLAN rows with `override: true` are left as they are.
    """
    edge = fill.edge_modules.get(module)
    if edge is None:
        return copy_json(dict(data))
    return _complete(edge.levels, data, _Source(profile, edge.from_profile_row))
