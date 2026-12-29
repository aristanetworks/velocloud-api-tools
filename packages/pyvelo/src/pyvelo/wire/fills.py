"""The blocks a UI save adds to a profile module or an edge's rows, per API contract.

Legend:
- contract: the API contract a release keeps, named x.y.z (x.y for 6.1 and 6.4);
  one fill file per contract, named by it.
- level: where in a module a fill's keys go: `top`, `lan`, a firewall service
  under `services`, each entry of `segments` or a segment's `vpn` or `dns`, each
  outbound firewall rule of a segment (`outbound`), each VLAN row (`vlan`) or routed
  port row (`routed`), or an object under such a row. A key goes only where
  its parent object exists and the key is absent.
- side: whether a fill applies to a profile's module or an edge's. A level's
  rows may lie at a different path on each side: an edge's routed rows are
  `routedInterfaces`, a profile's are each family's under `models`.
- profile row: the profile's row an edge row inherits, found by VLAN ID; keys
  named in `from_profile_row` take its value when it has one.
"""

import json
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import date
from functools import cache
from importlib.resources import files
from types import MappingProxyType
from typing import Final, Literal, NamedTuple, TypeIs, get_args

from pyvelo.core.json import Json, copy_json, dig, is_dict, is_list, same_json, whole
from pyvelo.wire import resource_json
from pyvelo.wire.routed_rows import LAG_ONLY, ROUTED_COMMON
from pyvelo.wire.row_tables import ROUTED_ROW, meanings

type FilledModule = Literal["deviceSettings", "QOS", "firewall"]
type EdgeModule = Literal["deviceSettings"]
type Level = Literal[
    "top",
    "lan",
    "services",
    "services.ssh",
    "services.snmp",
    "services.localUi",
    "segment",
    "segment.vpn",
    "segment.dns",
    "outbound",
    "vlan",
    "vlan.dhcp",
    "vlan.ospf",
    "routed",
    "routed.l2",
    "routed.ospf",
    "routed.v6Detail",
    "routed.v6Detail.addressing",
    "routed.v6Detail.ospf",
]
type Side = Literal["profile", "edge"]
type Contract = tuple[int, ...]
type WirePath = tuple[str, ...]
"""A path into a module's wire data, such as `segments[0]`, `bfd`."""
type Block = tuple[str, ...]
"""A block of a fill named by level, such as `segments.vpn.backHaulEdges`."""
type Blocks = Mapping[Level, Mapping[str, Json]]

FILLED_MODULES: Final[tuple[FilledModule, ...]] = get_args(FilledModule.__value__)
_EDGE_MODULES: Final[tuple[EdgeModule, ...]] = get_args(EdgeModule.__value__)
_LEVELS: Final[tuple[Level, ...]] = get_args(Level.__value__)
_SIDES: Final[frozenset[Side]] = frozenset(get_args(Side.__value__))
_RELEASE: Final = re.compile(r"(\d+)\.(\d+)\.(\d+)\.(\d+)([FM]?)")
_TWO_PART: Final[frozenset[Contract]] = frozenset({(6, 1), (6, 4)})
_FOLDER: Final = files("pyvelo.wire").joinpath("fills")
_FROM_PROFILE_ROW: Final = "from_profile_row"
_FILE_KEYS: Final = frozenset({"release", "captured", "modules"})
_EDGE_KEY: Final = "edge_modules"
_ROUTED_KEY: Final = "routed_rows"
_ROUTED_MODULE: Final = "deviceSettings"
# GE and SFP rows store a null clientPrefixDelegation where newer rows hold the object.
_NULL_IS_ABSENT: Final = frozenset({"clientPrefixDelegation"})
_ROUTED_ABSENT: Final = meanings({}, ROUTED_ROW)
_ROUTED_KEYS: Final[Mapping[str, Json]] = {
    key: _ROUTED_ABSENT[key]
    for key in (*ROUTED_COMMON, "advertise", "underlayAccounting")
}
"""The keys a UI save adds to a routed row of any role, at what their absence means."""
_NO_KEYS: Final[Mapping[str, Json]] = MappingProxyType({})


class _Place(NamedTuple):
    rows: Mapping[Side, WirePath]
    """Per side it applies to, the row list its parents are under.

    Before the last part, `*` steps into each value of an object and a list's
    name into each of its entries.

    An empty path places the parents at the module itself.
    """
    under: WirePath = ()
    """The object under the module or each row that the keys go into."""
    skips_overrides: bool = False
    """Rows with `override: true` get nothing."""
    takes_profile_row: bool = False
    """Rows take values from the profile row at the same path with the same row ID."""
    table_keys: Mapping[str, Json] = _NO_KEYS
    """The keys rows also get, which the row table declares and no fill file states."""
    row_id: WirePath = ()
    """The path in a row to the value that names it across writes; () for none."""


_PROFILE_ONLY: Final[Mapping[Side, WirePath]] = {"profile": ()}
_SEGMENTS: Final[Mapping[Side, WirePath]] = {"profile": ("segments",)}
_SEGMENT_ID: Final = ("segment", "segmentId")
_OUTBOUND_ROWS: Final[Mapping[Side, WirePath]] = {"profile": ("segments", "outbound")}
_VLAN_ROWS: Final[Mapping[Side, WirePath]] = {"edge": ("lan", "networks")}
_VLAN_ID: Final = ("vlanId",)
_NAME: Final = ("name",)
_ROUTED_ROWS: Final[Mapping[Side, WirePath]] = {
    "edge": ("routedInterfaces",),
    "profile": ("models", "*", "routedInterfaces"),
}
_PLACES: Final[Mapping[Level, _Place]] = {
    "top": _Place(_PROFILE_ONLY),
    "lan": _Place(_PROFILE_ONLY, under=("lan",)),
    "services": _Place(_PROFILE_ONLY, under=("services",)),
    "services.ssh": _Place(_PROFILE_ONLY, under=("services", "ssh")),
    "services.snmp": _Place(_PROFILE_ONLY, under=("services", "snmp")),
    "services.localUi": _Place(_PROFILE_ONLY, under=("services", "localUi")),
    "segment": _Place(_SEGMENTS, row_id=_SEGMENT_ID),
    "segment.vpn": _Place(_SEGMENTS, under=("vpn",), row_id=_SEGMENT_ID),
    "segment.dns": _Place(_SEGMENTS, under=("dns",), row_id=_SEGMENT_ID),
    "outbound": _Place(_OUTBOUND_ROWS, row_id=_NAME),
    "vlan": _Place(
        _VLAN_ROWS, skips_overrides=True, takes_profile_row=True, row_id=_VLAN_ID
    ),
    "vlan.dhcp": _Place(
        _VLAN_ROWS, under=("dhcp",), skips_overrides=True, row_id=_VLAN_ID
    ),
    "vlan.ospf": _Place(
        _VLAN_ROWS, under=("ospf",), skips_overrides=True, row_id=_VLAN_ID
    ),
    "routed": _Place(
        _ROUTED_ROWS, table_keys=_ROUTED_KEYS, skips_overrides=True, row_id=_NAME
    ),
    "routed.l2": _Place(
        _ROUTED_ROWS, under=("l2",), skips_overrides=True, row_id=_NAME
    ),
    "routed.ospf": _Place(
        _ROUTED_ROWS, under=("ospf",), skips_overrides=True, row_id=_NAME
    ),
    "routed.v6Detail": _Place(
        _ROUTED_ROWS, under=("v6Detail",), skips_overrides=True, row_id=_NAME
    ),
    "routed.v6Detail.addressing": _Place(
        _ROUTED_ROWS,
        under=("v6Detail", "addressing"),
        skips_overrides=True,
        row_id=_NAME,
    ),
    "routed.v6Detail.ospf": _Place(
        _ROUTED_ROWS, under=("v6Detail", "ospf"), skips_overrides=True, row_id=_NAME
    ),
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
    """The day that identifies this fill in completion records."""
    modules: Mapping[FilledModule, Blocks]
    """Per profile module and level, each added key and its default value.

    The file's routed row blocks are in `deviceSettings`, as in the edge's.
    """
    edge_modules: Mapping[EdgeModule, EdgeFill]
    """Per edge module, the keys added to its rows."""


class _Gap(NamedTuple):
    level: Level
    path: WirePath
    parent: dict[str, Json]
    key: str
    value: Json
    named: WirePath | None
    """The path with its row named by the row's ID, not its index; None for none."""
    row: WirePath | None
    """The path of the row named by its ID, () for the module; None for none."""


def _is_level(name: str) -> TypeIs[Level]:
    return name in _LEVELS


def is_filled_module(name: str) -> TypeIs[FilledModule]:
    """*name* is a module a fill covers."""
    return name in FILLED_MODULES


def is_edge_module(name: str) -> TypeIs[EdgeModule]:
    """*name* is an edge module a fill covers."""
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


def _levels(source: str, name: str, side: Side, raw: Json) -> Blocks:
    found: dict[Level, Mapping[str, Json]] = {}
    for level, blocks in _object(source, name, raw).items():
        if not _is_level(level):
            raise ValueError(f"fill {source}: {name} has no level {level!r}")
        if side not in _PLACES[level].rows:
            raise ValueError(f"fill {source}: {name} {level} is no {side} level")
        if not is_dict(blocks):
            raise ValueError(f"fill {source}: {name} {level} is not an object")
        if lag_only := sorted(LAG_ONLY & blocks.keys()):
            raise ValueError(f"fill {source}: {name} {level} fills LAG-only {lag_only}")
        if declared := sorted(_PLACES[level].table_keys.keys() & blocks.keys()):
            raise ValueError(
                f"fill {source}: {name} {level} states {declared}, which the"
                " routed row table declares"
            )
        found[level] = blocks
    return found


def _object(source: str, name: str, raw: Json) -> dict[str, Json]:
    if not is_dict(raw):
        raise ValueError(f"fill {source}: {name} is not an object")
    return raw


def _with_routed(source: str, name: str, levels: Blocks, routed: Blocks) -> Blocks:
    if both := sorted(levels.keys() & routed.keys()):
        raise ValueError(f"fill {source}: {name} restates {_ROUTED_KEY} {both}")
    return {**levels, **routed}


def _names(source: str, name: str, raw: Json) -> frozenset[str]:
    if not is_list(raw):
        raise ValueError(f"fill {source}: {name} is not a list of names")
    names = [key for key in raw if isinstance(key, str)]
    if len(names) != len(raw):
        raise ValueError(f"fill {source}: {name} is not a list of names")
    return frozenset(names)


def _edge(source: str, name: str, raw: Json, routed: Blocks) -> EdgeFill:
    label = f"{_EDGE_KEY} {name}"
    held = dict(_object(source, label, raw))
    keys = _names(
        source, f"{label} {_FROM_PROFILE_ROW}", held.pop(_FROM_PROFILE_ROW, [])
    )
    levels = _levels(source, label, "edge", held)
    matched = {
        key
        for level, blocks in levels.items()
        if _PLACES[level].takes_profile_row
        for key in blocks
    }
    if unknown := sorted(keys - matched):
        raise ValueError(
            f"fill {source}: {label} {_FROM_PROFILE_ROW} names {unknown}, which no"
            " level with profile rows holds"
        )
    if name == _ROUTED_MODULE:
        levels = _with_routed(source, label, levels, routed)
    return EdgeFill(levels, keys)


def parse_fill(source: str, raw: Json) -> Fill:
    """The fill that fill file *source*, parsed as *raw*, states, or ValueError."""
    optional = {_EDGE_KEY, _ROUTED_KEY}
    if not is_dict(raw) or not _FILE_KEYS <= raw.keys() <= _FILE_KEYS | optional:
        raise ValueError(
            f"fill {source}: not release, captured and modules, with optional"
            f" {_EDGE_KEY} and {_ROUTED_KEY}"
        )
    release, captured = raw["release"], raw["captured"]
    if not isinstance(release, str) or not isinstance(captured, str):
        raise TypeError(f"fill {source}: release and captured are not text")
    if contract_of(release) != _contract_named(source):
        raise ValueError(f"fill {source}: release {release} is of another contract")
    routed = _levels(source, _ROUTED_KEY, "edge", raw.get(_ROUTED_KEY, {}))
    if one_sided := sorted(
        level for level in routed if _SIDES - _PLACES[level].rows.keys()
    ):
        raise ValueError(f"fill {source}: {_ROUTED_KEY} {one_sided} are one-sided")
    modules: dict[FilledModule, Blocks] = {}
    for name, levels in _object(source, "modules", raw["modules"]).items():
        if not is_filled_module(name):
            raise ValueError(f"fill {source}: {name} is not a filled module")
        modules[name] = _levels(source, name, "profile", levels)
    edges: dict[EdgeModule, EdgeFill] = {}
    for name, held in _object(source, _EDGE_KEY, raw.get(_EDGE_KEY, {})).items():
        if not is_edge_module(name):
            raise ValueError(
                f"fill {source}: {_EDGE_KEY} {name} is not a filled module"
            )
        edges[name] = _edge(source, name, held, routed)
    if routed:
        modules[_ROUTED_MODULE] = _with_routed(
            source, _ROUTED_MODULE, modules.get(_ROUTED_MODULE, {}), routed
        )
        edges.setdefault(_ROUTED_MODULE, EdgeFill(routed, frozenset()))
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


def _listed(
    path: WirePath, key: str, child: Json
) -> Iterator[tuple[WirePath, dict[str, Json]]]:
    for n, entry in enumerate(child if is_list(child) else []):
        if is_dict(entry):
            yield (*path, f"{key}[{n}]"), entry


def _entries(
    path: WirePath, key: str, child: Json
) -> Iterator[tuple[WirePath, Mapping[str, Json]]]:
    if is_dict(child):
        yield (*path, key), child
    else:
        yield from _listed(path, key, child)


def _rows_at(
    data: Mapping[str, Json], rows: WirePath
) -> Iterator[tuple[WirePath, dict[str, Json]]]:
    *objects, listed = rows
    bases: list[tuple[WirePath, Mapping[str, Json]]] = [((), data)]
    for part in objects:
        bases = [
            found
            for path, base in bases
            for key, child in (
                base.items() if part == "*" else [(part, base.get(part))]
            )
            for found in _entries(path, key, child)
        ]
    for path, base in bases:
        yield from _listed(path, listed, base.get(listed))


class _Parent(NamedTuple):
    path: WirePath
    row: WirePath | None
    entry: dict[str, Json]
    """The row the parent is under, or the module for a level outside rows."""
    parent: dict[str, Json]


def _row_id(row: dict[str, Json], place: _Place) -> Json:
    return dig(row, *place.row_id) if place.row_id else None


def _named(
    path: WirePath, rows: WirePath, row: dict[str, Json], place: _Place
) -> WirePath | None:
    if not rows:
        return path
    found = _row_id(row, place)
    if not isinstance(found, str | int) or isinstance(found, bool):
        return None
    return (*path[:-1], f"{rows[-1]}[{json.dumps(found)}]")


def _parents(data: dict[str, Json], rows: WirePath, place: _Place) -> Iterator[_Parent]:
    bases = _rows_at(data, rows) if rows else iter([((), data)])
    for path, base in bases:
        if place.skips_overrides and base.get("override") is True:
            continue
        parent = dig(base, *place.under)
        if is_dict(parent):
            row = _named(path, rows, base, place)
            yield _Parent((*path, *place.under), row, base, parent)


def _absent(parent: Mapping[str, Json], key: str) -> bool:
    return key not in parent or (key in _NULL_IS_ABSENT and parent[key] is None)


class _ProfileRowSource(NamedTuple):
    profile: Mapping[str, Json]
    """The profile's data for the edge's module."""
    from_profile_row: frozenset[str]
    """The keys whose value is the profile row's, when it has one."""


def _profile_rows(
    rows: WirePath, place: _Place, source: _ProfileRowSource | None
) -> Mapping[int, Mapping[str, Json]]:
    if not place.takes_profile_row or source is None:
        return {}
    return {
        number: row
        for _, row in _rows_at(source.profile, rows)
        if (number := whole(_row_id(row, place))) is not None
    }


def _gaps(
    level: Level,
    blocks: Mapping[str, Json],
    data: dict[str, Json],
    side: Side,
    source: _ProfileRowSource | None,
) -> Iterator[_Gap]:
    place = _PLACES[level]
    rows = place.rows[side]
    profile_rows = _profile_rows(rows, place, source)
    taken = source.from_profile_row & blocks.keys() if source is not None else ()
    for path, row_named, entry, parent in _parents(data, rows, place):
        found = {**blocks, **place.table_keys}
        if place.takes_profile_row:
            number = whole(_row_id(entry, place))
            row = profile_rows.get(number, {}) if number is not None else {}
            found.update(
                (key, value) for key in taken if (value := row.get(key)) is not None
            )
        for key, value in found.items():
            if _absent(parent, key):
                named = None if row_named is None else (*row_named, *place.under, key)
                yield _Gap(level, (*path, key), parent, key, value, named, row_named)


def _ordered(levels: Blocks) -> Iterator[tuple[Level, Mapping[str, Json]]]:
    return ((level, levels[level]) for level in _LEVELS if level in levels)


def _all_gaps(levels: Blocks, data: dict[str, Json]) -> Iterator[_Gap]:
    for level, blocks in _ordered(levels):
        yield from _gaps(level, blocks, data, "profile", None)


def missing(
    module: FilledModule, data: Mapping[str, Json], fill: Fill
) -> tuple[WirePath, ...]:
    """The paths of the blocks *fill* adds to *data* of *module*."""
    return tuple(
        gap.path for gap in _all_gaps(fill.modules.get(module, {}), dict(data))
    )


def _fill_in(
    levels: Blocks,
    data: dict[str, Json],
    side: Side,
    source: _ProfileRowSource | None,
    *,
    kept: frozenset[WirePath] | None = None,
) -> tuple[_Gap, ...]:
    """Add the fill's absent keys to *data* in place; the gaps filled, in order."""
    filled: list[_Gap] = []
    # A level fills objects an earlier level may have just added (a VLAN row's ospf).
    for level, blocks in _ordered(levels):
        for gap in list(_gaps(level, blocks, data, side, source)):
            if kept is None or (gap.named is not None and gap.named not in kept):
                gap.parent[gap.key] = copy_json(gap.value)
                filled.append(gap)
    return tuple(filled)


def _complete(
    levels: Blocks,
    data: Mapping[str, Json],
    *,
    kept: frozenset[WirePath] | None = None,
) -> dict[str, Json]:
    copy = copy_json(dict(data))
    _fill_in(levels, copy, "profile", None, kept=kept)
    return copy


def _block(gap: _Gap, side: Side) -> Block:
    place = _PLACES[gap.level]
    rows = place.rows[side]
    return (*(part for part in rows if part != "*"), *place.under, gap.key)


def block_name(block: Block) -> str:
    """*block* as text: its levels, dotted."""
    return ".".join(block)


class LackedBlock(NamedTuple):
    """A block of the fill a module lacks, and in how many rows."""

    block: Block
    rows: int | None
    """How many rows lack it; None for a block outside any row list."""


def lacking_blocks(
    module: FilledModule, data: Mapping[str, Json], fill: Fill
) -> tuple[LackedBlock, ...]:
    """The fill's blocks *data* lacks, each named once with its count of rows."""
    counts: dict[Block, int] = {}
    in_rows: dict[Block, bool] = {}
    for gap in _all_gaps(fill.modules.get(module, {}), dict(data)):
        block = _block(gap, "profile")
        counts[block] = counts.get(block, 0) + 1
        in_rows[block] = bool(_PLACES[gap.level].rows["profile"])
    return tuple(
        LackedBlock(block, count if in_rows[block] else None)
        for block, count in counts.items()
    )


def blocks_added(
    module: FilledModule, data: Mapping[str, Json], fill: Fill
) -> tuple[Block, ...]:
    """The fill's blocks *data* lacks, each named once."""
    return tuple(lacked.block for lacked in lacking_blocks(module, data, fill))


def completed(
    module: FilledModule, data: Mapping[str, Json], fill: Fill, *, rows: bool = True
) -> dict[str, Json]:
    """A copy of *data* with the fill's missing blocks added, nothing else changed.

    With *rows* False, the levels on row lists are left out.
    """
    levels = fill.modules.get(module, {})
    if not rows:
        levels = {
            level: blocks
            for level, blocks in levels.items()
            if not _PLACES[level].rows["profile"]
        }
    return _complete(levels, data)


def completed_after_put(
    module: FilledModule,
    data: Mapping[str, Json],
    read: Mapping[str, Json],
    fill: Fill,
) -> dict[str, Json]:
    """A copy of *data*, as a put left it, with the gaps the put made filled.

    Rows are matched by ID (a port's name, a segment's ID, a rule's name), not
    position; an outbound rule's segment entry is matched by position. A key
    *read* already lacked in the same row stays absent, as does one in a row
    with no ID.
    """
    levels = fill.modules.get(module, {})
    return _complete(levels, data, kept=_kept(levels, read))


def _kept(levels: Blocks, read: Mapping[str, Json]) -> frozenset[WirePath]:
    gaps = _all_gaps(levels, dict(read))
    return frozenset(gap.named for gap in gaps if gap.named is not None)


def blocks_added_after_put(
    module: FilledModule,
    data: Mapping[str, Json],
    read: Mapping[str, Json],
    fill: Fill,
) -> tuple[Block, ...]:
    """The blocks `completed_after_put` adds to *data*, each named once."""
    levels = fill.modules.get(module, {})
    kept = _kept(levels, read)
    gaps = _all_gaps(levels, dict(data))
    return tuple(
        dict.fromkeys(
            _block(gap, "profile")
            for gap in gaps
            if gap.named is not None and gap.named not in kept
        )
    )


def completed_edge(
    module: EdgeModule,
    data: Mapping[str, Json],
    profile: Mapping[str, Json],
    fill: Fill,
) -> dict[str, Json]:
    """A copy of edge module *data* with the keys its rows lack added.

    *profile* is the profile's wire data for the same module: a key the fill
    takes from the profile row gets that row's value, copied, when it has one.
    VLAN and routed rows with `override: true` are left as they are.
    """
    return _edge_filled(module, data, profile, fill).data


class _EdgeFilled(NamedTuple):
    data: dict[str, Json]
    """A copy of the edge module's data with the fill added."""
    gaps: tuple[_Gap, ...]
    """The keys the fill added, in order."""
    levels: Blocks
    """The edge fill's levels for the module; none when the fill has none."""


def _edge_filled(
    module: EdgeModule,
    data: Mapping[str, Json],
    profile: Mapping[str, Json],
    fill: Fill,
) -> _EdgeFilled:
    copy = copy_json(dict(data))
    edge = fill.edge_modules.get(module)
    if edge is None:
        return _EdgeFilled(copy, (), {})
    source = _ProfileRowSource(profile, edge.from_profile_row)
    return _EdgeFilled(copy, _fill_in(edge.levels, copy, "edge", source), edge.levels)


def _rows_named(
    levels: Blocks, data: Mapping[str, Json], side: Side
) -> dict[WirePath, dict[str, Json]]:
    found: dict[WirePath, dict[str, Json]] = {}
    for level in levels:
        place = _PLACES[level]
        rows = place.rows[side]
        for path, row in _rows_at(data, rows) if rows else ():
            if (named := _named(path, rows, row, place)) is not None:
                found[named] = row
    return found


def edge_blocks_added(
    module: EdgeModule,
    data: Mapping[str, Json],
    read: Mapping[str, Json],
    profile: Mapping[str, Json],
    fill: Fill,
) -> tuple[Block, ...]:
    """The blocks `completed_edge` adds to rows *data* holds as *read* does, named once.

    Rows are matched by ID (a VLAN's ID, a port's name); rows the put changed or
    made are left out.
    """
    filled = _edge_filled(module, data, profile, fill)
    before = _rows_named(filled.levels, read, "edge")
    unchanged = {
        row
        for row, found in _rows_named(filled.levels, data, "edge").items()
        if row in before and same_json(found, before[row])
    }
    return tuple(
        dict.fromkeys(
            _block(gap, "edge") for gap in filled.gaps if gap.row in unchanged
        )
    )
