"""The blocks a UI save adds to a profile module, per VCO API contract.

Legend:
- contract: the API contract a release keeps, named x.y.z (x.y for 6.1 and 6.4);
  one fill file per contract, named by it.
- level: where in a module a fill's keys go: `top`, `lan`, each entry of
  `segments`, or a segment's `vpn` or `dns`. A key goes only where its parent
  object exists and the key is absent.
"""

import json
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import date
from functools import cache
from importlib.resources import files
from typing import Final, Literal, NamedTuple, TypeIs, get_args

from pyvelo.core.json import Json, copy_json, is_dict, is_list

type FilledModule = Literal["deviceSettings", "QOS"]
type Level = Literal["top", "lan", "segment", "segment.vpn", "segment.dns"]
type Contract = tuple[int, ...]
type WirePath = tuple[str, ...]
"""A path into a module's wire data, such as `segments[0]`, `bfd`."""
type Block = tuple[str, ...]
"""A block of a fill named by level, such as `segments.vpn.backHaulEdges`."""

FILLED_MODULES: Final[tuple[FilledModule, ...]] = get_args(FilledModule.__value__)
_LEVELS: Final[tuple[Level, ...]] = get_args(Level.__value__)
_RELEASE: Final = re.compile(r"(\d+)\.(\d+)\.(\d+)\.(\d+)([FM]?)")
_TWO_PART: Final[frozenset[Contract]] = frozenset({(6, 1), (6, 4)})
_FOLDER: Final = files("pyvelo.wire").joinpath("fills")


class _Place(NamedTuple):
    per_segment: bool
    under: Literal["lan", "vpn", "dns"] | None


_PLACES: Final[Mapping[Level, _Place]] = {
    "top": _Place(per_segment=False, under=None),
    "lan": _Place(per_segment=False, under="lan"),
    "segment": _Place(per_segment=True, under=None),
    "segment.vpn": _Place(per_segment=True, under="vpn"),
    "segment.dns": _Place(per_segment=True, under="dns"),
}


@dataclass(frozen=True)
class Fill:
    """The blocks a UI save adds to each profile module, for one API contract."""

    release: str
    """The VCO release the blocks were captured on."""
    captured: date
    """The day of the capture."""
    modules: Mapping[FilledModule, Mapping[Level, Mapping[str, Json]]]
    """Per module and level, each added key and its default value."""


class _Gap(NamedTuple):
    level: Level
    path: tuple[str, ...]
    parent: dict[str, Json]
    key: str
    value: Json


def _is_level(name: str) -> TypeIs[Level]:
    return name in _LEVELS


def is_filled_module(name: str) -> TypeIs[FilledModule]:
    """*name* is a module a fill covers."""
    return name in FILLED_MODULES


@cache
def _available() -> frozenset[Contract]:
    return frozenset(
        tuple(int(part) for part in entry.name.removesuffix(".json").split("."))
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


def _levels(source: str, name: str, raw: Json) -> Mapping[Level, Mapping[str, Json]]:
    if not is_dict(raw):
        raise ValueError(f"fill {source}: module {name} is not an object")
    found: dict[Level, Mapping[str, Json]] = {}
    for level, blocks in raw.items():
        if not _is_level(level):
            raise ValueError(f"fill {source}: {name} has no level {level!r}")
        if not is_dict(blocks):
            raise ValueError(f"fill {source}: {name} {level} is not an object")
        found[level] = blocks
    return found


@cache
def _load(contract: Contract) -> Fill:
    source = ".".join(map(str, contract)) + ".json"
    raw: Json = json.loads(_FOLDER.joinpath(source).read_text(encoding="utf-8"))
    if not is_dict(raw) or raw.keys() != {"release", "captured", "modules"}:
        raise ValueError(f"fill {source}: not release, captured and modules")
    release, captured, modules = raw["release"], raw["captured"], raw["modules"]
    if not isinstance(release, str) or not isinstance(captured, str):
        raise TypeError(f"fill {source}: release and captured are not text")
    if contract_of(release) != contract:
        raise ValueError(f"fill {source}: release {release} is of another contract")
    if not is_dict(modules):
        raise ValueError(f"fill {source}: modules is not an object")
    found: dict[FilledModule, Mapping[Level, Mapping[str, Json]]] = {}
    for name, levels in modules.items():
        if not is_filled_module(name):
            raise ValueError(f"fill {source}: {name} is not a filled module")
        found[name] = _levels(source, name, levels)
    return Fill(release, date.fromisoformat(captured), found)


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


def _parents(
    data: dict[str, Json], place: _Place
) -> Iterator[tuple[tuple[str, ...], dict[str, Json]]]:
    bases: list[tuple[tuple[str, ...], dict[str, Json]]] = [((), data)]
    if place.per_segment:
        segments = data.get("segments")
        entries = segments if is_list(segments) else []
        bases = [((f"segments[{n}]",), e) for n, e in enumerate(entries) if is_dict(e)]
    for path, base in bases:
        if place.under is None:
            yield path, base
        elif is_dict(child := base.get(place.under)):
            yield (*path, place.under), child


def _gaps(module: FilledModule, data: dict[str, Json], fill: Fill) -> Iterator[_Gap]:
    for level, blocks in fill.modules.get(module, {}).items():
        for path, parent in _parents(data, _PLACES[level]):
            for key, value in blocks.items():
                if key not in parent:
                    yield _Gap(level, path, parent, key, value)


def missing(
    module: FilledModule, data: Mapping[str, Json], fill: Fill
) -> tuple[WirePath, ...]:
    """The wire paths of the fill's blocks *data* lacks, as `segments[n]` paths."""
    return tuple((*gap.path, gap.key) for gap in _gaps(module, dict(data), fill))


def _named(level: Level, key: str) -> Block:
    place = _PLACES[level]
    return (
        *(("segments",) if place.per_segment else ()),
        *((place.under,) if place.under is not None else ()),
        key,
    )


def blocks_added(
    module: FilledModule, data: Mapping[str, Json], fill: Fill
) -> tuple[Block, ...]:
    """The fill's blocks *data* lacks, each named once."""
    gaps = _gaps(module, dict(data), fill)
    return tuple(dict.fromkeys(_named(gap.level, gap.key) for gap in gaps))


def completed(
    module: FilledModule, data: Mapping[str, Json], fill: Fill
) -> dict[str, Json]:
    """A copy of *data* with the fill's missing blocks added, nothing else changed."""
    copy = copy_json(dict(data))
    for gap in list(_gaps(module, copy, fill)):
        gap.parent[gap.key] = copy_json(gap.value)
    return copy
