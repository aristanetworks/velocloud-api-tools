from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Final

from put_context import Wire
from pyvelo.config.snapshot import EdgeWire, ProfileWire
from pyvelo.core.json import Json, copy_json, is_dict

type Rows = dict[object, dict[str, Json]]


@dataclass(frozen=True)
class Frame:
    module: str
    rows: Callable[[dict[str, Json]], Rows]
    mapped: frozenset[str]
    rest: Callable[[dict[str, Json]], Json]
    refs: frozenset[str] = frozenset()


FRAMES: Final[dict[tuple[str, str], Frame]] = {}


def kind_of(wire: Wire) -> str:
    match wire:
        case ProfileWire():
            return "Profile"
        case EdgeWire():
            return "Edge"
        case _:
            return "AddressGroup"


def modules_of(wire: Wire) -> Mapping[str, dict[str, Json]]:
    if isinstance(wire, ProfileWire | EdgeWire):
        return wire.modules
    return {"object": {"data": wire}}


def data_of(wire: Wire, module: str) -> dict[str, Json]:
    found = modules_of(wire)[module]["data"]
    if not is_dict(found):
        raise TypeError(f"module {module} holds no data object")
    return found


def _refs(wire: Wire, module: str) -> dict[str, Json]:
    found = modules_of(wire)[module].get("refs")
    return found if is_dict(found) else {}


def without(item: dict[str, Json], mapped: frozenset[str]) -> dict[str, Json]:
    kept = copy_json(item)
    for dotted in mapped:
        *parents, last = dotted.split(".")
        at: Json = kept
        for key in parents:
            at = at.get(key) if is_dict(at) else None
        if is_dict(at):
            at.pop(last, None)
    return kept


def _outside(before: Wire, after: Wire) -> list[str]:
    if isinstance(before, ProfileWire | EdgeWire) and isinstance(
        after, ProfileWire | EdgeWire
    ):
        problems = [] if before.record == after.record else ["record"]
        if isinstance(before, EdgeWire) and isinstance(after, EdgeWire):
            problems += [] if before.profile == after.profile else ["profile"]
        return problems
    return []


def frame_violations(frame: Frame, before: Wire, after: Wire) -> list[str]:
    problems = _outside(before, after)
    old, new = modules_of(before), modules_of(after)
    problems += [
        f"module {name}"
        for name in sorted(old.keys() | new.keys())
        if name != frame.module and old.get(name) != new.get(name)
    ]
    data_before, data_after = (
        data_of(before, frame.module),
        data_of(after, frame.module),
    )
    if frame.rest(data_before) != frame.rest(data_after):
        problems.append(f"{frame.module}: outside the slice")
    refs_before, refs_after = _refs(before, frame.module), _refs(after, frame.module)
    problems += [
        f"{frame.module}: ref {ref}"
        for ref in sorted(refs_before.keys() | refs_after.keys())
        if ref not in frame.refs and refs_before.get(ref) != refs_after.get(ref)
    ]
    rows_before, rows_after = frame.rows(data_before), frame.rows(data_after)
    problems += [
        f"{frame.module}: unmapped keys of {key!r}"
        for key in rows_before.keys() & rows_after.keys()
        if without(rows_before[key], frame.mapped)
        != without(rows_after[key], frame.mapped)
    ]
    return problems
