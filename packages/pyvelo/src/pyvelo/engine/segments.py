import functools
import json
import re
from collections.abc import Iterable, Mapping
from importlib.resources import files
from types import MappingProxyType
from typing import Final, cast

from pyvelo.engine.annotations import InheritedItems, SharedAcross
from pyvelo.engine.diff import Add, Edit, Set
from pyvelo.engine.findings import Finding
from pyvelo.engine.json import ABSENT, Json, copy_json, is_dict, is_list, whole
from pyvelo.engine.pairing import ListKeys
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope, field_place, root_place
from pyvelo.engine.schema import MODULE_ROOTS, Field, schema_of
from pyvelo.engine.template_files import PACKAGE

TEMPLATE_FILE: Final = "new_segment_templates.json"
TEMPLATE_KEYS: Final[Mapping[str, str]] = MappingProxyType(
    {"deviceSettings": "deviceSettings", "QOS": "qos", "firewall": "firewall"}
)
# The VCO refuses a deviceSettings segment entry without routes.static.
EMPTY_LISTS: Final[Mapping[str, tuple[str, ...]]] = MappingProxyType(
    {"firewall": ("outbound",), "QOS": ("rules",), "deviceSettings": ("routes.static",)}
)
SEGMENTS: Final = "segments"
_WHOLE_NUMBER: Final = re.compile(r"-?\d+")
_NO_EDITS: Mapping[str, tuple[Edit, ...]] = MappingProxyType({})

type _Held = dict[int, tuple[str, dict[str, Json]]]


@functools.cache
def _templates() -> Mapping[str, Json]:
    text = files(PACKAGE).joinpath(TEMPLATE_FILE).read_text(encoding="utf-8")
    return MappingProxyType(cast("dict[str, Json]", json.loads(text)))


def template_entry(module: str, descriptor: Json) -> Json:
    """A new entry of *module* for the segment *descriptor* names, as the UI has it."""
    held = _templates()[TEMPLATE_KEYS[module]]
    segment = held.get("segment") if is_dict(held) else None
    rest = cast("dict[str, Json]", copy_json(segment)) if is_dict(segment) else {}
    return {"segment": copy_json(descriptor), **rest}


def _placeholder(module: str, descriptor: Json) -> Json:
    entry: dict[str, Json] = {"segment": copy_json(descriptor)}
    for dotted in EMPTY_LISTS[module]:
        *parents, name = dotted.split(".")
        holder = entry
        for key in parents:
            inner: dict[str, Json] = {}
            holder[key] = inner
            holder = inner
        holder[name] = []
    return entry


@functools.cache
def _segments_field(module: str) -> Field | None:
    cls = MODULE_ROOTS.get(module)
    return None if cls is None else schema_of(cls).by_wire_or_key.get(SEGMENTS)


@functools.cache
def shared_modules() -> tuple[str, ...]:
    for module in MODULE_ROOTS:
        field = _segments_field(module)
        shared = None if field is None else field.annotation(SharedAcross)
        if shared is not None:
            return shared.modules
    return ()


def segment_id(entry: Json) -> object | None:
    """An entry's ``segmentId`` as the VCO's forms of a whole number read, or None."""
    held = entry.get("segment") if is_dict(entry) else None
    found = held.get("segmentId") if is_dict(held) else None
    if isinstance(found, bool):
        return found
    if isinstance(found, float) and found.is_integer():
        return int(found)
    if isinstance(found, str) and _WHOLE_NUMBER.fullmatch(found):
        return int(found)
    return found


def segment_numbers(data: Json) -> frozenset[int]:
    """The segment IDs a module's ``segments`` list holds."""
    held = data.get(SEGMENTS) if is_dict(data) else None
    entries = held if is_list(held) else []
    return frozenset(n for e in entries if (n := whole(segment_id(e))) is not None)


def _name(entry: dict[str, Json], number: int) -> str:
    held = entry.get("segment")
    name = held.get("name") if is_dict(held) else None
    return name if isinstance(name, str) else str(number)


def _items(data: Json) -> list[Json] | None:
    held = data.get(SEGMENTS) if is_dict(data) else None
    if held is None:
        return []
    return held if is_list(held) else None


def _held(data: Json) -> _Held:
    found: _Held = {}
    for entry in _items(data) or []:
        number = segment_id(entry)
        if is_dict(entry) and type(number) is int and number not in found:
            found[number] = (_name(entry, number), entry)
    return found


def _at(name: str) -> Path:
    return Path((FieldStep(SEGMENTS), ItemStep(name)))


def _finding(name: str, rule: str, data: dict[str, Json]) -> Finding:
    severity = "warning" if rule == "segments_disagree" else "refusal"
    return Finding(Path(()), _at(name), rule, severity, data)


def _added(
    module: str, items: list[Json], new: Iterable[Json], scope: Scope
) -> tuple[Add, ...]:
    field = _segments_field(module)
    adding = list(new)
    if field is None or not adding:
        return ()
    cls = MODULE_ROOTS[module]
    place = field_place(root_place(schema_of(cls)), field)
    combined = [*items, *adding]
    keys = ListKeys(place, combined, scope)
    return tuple(
        Add(
            place.path,
            item,
            None if at == 0 else keys.step(combined, at - 1),
        )
        for at, item in enumerate(adding, start=len(items))
    )


def _completed(
    module: str, items: list[Json], new: Iterable[int], scope: Scope
) -> tuple[Set, ...]:
    field = _segments_field(module)
    numbers = frozenset(new)
    template = template_entry(module, None)
    if field is None or not numbers or not is_dict(template):
        return ()
    place = field_place(root_place(schema_of(MODULE_ROOTS[module])), field)
    keys = ListKeys(place, items, scope)
    found: list[Set] = []
    for index, entry in enumerate(items):
        if not is_dict(entry) or segment_id(entry) not in numbers:
            continue
        at = place.path.child(keys.step(items, index))
        found.extend(
            Set(at.child(FieldStep(key)), ABSENT, copy_json(value))
            for key, value in template.items()
            if key not in entry
        )
    return tuple(found)


def _named(
    items: list[Json], known: Mapping[str, tuple[int, Json]]
) -> dict[int, tuple[int, Json]]:
    """Each entry naming a segment without its number, by that segment's number."""
    found: dict[int, tuple[int, Json]] = {}
    for index, entry in enumerate(items):
        held = entry.get("segment") if is_dict(entry) else None
        name = held.get("name") if is_dict(held) else None
        if segment_id(entry) is None and isinstance(name, str) and name in known:
            number, descriptor = known[name]
            found.setdefault(number, (index, descriptor))
    return found


def _described(
    module: str,
    items: list[Json],
    named: Mapping[int, tuple[int, Json]],
    scope: Scope,
) -> tuple[Set, ...]:
    field = _segments_field(module)
    if field is None or not named:
        return ()
    place = field_place(root_place(schema_of(MODULE_ROOTS[module])), field)
    keys = ListKeys(place, items, scope)
    found: list[Set] = []
    for index, descriptor in named.values():
        entry = cast("dict[str, Json]", items[index])
        at = place.path.child(keys.step(items, index)).child(FieldStep("segment"))
        found.append(Set(at, entry["segment"], copy_json(descriptor)))
    return tuple(found)


def _disagreements(was: Mapping[str, _Held]) -> list[Finding]:
    found: list[Finding] = []
    numbers = dict.fromkeys(n for held in was.values() for n in held)
    for number in numbers:
        holders = [module for module, held in was.items() if number in held]
        if len(holders) < len(was):
            name = was[holders[0]][number][0]
            data: dict[str, Json] = {
                "segment": name,
                "segment_id": number,
                "modules": list(holders),
            }
            found.append(_finding(name, "segments_disagree", data))
    return found


def _renamed(
    now: Mapping[str, _Held], was: Mapping[str, _Held], source: str
) -> list[Finding]:
    found: list[Finding] = []
    for module, held in now.items():
        for number, (name, _) in held.items():
            prior = was.get(module, {}).get(number) or (
                None if module == source else now.get(source, {}).get(number)
            )
            if prior is not None and prior[0] != name:
                data: dict[str, Json] = {
                    "module": module,
                    "segment_id": number,
                    "name": name,
                    "was": prior[0],
                }
                found.append(_finding(name, "segment_renamed", data))
    return found


def _removed(now: Mapping[str, _Held], was: Mapping[str, _Held]) -> list[Finding]:
    found: list[Finding] = []
    numbers = dict.fromkeys(n for held in was.values() for n in held)
    for number in numbers:
        gone = [
            module
            for module, held in was.items()
            if number in held and module in now and number not in now[module]
        ]
        if gone and any(number in held for held in now.values()):
            name = was[gone[0]][number][0]
            data: dict[str, Json] = {
                "segment": name,
                "segment_id": number,
                "modules": list(gone),
            }
            found.append(_finding(name, "shared_item_removed", data))
    return found


def shared_segments(
    modules: Mapping[str, Json], stored: Mapping[str, Json], scope: Scope
) -> tuple[Mapping[str, tuple[Edit, ...]], tuple[Finding, ...]]:
    """What each segment new to one shared module gives every shared module."""
    group = shared_modules()
    if scope.layer == "edge" or not group:
        return _NO_EDITS, ()
    given = {
        m: modules[m] if m in modules else stored[m]
        for m in group
        if m in modules or m in stored
    }
    now = {m: _held(value) for m, value in given.items()}
    was = {m: _held(stored[m]) for m in group if m in stored}
    findings = [
        *_disagreements(was),
        *_renamed(now, was, group[0]),
        *_removed(now, was),
    ]
    new: dict[int, Json] = {}
    for module, held in now.items():
        for number, (_, entry) in held.items():
            if number not in was.get(module, {}):
                new.setdefault(number, entry["segment"])
    known = {
        name: (number, entry["segment"])
        for held in now.values()
        for number, (name, entry) in held.items()
    }
    edits: dict[str, tuple[Edit, ...]] = {}
    for module in group:
        items = _items(given.get(module))
        if module not in now or items is None:
            continue
        named = _named(items, known)
        wanted = (
            template_entry(module, descriptor)
            for number, descriptor in new.items()
            if number not in now[module] and number not in named
        )
        at = Scope(scope.layer, module)
        stated = (n for n in now[module] if n not in was.get(module, {}))
        found = (
            *_described(module, items, named, at),
            *_completed(module, items, stated, at),
            *_added(module, items, wanted, at),
        )
        if found:
            edits[module] = found
    return edits, tuple(findings)


def _change(name: str, number: int, change: str) -> Finding:
    data: dict[str, Json] = {"segment": name, "segment_id": number, "change": change}
    return _finding(name, "inherited_item", data)


def _changes(before: Json, edge: Json, profile: list[int]) -> list[Finding]:
    was, now = _held(before), _held(edge)
    # a save writes the segments the edge lacked as read after its own, in profile order
    placed = [n for n in profile if n in now and n not in was]
    lacked = frozenset(placed)
    at = {number: index for index, number in enumerate(now)}
    wanted = [n for n in now if n not in lacked] + placed
    return [
        _change(now[number][0], number, "move")
        for index, number in enumerate(wanted)
        if number in lacked and at[number] != index
    ]


def inherited_segments(
    module: str,
    edge: Json,
    profile: Json,
    scope: Scope,
    *,
    before: Json | None = None,
) -> tuple[tuple[Add, ...], tuple[Finding, ...]]:
    """An empty entry for each profile segment the edge lacks, after the edge's own."""
    field = _segments_field(module)
    if (
        scope.layer != "edge"
        or module not in EMPTY_LISTS
        or field is None
        or field.annotation(InheritedItems) is None
    ):
        return (), ()
    items, held = _items(edge), _items(profile)
    if not is_dict(edge) or not is_dict(profile) or items is None or held is None:
        return (), ()
    if any(
        is_dict(e) and is_dict(e.get("segment")) and type(segment_id(e)) is not int
        for e in items
    ):
        return (), ()
    seen = {segment_id(entry) for entry in items}
    missing: list[Json] = []
    inherited: list[int] = []
    for entry in held:
        number = segment_id(entry)
        if type(number) is int and number not in inherited:
            inherited.append(number)
        if number is None or number in seen or not is_dict(entry):
            continue
        seen.add(number)
        missing.append(_placeholder(module, entry["segment"]))
    edits = _added(module, items, missing, Scope("edge", module))
    findings = () if before is None else tuple(_changes(before, edge, inherited))
    return edits, findings
