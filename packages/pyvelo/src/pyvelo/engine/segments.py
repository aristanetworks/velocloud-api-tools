import functools
import json
import re
from collections.abc import Iterable, Mapping
from importlib.resources import files
from types import MappingProxyType
from typing import Final, cast

from pyvelo.engine.annotations import InheritedItems, SharedAcross
from pyvelo.engine.diff import Add, Edit, Set
from pyvelo.engine.findings import Finding, Severity
from pyvelo.engine.json import ABSENT, Json, copy_json, is_dict, is_list
from pyvelo.engine.pairing import ListKeys
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope, field_place, root_place
from pyvelo.engine.schema import MODULE_ROOTS, Field, schema_of
from pyvelo.engine.segment_ids import entry_segment
from pyvelo.engine.templates import PACKAGE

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
_SEVERITIES: Final[Mapping[str, Severity]] = MappingProxyType(
    {"segments_disagree": "warning", "shared_segment_added": "note"}
)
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


def segment_numbers(data: Json) -> frozenset[int]:
    """The segment IDs a module's ``segments`` list holds."""
    held = data.get(SEGMENTS) if is_dict(data) else None
    entries = held if is_list(held) else []
    return frozenset(n for e in entries if (n := entry_segment(e)) is not None)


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
        number = entry_segment(entry)
        if is_dict(entry) and number is not None and number not in found:
            found[number] = (_name(entry, number), entry)
    return found


def _at(name: str) -> Path:
    return Path((FieldStep(SEGMENTS), ItemStep(name)))


def _finding(name: str, rule: str, data: dict[str, Json]) -> Finding:
    return Finding(Path(()), _at(name), rule, _SEVERITIES.get(rule, "refusal"), data)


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
        if not is_dict(entry) or entry_segment(entry) not in numbers:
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
        if entry_segment(entry) is None and isinstance(name, str) and name in known:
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


def _union_notes(
    added: Mapping[int, list[str]], names: Mapping[int, str]
) -> list[Finding]:
    found: list[Finding] = []
    for number, modules in added.items():
        name = names[number]
        data: dict[str, Json] = {
            "segment": name,
            "segment_id": number,
            "modules": list(modules),
        }
        found.append(_finding(name, "shared_segment_added", data))
    return found


def shared_segments(
    modules: Mapping[str, Json], stored: Mapping[str, Json], scope: Scope
) -> tuple[Mapping[str, tuple[Edit, ...]], tuple[Finding, ...]]:
    """Segments each shared module takes: new to another, or read and left out."""
    group = shared_modules()
    if scope.layer == "edge" or not group:
        return _NO_EDITS, ()
    given = {
        m: modules[m] if m in modules else stored[m]
        for m in group
        if m in modules or m in stored
    }
    now = {m: _held(value) for m, value in given.items()}
    was = {
        m: _held(stored[m])
        for m in group
        if is_dict(row := stored.get(m)) and SEGMENTS in row
    }
    findings = [*_disagreements(was), *_renamed(now, was, group[0])]
    every: dict[int, Json] = {}
    new: set[int] = set()
    names: dict[int, str] = {}
    for module, held in now.items():
        for number, (name, entry) in held.items():
            every.setdefault(number, entry["segment"])
            names.setdefault(number, name)
            if number not in was.get(module, {}):
                new.add(number)
    known = {
        name: (number, entry["segment"])
        for held in now.values()
        for number, (name, entry) in held.items()
    }
    edits: dict[str, tuple[Edit, ...]] = {}
    taken: dict[int, list[str]] = {}
    for module in group:
        items = _items(given.get(module))
        if module not in now or items is None:
            continue
        named = _named(items, known)
        read = was.get(module)
        missing = [
            n
            for n in every
            if n not in now[module]
            and n not in named
            and (read is None or n in new or n in read)
        ]
        for number in missing:
            taken.setdefault(number, []).append(module)
        wanted = (
            copy_json(read[n][1])
            if read is not None and n in read
            else template_entry(module, every[n])
            for n in missing
        )
        at = Scope(scope.layer, module)
        stated = (n for n in now[module] if n not in was.get(module, {}))
        added = _added(module, items, wanted, at)
        held = given.get(module)
        start = (
            (Set(Path((FieldStep(SEGMENTS),)), ABSENT, []),)
            if added and is_dict(held) and SEGMENTS not in held
            else ()
        )
        found = (
            *_described(module, items, named, at),
            *_completed(module, items, stated, at),
            *start,
            *added,
        )
        if found:
            edits[module] = found
    findings.extend(_union_notes(taken, names))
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
        is_dict(e) and is_dict(e.get("segment")) and entry_segment(e) is None
        for e in items
    ):
        return (), ()
    seen = {entry_segment(entry) for entry in items}
    missing: list[Json] = []
    inherited: list[int] = []
    for entry in held:
        number = entry_segment(entry)
        if number is not None and number not in inherited:
            inherited.append(number)
        if number is None or number in seen or not is_dict(entry):
            continue
        seen.add(number)
        missing.append(_placeholder(module, entry["segment"]))
    edits = _added(module, items, missing, Scope("edge", module))
    findings = () if before is None else tuple(_changes(before, edge, inherited))
    return edits, findings
