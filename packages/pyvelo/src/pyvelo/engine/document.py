import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Literal

from pyvelo.engine import layers, legacy
from pyvelo.engine.diff import diff
from pyvelo.engine.json import ABSENT, Absent, Json, Value, copy_json, is_dict
from pyvelo.engine.names import NameLookup
from pyvelo.engine.paths import (
    AtStep,
    EntryStep,
    FieldStep,
    ItemStep,
    Path,
    PathError,
    Step,
    parse,
)
from pyvelo.engine.places import Scope, field_place, root_place
from pyvelo.engine.places import variant as place_variant
from pyvelo.engine.schema import (
    MODULE_NAMES,
    Field,
    List,
    Map,
    Node,
    Object,
    Tuple,
    Union,
)
from pyvelo.engine.text import key_text

type DocumentRule = Literal[
    "not_json",
    "unknown_key",
    "directive",
    "duplicate",
    "null_refused",
    "masked_secret",
    "server_owned",
    "layer",
    "invalid",
    "names",
    "exists",
    "no_item",
    "several_items",
    "anchor",
    "anchor_profile",
    "nothing_to_delete",
    "close_name",
    "owns_place",
    "address",
    "compose",
]

type NoteRule = Literal["nothing_to_delete", "close_name", "not_idempotent"]


class DocumentError(ValueError):
    path: Path
    rule: DocumentRule
    data: Mapping[str, Json]

    def __init__(
        self, path: Path, rule: DocumentRule, data: Mapping[str, Json] | None = None
    ) -> None:
        super().__init__(f"{rule} at {path.steps}")
        self.path = path
        self.rule = rule
        self.data = {} if data is None else data


@dataclass(frozen=True, slots=True)
class Note:
    path: Path
    rule: NoteRule
    names: tuple[str, ...] = ()


def new_uuid() -> Json:
    return str(uuid.uuid4())


_UNSCOPED = Scope()


@dataclass(frozen=True, slots=True)
class Context:
    scope: Scope = _UNSCOPED
    profile: Value = ABSENT
    names: NameLookup | None = None
    new_id: Callable[[], Json] = field(default=new_uuid, compare=False)


_NO_CONTEXT = Context()


@dataclass(frozen=True, slots=True)
class Reading:
    value: Json
    notes: tuple[Note, ...] = ()
    pins: tuple[Path, ...] = ()
    reached: tuple[Path, ...] = ()


@dataclass(frozen=True, slots=True)
class AnyItem:
    pass


type PatternStep = Step | AnyItem


@dataclass(frozen=True, slots=True)
class OwnedPattern:
    steps: tuple[PatternStep, ...]


type Owns = tuple[OwnedPattern, ...]


def _step_name(step: Step) -> str:
    match step:
        case FieldStep(wire):
            return wire
        case ItemStep(key):
            return key_text(key)
        case AtStep(index):
            return f"#{index}"
        case EntryStep(key):
            return str(key)


def nest(path: Path, document: Json) -> Json:
    nested: Json = document
    for step in reversed(path.steps):
        nested = {_step_name(step): nested}
    return nested


def address(root: Object, at: str | Path | None) -> Path:
    if at is None:
        return Path()
    if isinstance(at, Path):
        return at
    try:
        return parse(at, root, "shown")
    except PathError:
        pass
    try:
        return parse(at, root, "wire")
    except PathError:
        raise DocumentError(Path(), "address", {"at": at}) from None


def configuration_documents(document: Json) -> dict[str, Json]:
    if not is_dict(document):
        raise DocumentError(Path(), "not_json")
    vco_names = set(MODULE_NAMES.values())
    split: dict[str, Json] = {}
    for key, value in document.items():
        here = Path((FieldStep(key),))
        module = MODULE_NAMES.get(key, key)
        if module not in vco_names:
            raise DocumentError(here, "unknown_key")
        if module in split:
            raise DocumentError(here, "duplicate")
        if not is_dict(value):
            raise DocumentError(here, "not_json")
        split[module] = value
    return split


def _brackets(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    index = 0
    quoted = False
    start = -1
    while index < len(text):
        char = text[index]
        if quoted:
            if char == "\\":
                index += 1
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char == "[" and start < 0:
            start = index
        elif char == "]" and start >= 0:
            spans.append((start, index + 1))
            start = -1
        index += 1
    return spans


def _star_positions(text: str) -> tuple[list[int], str]:
    stars: list[int] = []
    pieces: list[str] = []
    last = 0
    for number, (start, end) in enumerate(_brackets(text)):
        if text[start:end] == "[*]":
            stars.append(number)
            pieces.extend((text[last:start], "[#0]"))
            last = end
    pieces.append(text[last:])
    return stars, "".join(pieces)


def _variants(node: Node) -> tuple[Node, ...]:
    return node.variants if isinstance(node, Union) else (node,)


def _below(node: Node, step: Step) -> list[Node]:
    found: list[Node] = []
    for variant in _variants(node):
        if isinstance(step, FieldStep) and isinstance(variant, Object):
            member = variant.by_key(step.wire)
            if member is not None:
                found.append(member.node)
        elif isinstance(step, ItemStep | AtStep) and isinstance(variant, List):
            found.append(variant.item)
        elif (
            isinstance(step, AtStep)
            and isinstance(variant, Tuple)
            and step.index < len(variant.items)
        ):
            found.append(variant.items[step.index])
        elif isinstance(step, EntryStep) and isinstance(variant, Map):
            found.append(variant.value)
    return found


def _ends(root: Object, path: Path) -> list[Node]:
    nodes: list[Node] = [root]
    for step in path.steps:
        nodes = [below for node in nodes for below in _below(node, step)]
    return [variant for node in nodes for variant in _variants(node)]


def _end_fields(root: Object, path: Path) -> list[tuple[Object, Field]]:
    if not path.steps or not isinstance(path.steps[-1], FieldStep):
        return []
    wire = path.steps[-1].wire
    parents = [p for p in _ends(root, Path(path.steps[:-1])) if isinstance(p, Object)]
    return [(p, f) for p in parents if (f := p.by_key(wire)) is not None]


def _ownable_end(root: Object, path: Path) -> bool:
    if any(isinstance(end, List) for end in _ends(root, path)):
        return True
    return any(
        layers.kind(field) == "inheritable" or layers.group_of(obj, field) is not None
        for obj, field in _end_fields(root, path)
    )


def parse_owned(text: str, root: Object) -> OwnedPattern:
    stars, replaced = _star_positions(text)
    path = address(root, replaced)
    steps: list[PatternStep] = []
    number = 0
    for step in path.steps:
        if isinstance(step, ItemStep | AtStep):
            steps.append(AnyItem() if number in stars else step)
            number += 1
        else:
            steps.append(step)
    if not _ownable_end(root, path):
        raise DocumentError(path, "owns_place", {"at": text})
    return OwnedPattern(tuple(steps))


def _step_matches(pattern_step: PatternStep, step: Step) -> bool:
    if isinstance(pattern_step, AnyItem):
        return isinstance(step, ItemStep | AtStep)
    return pattern_step == step


def _agree(pattern: OwnedPattern, path: Path) -> bool:
    return all(
        _step_matches(p, s) for p, s in zip(pattern.steps, path.steps, strict=False)
    )


def matches(pattern: OwnedPattern, path: Path) -> bool:
    return len(pattern.steps) == len(path.steps) and _agree(pattern, path)


def covers(pattern: OwnedPattern, path: Path) -> bool:
    return len(pattern.steps) <= len(path.steps) and _agree(pattern, path)


def under(path: Path, pattern: OwnedPattern) -> bool:
    return len(path.steps) <= len(pattern.steps) and _agree(pattern, path)


def _object_variant(obj: Object, field: Field, value: Json) -> Object | None:
    chosen = place_variant(field_place(root_place(obj), field), value)
    if chosen is None or not isinstance(chosen.node, Object):
        return None
    return chosen.node


def _field_changed(
    obj: Object,
    field: Field,
    before: dict[str, Json],
    after: dict[str, Json],
    scope: Scope,
) -> bool:
    old = before.get(field.wire, ABSENT)
    new = after.get(field.wire, ABSENT)
    if is_dict(old) and is_dict(new):
        inner = _object_variant(obj, field, old)
        if inner is not None and inner == _object_variant(obj, field, new):
            return changed(inner, old, new, scope)
    was = {} if isinstance(old, Absent) else {field.wire: old}
    now = {} if isinstance(new, Absent) else {field.wire: new}
    return bool(diff(obj, was, now, scope))


def changed(obj: Object, before: Value, after: dict[str, Json], scope: Scope) -> bool:
    held = before if is_dict(before) else {}
    flags = legacy.flag_fields(obj)
    return any(
        _field_changed(obj, field, held, after, scope)
        for field in obj.fields
        if field not in flags
        and not legacy.is_edge_local(field)
        and layers.kind(field) != "inheritable"
    )


def turn_on_flags(
    obj: Object,
    before: Value,
    after: dict[str, Json],
    scope: Scope,
    *,
    rebuilt: bool = False,
) -> dict[str, Json]:
    flags = legacy.flag_fields(obj)
    if not flags or not (rebuilt or changed(obj, before, after, scope)):
        return after
    turned = copy_json(after)
    for flag in flags:
        turned[flag.wire] = True
    return turned
