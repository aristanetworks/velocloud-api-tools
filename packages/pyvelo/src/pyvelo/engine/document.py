import math
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Literal, cast, get_args, get_origin

from pyvelo.engine import layers, legacy
from pyvelo.engine.diff import Add, Edit, Replace, Set, diff, diff_at
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    copy_json,
    is_dict,
    same_json,
)
from pyvelo.engine.names import (
    NameLookup,
    NameNotFound,
    NamesNotLoaded,
    is_name,
    resolve_text,
)
from pyvelo.engine.normalize import canon, default_of, is_owned, strip_owned
from pyvelo.engine.pairing import value_at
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
from pyvelo.engine.places import Place, Scope, field_place, root_place
from pyvelo.engine.places import variant as place_variant
from pyvelo.engine.schema import (
    MODULE_NAMES,
    Field,
    Group,
    List,
    Map,
    Node,
    Object,
    Opaque,
    Scalar,
    Tuple,
    Union,
    check_value,
)
from pyvelo.engine.secrets import MASK, is_mask, is_secret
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


def _object_variant(
    place: Place, field: Field, value: Json
) -> tuple[Place, Object] | None:
    chosen = place_variant(field_place(place, field), value)
    if chosen is None or not isinstance(chosen.node, Object):
        return None
    return chosen, chosen.node


def _field_changed(
    place: Place,
    field: Field,
    before: dict[str, Json],
    after: dict[str, Json],
    scope: Scope,
) -> bool:
    old = before.get(field.wire, ABSENT)
    new = after.get(field.wire, ABSENT)
    if is_dict(old) and is_dict(new):
        inner = _object_variant(place, field, old)
        if inner is not None and inner == _object_variant(place, field, new):
            return changed(inner[1], old, new, scope, place=inner[0])
    was = {} if isinstance(old, Absent) else {field.wire: old}
    now = {} if isinstance(new, Absent) else {field.wire: new}
    return bool(diff_at(place, was, now, scope))


def changed(
    obj: Object,
    before: Value,
    after: dict[str, Json],
    scope: Scope,
    *,
    place: Place | None = None,
) -> bool:
    here = root_place(obj) if place is None else place
    held = before if is_dict(before) else {}
    flags = legacy.flag_fields(obj)
    return any(
        _field_changed(here, field, held, after, scope)
        for field in obj.fields
        if field not in flags
        and not legacy.is_edge_local(field)
        and layers.kind(field) != "inheritable"
    )


def turn_on_flags(  # noqa: PLR0913 (the place is optional, as in changed)
    obj: Object,
    before: Value,
    after: dict[str, Json],
    scope: Scope,
    *,
    rebuilt: bool = False,
    place: Place | None = None,
) -> dict[str, Json]:
    flags = legacy.flag_fields(obj)
    if not flags or not (rebuilt or changed(obj, before, after, scope, place=place)):
        return after
    turned = copy_json(after)
    for flag in flags:
        turned[flag.wire] = True
    return turned


_MAX_DEPTH = 64
_PIN = "_pin"


@dataclass(frozen=True, slots=True)
class _Keep:
    pass


_KEEP = _Keep()

type _Outcome = Json | Absent | _Keep


def _check_json(value: object, path: Path) -> None:
    if value is None or isinstance(value, bool | int | str):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise DocumentError(path, "not_json")
        return
    if not isinstance(value, list | dict) or len(path.steps) >= _MAX_DEPTH:
        raise DocumentError(path, "not_json")
    if isinstance(value, list):
        for index, item in enumerate(cast("list[object]", value)):
            _check_json(item, path.child(AtStep(index)))
        return
    for key, item in cast("dict[object, object]", value).items():
        if not isinstance(key, str):
            raise DocumentError(path, "not_json")
        _check_json(item, path.child(FieldStep(key)))


def _stated(
    place: Place, obj: Object, doc: dict[str, Json]
) -> dict[str, tuple[Field, Json]]:
    found: dict[str, tuple[Field, Json]] = {}
    for key, value in doc.items():
        here = place.path.child(FieldStep(key))
        if key.startswith("_"):
            raise DocumentError(here, "directive")
        named = obj.by_key(key)
        if named is None:
            raise DocumentError(here, "unknown_key")
        if named.wire in found:
            raise DocumentError(here, "duplicate")
        found[named.wire] = (named, value)
    return found


def _held_key(named: Field, held: dict[str, Json]) -> str | None:
    return next((k for k in (named.wire, *named.keys) if k in held), None)


def _held_value(named: Field, held: dict[str, Json]) -> Value:
    key = _held_key(named, held)
    return ABSENT if key is None else held[key]


def _unpinned(here: Place, value: Json) -> tuple[bool, Json]:
    if not is_dict(value) or _PIN not in value:
        return False, value
    if len(value) != 1:
        raise DocumentError(here.path, "directive")
    return True, value[_PIN]


def _assembled(
    obj: Object, held: dict[str, Json], outcomes: dict[str, _Outcome]
) -> dict[str, Json] | None:
    changes: list[tuple[str, Json | Absent]] = []
    for wire, out in outcomes.items():
        if isinstance(out, _Keep):
            continue
        key = _held_key(obj.by_wire_or_key[wire], held)
        if isinstance(out, Absent):
            if key is not None:
                changes.append((key, out))
        elif key is None or held[key] is not out:
            changes.append((wire if key is None else key, out))
    if not changes:
        return None
    result = {key: copy_json(value) for key, value in held.items()}
    for key, out in changes:
        if isinstance(out, Absent):
            del result[key]
        else:
            result[key] = out
    return result


def _choose(
    here: Place, value: dict[str, Json], old: Value
) -> tuple[Place | None, bool]:
    node = here.node
    if not isinstance(node, Union):
        return here, False
    stored = place_variant(here, old) if is_dict(old) else None
    if stored is None or not isinstance(stored.node, Object) or not is_dict(old):
        return place_variant(here, value), False
    if node.tag is None:
        return stored, False
    picked = place_variant(here, {**old, **value})
    if picked is None or picked.node == stored.node:
        return stored, False
    return picked, True


def _holds_bool(tp: object) -> bool:
    if get_origin(tp) is Literal:
        return any(isinstance(arg, bool) for arg in get_args(tp))
    return tp is bool


def _takes_bool(node: Node) -> bool:
    scalars = [v for v in _variants(node) if isinstance(v, Scalar)]
    if not scalars or any(isinstance(v, Opaque) for v in _variants(node)):
        return True
    return any(_holds_bool(tp) for v in scalars for tp in v.types)


def _absent_or_null(value: Value) -> bool:
    return value is None or isinstance(value, Absent)


def _step_of(node: Node, part: str | int) -> tuple[Step, Node] | None:
    match node, part:
        case Object() as obj, str():
            found = obj.by_key(part)
            return None if found is None else (FieldStep(found.wire), found.node)
        case List(item), int():
            return AtStep(part), item
        case Tuple(items), int() if part < len(items):
            return AtStep(part), items[part]
        case Map(_, value), _:
            return EntryStep(part), value
        case _:
            return None


def _loc_path(root: Object, loc: Sequence[str | int]) -> Path:
    steps: list[Step] = []
    nodes: list[Node] = [root]
    for part in loc:
        moves = [
            move
            for node in nodes
            for choice in _variants(node)
            if (move := _step_of(choice, part)) is not None
        ]
        if moves:
            step = moves[0][0]
            steps.append(step)
            nodes = [below for taken, below in moves if taken == step]
    return Path(tuple(steps))


def _check_valid(
    root: Object, value: Json, stored: Json, layer: Literal["edge", "profile"] | None
) -> None:
    errors = check_value(root, value, layer)
    if not errors:
        return
    known = set(check_value(root, stored, layer))
    for loc, kind_of in errors:
        if (loc, kind_of) not in known:
            raise DocumentError(_loc_path(root, loc), "invalid", {"type": kind_of})


@dataclass(frozen=True, slots=True)
class _Within:
    place: Place
    obj: Object
    held: dict[str, Json]
    profile: Value


@dataclass(frozen=True, slots=True)
class _Slot:
    here: Place
    named: Field
    old: Value
    profile: Value


@dataclass(slots=True)
class _Reader:
    ctx: Context
    pins: list[Path] = field(default_factory=list[Path])
    reached: list[Path] = field(default_factory=list[Path])

    @property
    def scope(self) -> Scope:
        return self.ctx.scope

    def object(
        self, place: Place, doc: dict[str, Json], stored: Value, profile: Value
    ) -> Json:
        obj = place.node
        if not isinstance(obj, Object):
            raise TypeError(f"{type(obj).__name__} has no fields")
        stated = _stated(place, obj, doc)
        within = _Within(place, obj, stored if is_dict(stored) else {}, profile)
        outcomes: dict[str, _Outcome] = {}
        if self.scope.layer == "edge":
            for group in obj.groups:
                outcomes.update(self.group(within, group, stated))
        for wire, (named, value) in stated.items():
            if wire not in outcomes:
                outcomes[wire] = self.field(
                    within, named, value, built=not is_dict(stored)
                )
        result = _assembled(obj, within.held, outcomes)
        if result is None:
            return stored if is_dict(stored) else {}
        return turn_on_flags(obj, stored, result, self.scope, place=place)

    def slot(self, within: _Within, named: Field) -> _Slot:
        profile = layers.profile_counterpart(
            within.place, within.profile, FieldStep(named.wire), None, self.scope
        )
        return _Slot(
            field_place(within.place, named),
            named,
            _held_value(named, within.held),
            profile,
        )

    def field(
        self, within: _Within, named: Field, value: Json, *, built: bool
    ) -> _Outcome:
        slot = self.slot(within, named)
        pinned, value = _unpinned(slot.here, value)
        outcome = self.value(slot, value, pinned=pinned)
        if not pinned and not built and self.same(within.place, slot, outcome):
            outcome = _KEEP
        if not layers.writable(named, self.scope.layer):
            if isinstance(outcome, _Keep):
                return _KEEP
            raise DocumentError(slot.here.path, "layer")
        if pinned:
            self.pins.append(slot.here.path)
        return outcome

    def same(self, place: Place, slot: _Slot, new: _Outcome) -> bool:
        if isinstance(new, _Keep):
            return True
        wire = slot.named.wire
        was = {} if isinstance(slot.old, Absent) else {wire: slot.old}
        now = {} if isinstance(new, Absent) else {wire: new}
        return not diff_at(place, was, now, self.scope)

    def value(self, slot: _Slot, value: Json, *, pinned: bool) -> _Outcome:
        named = slot.named
        if is_secret(named) and is_mask(value):
            return self.mask(slot, pinned=pinned)
        if isinstance(value, bool) and not _takes_bool(slot.here.node):
            raise DocumentError(slot.here.path, "invalid", {"type": "bool_as_number"})
        if isinstance(value, str) and is_name(named, value):
            value = self.resolved(slot, value)
        if is_owned(slot.here, self.scope):
            return self.owned(slot, value)
        if value is None:
            return self.null(slot, pinned=pinned)
        inherits = layers.inherits_here(named, self.scope)
        if inherits and not layers.is_local(named, slot.old):
            return self.inherited(slot, value, pinned=pinned)
        new = self.plain(slot.here, value, slot.old, slot.profile)
        return layers.make_local(named, new) if pinned and inherits else new

    @staticmethod
    def mask(slot: _Slot, *, pinned: bool) -> _Outcome:
        if _absent_or_null(slot.old):
            raise DocumentError(slot.here.path, "masked_secret")
        return slot.old if pinned else _KEEP

    def resolved(self, slot: _Slot, text: str) -> Json:
        try:
            return resolve_text(slot.named, text, self.ctx.names)
        except (NameNotFound, NamesNotLoaded) as error:
            data: dict[str, Json] = {"identity": error.identity.__name__, "text": text}
        raise DocumentError(slot.here.path, "names", data)

    def owned(self, slot: _Slot, value: Json) -> _Outcome:
        old = slot.old
        if not isinstance(old, Absent) and same_json(
            canon(slot.here, value, self.scope), canon(slot.here, old, self.scope)
        ):
            return _KEEP
        shown: Json = None if isinstance(old, Absent) else old
        if is_secret(slot.named) and shown is not None:
            shown = MASK
        raise DocumentError(slot.here.path, "server_owned", {"stored": shown})

    def null(self, slot: _Slot, *, pinned: bool) -> _Outcome:
        named = slot.named
        if layers.inherits_here(named, self.scope):
            if pinned:
                raise DocumentError(slot.here.path, "null_refused")
            if layers.is_local(named, slot.old):
                return layers.inherit(named, slot.old)
            return _KEEP
        if named.nullable:
            return None
        if isinstance(default_of(named, self.scope), Absent) and not named.required:
            return ABSENT
        raise DocumentError(slot.here.path, "null_refused")

    def base(self, slot: _Slot) -> Value:
        return layers.localize_base(slot.here, slot.old, slot.profile, self.scope)

    def inherited(self, slot: _Slot, value: Json, *, pinned: bool) -> _Outcome:
        if is_dict(value) and not value and not pinned:
            return _KEEP
        if is_dict(value):
            new = self.plain(slot.here, value, self.base(slot), slot.profile)
        else:
            new = self.plain(slot.here, value, ABSENT, slot.profile)
        if not pinned and self.runs_as(slot, new):
            return _KEEP
        return layers.make_local(slot.named, new)

    def runs_as(self, slot: _Slot, new: Json) -> bool:
        runs = layers.runs_with(slot.named, slot.old, slot.profile, self.scope)
        if isinstance(runs, Absent):
            return False
        was = layers.make_local(slot.named, runs)
        now = layers.make_local(slot.named, new)
        return not diff_at(slot.here, was, now, self.scope)

    def plain(self, here: Place, value: Json, old: Value, profile: Value) -> Json:
        if is_dict(value):
            chosen, rebuilt = _choose(here, value, old)
            if chosen is not None and isinstance(chosen.node, Object):
                if rebuilt and is_dict(old):
                    return self.rebuilt(here, chosen, value, old, profile)
                return self.object(chosen, value, old, profile)
        if any(isinstance(v, List | Map) for v in _variants(here.node)):
            return self.collection(here, value, old, profile)
        return copy_json(value)

    def collection(self, here: Place, value: Json, old: Value, profile: Value) -> Json:
        del here, old, profile
        return copy_json(value)

    def rebuilt(
        self,
        here: Place,
        chosen: Place,
        value: dict[str, Json],
        old: dict[str, Json],
        profile: Value,
    ) -> Json:
        obj = chosen.node
        body = self.object(chosen, value, ABSENT, profile)
        if not isinstance(obj, Object) or not is_dict(body):
            return body
        was = place_variant(here, old)
        before = was.node if was is not None and isinstance(was.node, Object) else obj
        stated = {f.wire for key in value if (f := obj.by_key(key)) is not None}
        result = dict(body)
        for key, item in old.items():
            then, now = before.by_key(key), obj.by_key(key)
            if (
                then is not None
                and now is not None
                and then.wire == now.wire
                and now.wire not in stated
                and now.wire not in result
            ):
                result[now.wire] = copy_json(item)
        return turn_on_flags(obj, old, result, self.scope, rebuilt=True, place=chosen)

    def group(
        self, within: _Within, group: Group, stated: dict[str, tuple[Field, Json]]
    ) -> dict[str, _Outcome]:
        members = [within.obj.field(attr) for attr in group.members]
        given = {m.wire: stated[m.wire][1] for m in members if m.wire in stated}
        if not given:
            return {}
        if any(value is None for value in given.values()):
            return self.inherit_group(within, group, members, given)
        anchor = within.obj.field(group.anchor)
        if layers.is_local(anchor, _held_value(anchor, within.held)):
            return {}
        return self.localize_group(within, group, members, given)

    def inherit_group(
        self,
        within: _Within,
        group: Group,
        members: list[Field],
        given: dict[str, Json],
    ) -> dict[str, _Outcome]:
        valued = [wire for wire, value in given.items() if value is not None]
        if valued:
            here = within.place.path.child(FieldStep(valued[0]))
            raise DocumentError(here, "layer", {"group": group.name})
        outcomes: dict[str, _Outcome] = {}
        for member in members:
            slot = self.slot(within, member)
            local = layers.is_local(member, slot.old)
            outcomes[member.wire] = layers.inherit(member, slot.old) if local else _KEEP
            self.reached.append(slot.here.path)
        return outcomes

    def stated_member(self, slot: _Slot, value: Json) -> tuple[_Outcome, bool]:
        pinned, value = _unpinned(slot.here, value)
        if pinned:
            self.pins.append(slot.here.path)
        out = self.value(slot, value, pinned=True)
        equal = not pinned and (
            isinstance(out, _Keep)
            or (not isinstance(out, Absent) and self.runs_as(slot, out))
        )
        return out, equal

    def localize_group(
        self,
        within: _Within,
        group: Group,
        members: list[Field],
        given: dict[str, Json],
    ) -> dict[str, _Outcome]:
        slots = [self.slot(within, member) for member in members]
        read = {
            slot.named.wire: self.stated_member(slot, given[slot.named.wire])
            for slot in slots
            if slot.named.wire in given
        }
        if all(equal for _, equal in read.values()):
            return dict.fromkeys(given, _KEEP)
        outcomes: dict[str, _Outcome] = {}
        for slot in slots:
            out = read.get(slot.named.wire, (_KEEP, True))[0]
            if isinstance(out, _Keep) and not layers.is_local(slot.named, slot.old):
                out = self.copied(slot, group)
            outcomes[slot.named.wire] = out
            self.reached.append(slot.here.path)
        return outcomes

    def copied(self, slot: _Slot, group: Group) -> Json:
        member = slot.named
        source = layers.runs_with(member, slot.old, slot.profile, self.scope)
        if _absent_or_null(source):
            source = default_of(member, Scope("profile", self.scope.module))
        if isinstance(source, Absent) or source is None:
            raise DocumentError(slot.here.path, "layer", {"group": group.name})
        return layers.make_local(member, strip_owned(slot.here, source, self.scope))


def read_document(  # noqa: PLR0913 (the reading's inputs, as target takes them)
    root: Object,
    document: Json,
    stored: Json,
    *,
    owns: Owns = (),
    ctx: Context = _NO_CONTEXT,
    at: str | Path | None = None,
    strict_names: bool = False,
) -> Reading:
    del owns, strict_names
    where = address(root, at)
    _check_json(document, where)
    doc = nest(where, document)
    if not is_dict(doc):
        raise DocumentError(Path(), "not_json")
    reader = _Reader(ctx)
    value = reader.object(root_place(root), doc, stored, ctx.profile)
    if value is not stored:
        _check_valid(root, value, stored, ctx.scope.layer)
    return Reading(value, pins=tuple(reader.pins), reached=tuple(reader.reached))


def target(  # noqa: PLR0913 (the reading's inputs)
    root: Object,
    document: Json,
    stored: Json,
    *,
    owns: Owns = (),
    ctx: Context = _NO_CONTEXT,
    at: str | Path | None = None,
) -> Json:
    return read_document(root, document, stored, owns=owns, ctx=ctx, at=at).value


def _within(path: Path, outer: Path) -> bool:
    return path.steps[: len(outer.steps)] == outer.steps


def _carries(edit: Edit, pin: Path) -> bool:
    if _within(edit.path, pin):
        return True
    return isinstance(edit, Set | Add | Replace) and _within(pin, edit.path)


def plan_edits(
    root: Object, stored: Json, reading: Reading, scope: Scope
) -> tuple[Edit, ...]:
    edits = diff(root, stored, reading.value, scope)
    pinned = [
        Set(pin, ABSENT, value_at(root, reading.value, pin, scope=scope))
        for pin in reading.pins
        if not any(_carries(edit, pin) for edit in edits)
        and isinstance(value_at(root, stored, pin, scope=scope), Absent)
    ]
    return (*edits, *pinned)
