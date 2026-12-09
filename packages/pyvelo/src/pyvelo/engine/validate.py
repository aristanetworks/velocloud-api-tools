import enum
import functools
import json
import re
import uuid
from collections import Counter
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import Final, Literal, cast, final, get_origin

from pyvelo.engine import layers, schema
from pyvelo.engine.annotations import (
    Check,
    FixedList,
    Membership,
    MostItems,
    OnlyOnGlobalSegment,
    Provides,
    RefersTo,
    Related,
    Unique,
    UsedOnlyWhen,
)
from pyvelo.engine.fallbacks import Holding, sibling
from pyvelo.engine.findings import Finding, Severity
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    is_dict,
    is_list,
    same_json,
)
from pyvelo.engine.names import NameLookup, NameOverlay, names_of
from pyvelo.engine.normalize import default_of, holds_default, new_item_id_field
from pyvelo.engine.pairing import ListKeys, key_of, read_attr
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path, Step
from pyvelo.engine.places import (
    Layer,
    Place,
    Scope,
    entry_place,
    field_place,
    item_place,
    object_children,
    root_place,
    tuple_place,
    variant,
)
from pyvelo.engine.records import NO_ITEMS, ItemKey, ItemNames
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    Field,
    List,
    Map,
    Node,
    Object,
    Positional,
    Scalar,
    Tuple,
    Union,
    any_below,
    fields_reaching,
    node_objects,
    reaches,
    required_items_below,
    schema_of,
)
from pyvelo.engine.segment_ids import (
    UNBOUND,
    entry_segment,
    global_if_unbound,
    segment_value,
)
from pyvelo.engine.segments import SEGMENTS, TEMPLATE_KEYS, template_entry
from pyvelo.engine.text import KeyValue, key_text

type Member = str | int
type SetKey = tuple[str, int | None]
_UUID: Final = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
type Sets = Mapping[SetKey, frozenset[Member]]
OVERLAY_SET: Final = "wan_overlay_interface"
_RULE_MODULES: Final = ("QOS", "firewall")

_NO_DATA: Mapping[str, Json] = MappingProxyType({})
_NO_SETS: Sets = MappingProxyType({})
PORT: Final = "port"
LAG_MEMBER: Final = "lag_member"
RULE_REPAIRS: Final = ("deviceSettings",)
_WHOLE_NUMBER: Final = re.compile(r"-?[0-9]+")
_MARKS: Final = (
    RefersTo,
    Provides,
    FixedList,
    Check,
    MostItems,
    UsedOnlyWhen,
    OnlyOnGlobalSegment,
    Related,
    Unique,
)
_OWNED: Final = (
    RefersTo,
    Provides,
    FixedList,
    Check,
    MostItems,
    OnlyOnGlobalSegment,
    Unique,
    Related,
)
_JUDGEMENTS: Final = (Check, MostItems, OnlyOnGlobalSegment, Unique, Related)


class _Collect(enum.Flag):
    JUDGE = enum.auto()
    LOCATE = enum.auto()
    NAME = enum.auto()


@dataclass(frozen=True, slots=True)
class Located:
    path: Path
    set: SetKey
    member: Member
    in_use: bool = True


@dataclass(frozen=True, slots=True)
class Violation:
    path: Path
    rule: str
    data: Mapping[str, Json] = field(default=_NO_DATA)
    refused_if_stated: bool = field(default=False, compare=False)


def _member(value: Json) -> Member | None:
    match value:
        case bool():
            return None
        case int():
            return value
        case float() if value.is_integer():
            return int(value)
        case str() if _WHOLE_NUMBER.fullmatch(value):
            return int(value)
        case str():
            return value.lower()
        case _:
            return None


@dataclass(frozen=True, slots=True)
class _Unkeyed:
    index: int


type _Key = KeyValue | _Unkeyed
type _Occurrence = tuple[_Key, int]


def _keyed(
    place: Place, items: list[Json], scope: Scope, *, keep_repeats: bool = False
) -> tuple[dict[_Occurrence, tuple[int, Json]], Counter[_Key]]:
    found: dict[_Occurrence, tuple[int, Json]] = {}
    repeated: Counter[_Key] = Counter()
    for index, item in enumerate(items):
        key = key_of(place, item, scope)
        held = _Unkeyed(index) if key is None else key
        if (held, 0) in found:
            repeated[held] += 1
            if not keep_repeats:
                continue
        found[held, repeated[held]] = (index, item)
    return found, repeated


@functools.cache
def _template_items(module: str | None, wire: str) -> tuple[Json, ...]:
    if module is None or module not in TEMPLATE_KEYS:
        return ()
    entry = template_entry(module, {})
    held = entry.get(wire) if is_dict(entry) else None
    return tuple(held) if is_list(held) else ()


def _key_json(key: _Key) -> Json:
    if isinstance(key, _Unkeyed):
        return key.index
    return key_text(key) if isinstance(key, str | tuple) else key


def _changed(
    fixed: FixedList, place: Place, index: int, items: tuple[Json, Json]
) -> str | None:
    old, new = items
    if not is_dict(old) or not is_dict(new):
        return None if same_json(old, new) else ""
    chosen = variant(item_place(place, AtStep(index)), new)
    node = None if chosen is None else chosen.node
    fields = node.fields if isinstance(node, Object) else ()
    editable = {
        key for f in fields if f.attr in fixed.editable for key in (f.wire, *f.keys)
    }
    for key in {**old, **new}:
        if key in editable:
            continue
        if not same_json(old.get(key, ABSENT), new.get(key, ABSENT)):
            named = node.by_wire_or_key.get(key) if isinstance(node, Object) else None
            return key if named is None else named.attr
    return None


type _Trail = tuple[Step | Callable[[], Step], ...]


def _path(trail: _Trail) -> Path:
    return Path(tuple(s() if callable(s) else s for s in trail))


@final
class _Keyed:
    def __init__(self, place: Place, items: list[Json], scope: Scope) -> None:
        self._place: Place = place
        self._items: list[Json] = items
        self._scope: Scope = scope
        self._keys: ListKeys | None = None

    def step(self, index: int) -> Step:
        if self._keys is None:
            self._keys = ListKeys(self._place, self._items, self._scope)
        return self._keys.step(self._items, index)


@dataclass(frozen=True, slots=True)
class _Pending:
    trail: _Trail
    refers: RefersTo
    value: Json
    segment: int | None
    in_use: bool = True
    unbound: bool = False


def _overlay_named(pending: _Pending, number: int) -> Violation:
    data: dict[str, Json] = {
        "value": pending.value,
        "segment": number,
        "why": (
            f"{pending.value} has WAN overlay, so only the global segment's rules "
            f"may name it. Choose an interface that serves segment {number}."
        ),
    }
    return Violation(_path(pending.trail), "wan_overlay_interface_global_only", data)


def condition_holds(
    used: UsedOnlyWhen,
    at: Holding,
    holders: Sequence[Mapping[str, Json]],
    scope: Scope,
) -> bool:
    """Whether *used* holds; *holders* ends with the object holding the field."""
    if used.above:
        if len(holders) <= used.above:
            return True
        now = holders[-1 - used.above].get(used.field, ABSENT)
    else:
        now = sibling(at, used.field, scope)

    def among(values: tuple[Json, ...]) -> bool:
        return not isinstance(now, Absent) and any(same_json(now, v) for v in values)

    return not ((used.values and not among(used.values)) or among(used.unless))


def field_used(
    named: Field,
    at: Holding,
    holders: Sequence[Mapping[str, Json]],
    scope: Scope,
) -> bool:
    """Whether every ``UsedOnlyWhen`` condition of *named* holds."""
    return all(
        condition_holds(used, at, holders, scope)
        for used in named.annotations
        if isinstance(used, UsedOnlyWhen)
    )


@functools.cache
def switched_fields(obj: Object) -> tuple[Field, ...]:
    """The fields of *obj* that a section switch can turn off."""
    return tuple(
        named
        for named in obj.fields
        if any(
            isinstance(used, UsedOnlyWhen) and used.section
            for used in named.annotations
        )
    )


@functools.cache
def switched_near(obj: Object) -> bool:
    """Whether a section switch can turn off a field of *obj* or of its objects."""
    return bool(switched_fields(obj)) or any(
        switched_fields(inner)
        for named in obj.fields
        for inner in node_objects(named.node)
    )


def off_switches(
    named: Field,
    at: Holding,
    holders: Sequence[Mapping[str, Json]],
    scope: Scope,
) -> tuple[tuple[int, str], ...]:
    """How many holders up, and which, each section switch turning *named* off is."""
    return tuple(
        (used.above, used.field)
        for used in named.annotations
        if isinstance(used, UsedOnlyWhen)
        and used.section
        and not condition_holds(used, at, holders, scope)
    )


def section_off(
    named: Field,
    at: Holding,
    holders: Sequence[Mapping[str, Json]],
    scope: Scope,
    stated: Sequence[Collection[str]] | None = None,
) -> bool:
    """Whether a section switch of *named* turns it off, if *stated* in its holder."""
    return any(
        stated is None or (len(stated) > above and wire in stated[-1 - above])
        for above, wire in off_switches(named, at, holders, scope)
    )


@dataclass(frozen=True, slots=True)
class _Within:
    segment: int | None
    holders: tuple[dict[str, Json], ...] = ()


def _held_at(key: str, within: _Within) -> Json | Absent:
    return next((h[key] for h in reversed(within.holders) if key in h), ABSENT)


def _segment_at(key: str, within: _Within) -> int | None:
    held = _held_at(key, within)
    if isinstance(held, Absent):
        return 0 if within.segment is None else within.segment
    return global_if_unbound(held)


def _number(value: Json | Absent) -> int | None:
    found = None if isinstance(value, Absent) else _member(value)
    return found if isinstance(found, int) else None


def _same_member(a: Json, b: Json) -> bool:
    found = _member(a)
    return same_json(a, b) if found is None else found == _member(b)


@dataclass(frozen=True, slots=True)
class MemberLists:
    groups: Field
    rows: Field
    declared: Membership


_MEMBERSHIPS: dict[int, tuple[Object, tuple[MemberLists, ...]]] = {}


def memberships(obj: Object) -> tuple[MemberLists, ...]:
    """The memberships declared on *obj*'s group lists."""
    found = _MEMBERSHIPS.get(id(obj))
    if found is None or found[0] is not obj:
        made = tuple(
            MemberLists(named, obj.by_wire_or_key[m.of], m)
            for named in obj.fields
            if (m := named.annotation(Membership)) is not None
        )
        found = _MEMBERSHIPS[id(obj)] = (obj, made)
    return found[1]


def _broken(related: Related, values: list[Json]) -> bool:
    first, second = values[0], values[1]
    match related.rule:
        case "member_of":
            return is_list(second) and not any(_same_member(first, v) for v in second)
        case "differ":
            return _same_member(first, second)
        case "at_most" | "at_least_times":
            low, high = _number(first), _number(second)
            if low is None or high is None:
                return False
            if related.rule == "at_most":
                return low > high
            return low < related.factor * high


def _fixed(node: Node) -> bool:
    return isinstance(node, Scalar) and all(
        get_origin(t) is Literal for t in node.types
    )


def _dotted(item: Json, dotted: str) -> Json | Absent:
    if not dotted:
        return item
    held: Json | Absent = item
    for key in dotted.split("."):
        held = held.get(key, ABSENT) if is_dict(held) else ABSENT
    return held


@functools.cache
def _judged_fields(node: Object) -> tuple[tuple[Field, tuple[object, ...]], ...]:
    reaching = {id(f) for f in fields_reaching(node, _MARKS)}
    return tuple(
        (f, tuple(a for a in f.annotations if isinstance(a, _OWNED)))
        for f in node.fields
        if id(f) in reaching
        or layers.misplaced(f, "edge")
        or layers.misplaced(f, "profile")
        or layers.placed_below(f.node)
        or required_items_below(f.node)
    )


def _reaches(node: Node) -> bool:
    return (
        reaches(node, _MARKS) or layers.placed_below(node) or required_items_below(node)
    )


def _beside(refers: RefersTo, within: _Within) -> str | int | None:
    if refers.beside is None or not within.holders:
        return None
    held = within.holders[-1].get(refers.beside)
    if isinstance(held, bool) or not isinstance(held, str | int):
        return None
    return None if held in refers.beside_none else held


def _paired(refers: RefersTo, value: Json, beside: str | int | None) -> Json:
    if beside is None:
        return value
    return f"{beside}:{value}" if refers.beside_first else f"{value}:{beside}"


def _under(provides: Provides, within: _Within) -> str | int | None:
    if provides.under is None or not within.holders:
        return None
    held = next(
        (h[provides.under] for h in reversed(within.holders) if provides.under in h),
        None,
    )
    if isinstance(held, bool) or not isinstance(held, str | int):
        return None
    return held


def _provided_value(
    provides: Provides, place: Place, item: Json, step: Step | Callable[[], Step]
) -> Json:
    if provides.key is None:
        return step.key if isinstance(step, EntryStep) else item
    found = read_attr(place, item, provides.key)
    return None if found is None else found[1]


def _referred(refers: RefersTo, place: Place, value: Json) -> Json:
    if refers.at is None:
        return value
    found = read_attr(place, value, refers.at)
    return None if found is None else found[1]


def _objects_below(node: Node, seen: set[type]) -> list[Object]:
    match node:
        case Object() if node.cls not in seen:
            seen.add(node.cls)
            return [
                node,
                *(o for f in node.fields for o in _objects_below(f.node, seen)),
            ]
        case List(item) | Map(_, item):
            return _objects_below(item, seen)
        case Tuple(items) | Union(items):
            return [o for n in items for o in _objects_below(n, seen)]
        case _:
            return []


@functools.cache
def edge_held_sets() -> frozenset[str]:
    """The sets a profile cannot know the members of: edge-only fields' and ports."""
    seen: set[type] = set()
    objects = [
        o for cls in MODULE_ROOTS.values() for o in _objects_below(schema_of(cls), seen)
    ]
    return frozenset(
        {
            PORT,
            *(
                a.set
                for o in objects
                for f in o.fields
                if layers.kind(f) == "edge_only"
                for a in f.annotations
                if isinstance(a, Provides)
            ),
        }
    )


def judged(name: str, layer: Layer | None, given: Sets) -> bool:
    """Whether a reference to the set *name* is judged on *layer* with *given* sets."""
    if layer == "profile":
        return name not in edge_held_sets()
    if name == PORT:
        return (PORT, None) in given
    return True


def _judged(refers: RefersTo, layer: Layer | None, given: Sets) -> bool:
    if refers.if_loaded and (refers.set, None) not in given:
        return False
    return judged(refers.set, layer, given)


type _SegmentKey = int | Step
type _FixedKey = tuple[_SegmentKey | None, Path]


@dataclass(frozen=True, slots=True)
class _Fixed:
    rule: FixedList
    place: Place
    trail: _Trail
    segment: int | None
    items: list[Json] | None


def _fixed_key(listing: _Fixed) -> _FixedKey:
    path = _path(listing.trail)
    segment_fields = path.steps[2:]
    if (
        listing.rule.derived_from is not None
        and segment_fields
        and path.steps[0] == FieldStep(SEGMENTS)
    ):
        segment = path.steps[1] if listing.segment is None else listing.segment
        return (segment, Path(segment_fields))
    return (None, path)


def _by_key(lists: Sequence[_Fixed]) -> dict[_FixedKey, _Fixed]:
    return {_fixed_key(listing): listing for listing in lists}


@final
class _Walk:
    def __init__(
        self,
        scope: Scope,
        *,
        inactive: bool = False,
        collect: _Collect = _Collect.JUDGE,
    ) -> None:
        self.scope: Scope = scope
        self.inactive: bool = inactive
        self.judging: bool = _Collect.JUDGE in collect
        self.locating: bool = _Collect.LOCATE in collect
        self.naming: bool = _Collect.NAME in collect
        self.lists: list[_Fixed] = []
        self.segment_steps: dict[_SegmentKey, Callable[[], Step]] = {}
        self.sets: dict[SetKey, set[Member]] = {}
        self.pending: list[_Pending] = []
        self.found: list[Violation] = []
        self.provided: list[Located] = []
        self.named: dict[ItemKey, dict[str, str]] = {}
        self.repeats: list[Violation] = []
        self.unused: int = 0

    def value(self, place: Place, value: Json, trail: _Trail, within: _Within) -> None:
        if not _reaches(place.node):
            return
        chosen = variant(place, value)
        if chosen is None:
            return
        node = chosen.node
        if isinstance(node, Object) and is_dict(value):
            self.fields(chosen, node, value, (trail, within))
        elif isinstance(node, List) and is_list(value):
            self.items(chosen, node, value, (trail, within))
        elif isinstance(node, Map) and is_dict(value):
            for key, item in value.items():
                self.value(
                    entry_place(chosen, key), item, (*trail, EntryStep(key)), within
                )
        elif isinstance(node, Tuple) and is_list(value):
            for index, item in enumerate(value[: len(node.items)]):
                self.value(
                    tuple_place(chosen, index), item, (*trail, AtStep(index)), within
                )

    def fields(
        self,
        place: Place,
        node: Object,
        value: dict[str, Json],
        at: tuple[_Trail, _Within],
    ) -> None:
        trail, outer = at
        within = _Within(outer.segment, (*outer.holders, value))
        top = not place.path.steps
        for found, owned in _judged_fields(node):
            held = found.held_value(value)
            here = field_place(place, found)
            below = (*trail, FieldStep(found.wire))
            if self.misplaced(here, held, below):
                continue
            if (
                self.inactive
                or section_off(found, (node, value), within.holders, self.scope)
            ) and not self.used(found, (node, value), within):
                judging, self.judging = self.judging, False
                self.unused += 1
                try:
                    self.walk_field(
                        here, (node, value), (below, within), owned=owned, top=top
                    )
                finally:
                    self.unused -= 1
                    self.judging = judging
            elif self.inactive or self.active(
                found, (node, value), held, below, within
            ):
                self.walk_field(
                    here, (node, value), (below, within), owned=owned, top=top
                )

    def walk_field(
        self,
        here: Place,
        holder: tuple[Object, dict[str, Json]],
        at: tuple[_Trail, _Within],
        *,
        owned: tuple[object, ...],
        top: bool,
    ) -> None:
        found = cast("Field", here.field)
        held = found.held_value(holder[1])
        below, within = at
        for annotation in owned:
            if not self.judging and isinstance(annotation, _JUDGEMENTS):
                continue
            self.annotation(annotation, here, held, below, within)
            if isinstance(annotation, Related):
                self.related(annotation, holder, below)
        if isinstance(held, Absent) or not _reaches(found.node):
            return
        if top and found.wire == SEGMENTS and is_list(held):
            self.segments(here, held, below)
        else:
            self.value(here, held, below, within)

    def items(
        self, place: Place, node: List, value: list[Json], at: tuple[_Trail, _Within]
    ) -> None:
        trail, within = at
        keyed = _Keyed(place, value, self.scope)
        positional = isinstance(node.identity, Positional)
        for index, item in enumerate(value):
            step = functools.partial(keyed.step, index)
            here = item_place(place, AtStep(index))
            if positional and self.judging:
                self.incomplete(here, item, (*trail, step))
            self.value(here, item, (*trail, step), within)

    def incomplete(self, place: Place, item: Json, trail: _Trail) -> None:
        for wire in missing_required(place, item, self.scope):
            self.found.append(
                Violation(_path(trail), "item_incomplete", {"field": wire})
            )

    def misplaced(self, place: Place, held: Value, trail: _Trail) -> bool:
        layer, found = self.scope.layer, place.field
        if isinstance(held, Absent) or layer is None or found is None:
            return False
        if self.scope.module not in RULE_REPAIRS:
            return False
        if not layers.misplaced(found, layer):
            return False
        if layer == "edge" and layers.copied_to_edge(found):
            return True
        owner = Scope("edge" if layer == "profile" else "profile", self.scope.module)
        if self.judging and not self.plain(place, held, owner):
            self.found.append(Violation(_path(trail), "wrong_layer"))
        return True

    def sibling(self, at: tuple[Object, dict[str, Json]], wire: str) -> Value:
        return sibling(at, wire, self.scope)

    def used(
        self,
        found: Field,
        at: tuple[Object, dict[str, Json]],
        within: _Within | None = None,
    ) -> bool:
        holders = () if within is None else within.holders
        return field_used(found, at, holders, self.scope)

    def active(
        self,
        found: Field,
        at: tuple[Object, dict[str, Json]],
        held: Value,
        trail: _Trail,
        within: _Within,
    ) -> bool:
        if not self.used(found, at, within):
            return False
        if (
            self.judging
            and any(
                isinstance(used, UsedOnlyWhen) and used.required
                for used in found.annotations
            )
            and (isinstance(held, Absent) or held in (None, ""))
        ):
            self.found.append(Violation(_path(trail), "active_field_missing"))
        return True

    def related(
        self, related: Related, at: tuple[Object, dict[str, Json]], trail: _Trail
    ) -> None:
        node = at[0]
        named = [node.by_wire_or_key.get(wire) for wire in related.fields]
        if any(f is not None and not self.used(f, at) for f in named):
            return
        values = [self.sibling(at, wire) for wire in related.fields]
        held: list[Json] = [
            v for v in values if not isinstance(v, Absent) and v is not None
        ]
        if len(held) < len(values) or any(
            same_json(v, n) for v in held for n in related.none
        ):
            return
        if _broken(related, held):
            data: dict[str, Json] = {
                "rule": related.rule,
                "fields": list(related.fields),
            }
            if related.why is not None:
                data["why"] = related.why
            self.found.append(Violation(_path(trail), "relation_broken", data))

    def segments(self, place: Place, items: list[Json], trail: _Trail) -> None:
        chosen = variant(place, items)
        if chosen is None or not isinstance(chosen.node, List):
            return
        keyed = _Keyed(chosen, items, self.scope)
        for index, item in enumerate(items):
            step = functools.partial(keyed.step, index)
            at = item_place(chosen, AtStep(index))
            number = entry_segment(item)
            self.segment_steps[step() if number is None else number] = step
            self.value(at, item, (*trail, step), _Within(number))

    def annotation(
        self,
        annotation: object,
        place: Place,
        held: Json | Absent,
        trail: _Trail,
        within: _Within,
    ) -> None:
        match annotation:
            case RefersTo() if not isinstance(held, Absent) and held is not None:
                self.refers(annotation, place, held, trail, within)
            case Provides() if not isinstance(held, Absent):
                self.provides(annotation, place, held, (trail, within))
            case FixedList():
                self.fixed(annotation, place, held, (trail, within))
            case Check() if not isinstance(held, Absent) and annotation.layer in (
                None,
                self.scope.layer,
            ):
                judged = within.holders[-1] if annotation.holder else held
                results = tuple(annotation.fn(judged))
                if results:
                    path = _path(trail)
                    self.found.extend(
                        Violation(
                            path,
                            rule,
                            dict(data),
                            refused_if_stated=annotation.refused_if_stated,
                        )
                        for rule, data in results
                    )
            case MostItems() if is_list(held):
                self.counted(annotation, held, trail)
            case OnlyOnGlobalSegment() if not isinstance(held, Absent):
                if within.segment not in (None, 0) and not self.plain(
                    place, held, self.scope
                ):
                    self.found.append(Violation(_path(trail), "global_segment_only"))
            case Unique() if not isinstance(held, Absent):
                self.unique(annotation, place, held, (trail, within))
            case _:
                pass

    def refers(
        self,
        refers: RefersTo,
        place: Place,
        held: Json,
        trail: _Trail,
        within: _Within,
    ) -> None:
        segment = within.segment
        unbound = False
        if (
            refers.scope == "segment" or refers.per_segment
        ) and refers.segment_at is not None:
            segment = _segment_at(refers.segment_at, within)
            if segment is None:
                return
            bound = _held_at(refers.segment_at, within)
            unbound = not isinstance(bound, Absent) and segment_value(bound) is UNBOUND
        chosen = variant(place, held)
        if is_list(held) and chosen is not None and isinstance(chosen.node, List):
            keyed = _Keyed(chosen, held, self.scope)
            values = [
                (
                    (*trail, functools.partial(keyed.step, i)),
                    _referred(refers, item_place(chosen, AtStep(i)), item),
                )
                for i, item in enumerate(held)
            ]
        else:
            values = [(trail, _referred(refers, place, held))]
        beside = _beside(refers, within)
        in_use = not self.unused
        self.pending.extend(
            _Pending(
                at,
                refers,
                _paired(refers, value, beside),
                segment,
                in_use=in_use,
                unbound=unbound,
            )
            for at, value in values
            if value is not None and value not in refers.none
        )

    def counted(self, most: MostItems, held: list[Json], trail: _Trail) -> None:
        if most.count is not None and len(held) > most.count:
            data: dict[str, Json] = {"most": most.count}
            self.found.append(Violation(_path(trail), "too_many_items", data))
        if len(held) < most.least:
            data = {"least": most.least}
            self.found.append(Violation(_path(trail), "too_few_items", data))

    def plain(self, place: Place, value: Json, model: Scope) -> bool:
        """Whether *value* is its field's default form on the layer *model* names."""
        named = place.field
        if named is not None and not isinstance(default_of(named, model), Absent):
            if (value is None and not named.nullable) or holds_default(
                place, value, model
            ):
                return True
            defaulted = True
        else:
            defaulted = False
        chosen = variant(place, value)
        if chosen is None:
            return False
        if isinstance(chosen.node, Object) and is_dict(value):
            return all(
                child.field is not None and self.plain(child, value[key], model)
                for key, child in object_children(chosen, value)
            )
        if is_list(value) or is_dict(value):
            return not value
        return not defaulted and (value in (None, "") or _fixed(chosen.node))

    def unique(
        self,
        unique: Unique,
        place: Place,
        held: Json,
        at: tuple[_Trail, _Within],
    ) -> None:
        trail, within = at
        if is_list(held):
            keyed = _Keyed(place, held, self.scope)
            items = [
                (functools.partial(keyed.step, i), item) for i, item in enumerate(held)
            ]
        elif is_dict(held):
            items = [(EntryStep(k), item) for k, item in held.items()]
        else:
            return
        seen: set[tuple[int | None, str]] = set()
        for step, item in items:
            values = [_dotted(item, p) for p in unique.paths]
            if any(isinstance(v, Absent) or v in (None, "") for v in values):
                continue
            segment = None
            if unique.scope == "segment":
                holders = (*within.holders, item) if is_dict(item) else within.holders
                key = unique.segment_at
                segment = (
                    within.segment
                    if key is None
                    else _segment_at(key, _Within(within.segment, holders))
                )
                if segment is None:
                    continue
            shown = cast("Json", values[0] if len(values) == 1 else values)
            text = json.dumps(shown, sort_keys=True)
            if (segment, text) in seen:
                data: dict[str, Json] = {"value": shown}
                self.found.append(Violation(_path((*trail, step)), "not_unique", data))
            seen.add((segment, text))

    def provides(
        self,
        provides: Provides,
        place: Place,
        held: Json,
        at: tuple[_Trail, _Within],
    ) -> None:
        trail, within = at
        if is_list(held):
            keyed = _Keyed(place, held, self.scope)
            items = [
                (item_place(place, AtStep(i)), item, functools.partial(keyed.step, i))
                for i, item in enumerate(held)
            ]
        elif is_dict(held) and isinstance(place.node, Map):
            items = [
                (entry_place(place, k), item, EntryStep(k)) for k, item in held.items()
            ]
        else:
            return
        parent = _under(provides, within)
        if provides.under is not None and parent is None:
            return
        for here, item, step in items:
            if provides.skip is not None and provides.skip(
                item, held, self.scope.layer
            ):
                continue
            segment = self.provided_segment(provides, item, within)
            if provides.scope == "segment" and segment is None:
                continue
            value = _provided_value(provides, here, item, step)
            if value is None or value in provides.none:
                continue
            member = _member(value if parent is None else f"{parent}:{value}")
            if member is not None:
                key = (provides.set, segment if provides.scope == "segment" else None)
                self.sets.setdefault(key, set()).add(member)
                if self.locating:
                    self.provided.append(Located(_path((*trail, step)), key, member))
                self.name(provides, (*key, parent), value, step)

    def name(
        self,
        provides: Provides,
        key: ItemKey,
        value: Json,
        step: Step | Callable[[], Step],
    ) -> None:
        if (
            not self.naming
            or provides.set not in _identities()
            or not isinstance(value, str)
        ):
            return
        found = step() if callable(step) else step
        if isinstance(found, ItemStep) and isinstance(found.key, str):
            self.named.setdefault(key, {})[found.key] = value

    @staticmethod
    def provided_segment(provides: Provides, item: Json, within: _Within) -> int | None:
        if provides.segment_at is None:
            return within.segment
        holders = (*within.holders, item) if is_dict(item) else within.holders
        return _segment_at(provides.segment_at, _Within(within.segment, holders))

    def fixed(
        self,
        fixed: FixedList,
        place: Place,
        held: Json | Absent,
        at: tuple[_Trail, _Within],
    ) -> None:
        trail, within = at
        items = held if is_list(held) else None
        self.lists.append(_Fixed(fixed, place, trail, within.segment, items))
        if items is None:
            return
        repeated = _keyed(place, items, self.scope)[1]
        if repeated:
            path = _path(trail)
            self.repeats.extend(
                Violation(path, "fixed_list_item_repeated", {"key": _key_json(key)})
                for key in repeated
            )

    def compare_fixed(self, stored: Sequence[_Fixed]) -> None:
        olds, news = _by_key(stored), _by_key(self.lists)
        for key, found in {**olds, **news}.items():
            listing = found
            segment, suffix = key
            old, new = olds.get(key), news.get(key)
            if segment is not None:
                step = self.segment_steps.get(segment)
                if step is None:
                    continue
                if new is None:
                    listing = replace(
                        listing, trail=(FieldStep(SEGMENTS), step, *suffix.steps)
                    )
            before = None if old is None else old.items
            after = None if new is None else new.items
            if listing.rule.derived_from is None:
                if old is None or new is None:
                    continue
                if before is None:
                    if after is None or listing.place.field is None:
                        continue
                    before = list(
                        _template_items(self.scope.module, listing.place.field.wire)
                    )
            self.fixed_changes(listing, (before or [], after or []))

    def fixed_changes(
        self, listing: _Fixed, items: tuple[list[Json], list[Json]]
    ) -> None:
        fixed, place = listing.rule, listing.place
        derived = fixed.derived_from is not None
        old, stored_repeats = _keyed(place, items[0], self.scope, keep_repeats=derived)
        new, repeated = _keyed(place, items[1], self.scope, keep_repeats=derived)
        added = [occurrence[0] for occurrence in new if occurrence not in old]
        why: dict[str, Json] = {}
        if fixed.derived_from is None:
            added.extend((repeated - stored_repeats).elements())
        else:
            why["why"] = (
                f"Change the {fixed.derived_from} to update this generated list."
            )
        broken: list[tuple[str, dict[str, Json]]] = [
            ("fixed_list_item_added", {**why, "key": _key_json(key)}) for key in added
        ]
        broken.extend(
            ("fixed_list_item_removed", {**why, "key": _key_json(occurrence[0])})
            for occurrence in old
            if occurrence not in new
        )
        if [k for k in new if k in old] != [k for k in old if k in new]:
            broken.append(("fixed_list_order", why))
        for occurrence, (index, item) in new.items():
            if occurrence in old:
                changed = _changed(fixed, place, index, (old[occurrence][1], item))
                if changed is not None:
                    data: dict[str, Json] = {
                        **why,
                        "key": _key_json(occurrence[0]),
                        "field": changed,
                    }
                    broken.append(("fixed_list_item_changed", data))
        if broken:
            path = _path(listing.trail)
            self.found.extend(Violation(path, rule, data) for rule, data in broken)

    def segment_references(self, sets: Sets) -> tuple[Violation, ...]:
        membership: dict[tuple[str, Member], set[int]] = {}
        for (key, segment), members in sets.items():
            if segment is not None:
                for member in members:
                    membership.setdefault((key, member), set()).add(segment)
        overlay = (
            sets.get((OVERLAY_SET, None), frozenset())
            if self.scope.module in _RULE_MODULES
            else frozenset()
        )
        found: list[Violation] = []
        for pending in self.pending:
            number = pending.segment
            refers = pending.refers
            member = _member(pending.value)
            if not refers.per_segment or number is None or member is None:
                continue
            if refers.set == "interface" and member in overlay:
                if refers.segment_at is None and number != 0:
                    found.append(_overlay_named(pending, number))
                continue
            segments = membership.get((refers.set, member))
            if not segments or number in segments:
                continue
            data: dict[str, Json] = {
                "set": refers.set,
                "value": pending.value,
                "segment": number,
                "interface_segments": list[Json](sorted(segments)),
                "why": (
                    f"{pending.value} does not serve segment {number}. "
                    "Choose an interface that serves it."
                ),
            }
            found.append(
                Violation(_path(pending.trail), "reference_wrong_segment", data)
            )
        return tuple(found)

    def references(self, sets: Sets, given: Sets, *, whole: bool) -> None:
        named = {name for (name, _), members in sets.items() if members}
        for pending in self.pending:
            refers = pending.refers
            if not pending.in_use or not _judged(refers, self.scope.layer, given):
                continue
            if not whole and refers.set not in named:
                continue
            segment = pending.segment if refers.scope == "segment" else None
            member = _member(pending.value)
            held = sets.get((refers.set, segment), frozenset())
            if member is None or member not in held:
                data: dict[str, Json] = {"set": refers.set, "value": pending.value}
                if refers.set in _identities():
                    data["list"] = _provider_lists()[refers.set]
                rule = "reference_unknown"
                lag = _lag_of(sets, member) if refers.set == "interface" else None
                if lag is not None:
                    rule = "lag_member_named"
                    data["lag"] = lag
                    data["why"] = (
                        f"{pending.value} is a member of {lag}, and the VCO does not "
                        "match a rule naming a port inside a LAG; name "
                        f"{lag} instead"
                    )
                elif refers.scope == "segment" and pending.unbound:
                    data["why"] = (
                        f"{pending.value} is not a {refers.set} of the global "
                        "segment, which a row with segmentId -1 uses."
                    )
                self.found.append(
                    Violation(
                        _path(pending.trail),
                        rule,
                        data,
                        refused_if_stated=refers.refused_if_stated,
                    )
                )


def _lag_of(sets: Sets, member: Member | None) -> str | None:
    if not isinstance(member, str):
        return None
    for held in sets.get((LAG_MEMBER, None), frozenset()):
        lag, _, port = str(held).partition(":")
        if port == member:
            return lag.upper()
    return None


def _walked(
    root: Object,
    data: Json,
    scope: Scope,
    *,
    inactive: bool = False,
    collect: _Collect = _Collect.JUDGE,
) -> _Walk:
    walk = _Walk(scope, inactive=inactive, collect=collect)
    walk.value(root_place(root), data, (), _Within(None))
    return walk


def _frozen(sets: Mapping[SetKey, set[Member]]) -> dict[SetKey, frozenset[Member]]:
    return {key: frozenset(members) for key, members in sets.items()}


def provided(root: Object, data: Json, scope: Scope) -> Sets:
    """The members of each set that the ``Provides`` lists of *data* give."""
    return _frozen(_walked(root, data, scope, collect=_Collect(0)).sets)


def _names_of_sets(node: Node, seen: set[type]) -> Iterator[tuple[str, type]]:
    for obj in _objects_below(node, seen):
        for named in obj.fields:
            found = names_of(named)
            if found is None or found.attribute is None:
                continue
            for refers in named.annotations:
                if isinstance(refers, RefersTo):
                    yield refers.set, found.identity


def _id_keyed(named: Field, provides: Provides) -> bool:
    item = named.node.item if isinstance(named.node, List) else None
    held = new_item_id_field(item) if isinstance(item, Object) else None
    return held is not None and provides.key in (held.wire, *held.keys)


def _made_sets(node: Node, seen: set[type]) -> Iterator[str]:
    for obj in _objects_below(node, seen):
        for named in obj.fields:
            for provides in named.annotations:
                if isinstance(provides, Provides) and _id_keyed(named, provides):
                    yield provides.set


@functools.cache
def _identities() -> Mapping[str, type]:
    """The sets whose items get engine-made IDs and are named, with their identity."""
    roots = [schema_of(cls) for cls in MODULE_ROOTS.values()]
    made_seen: set[type] = set()
    made = {name for root in roots for name in _made_sets(root, made_seen)}
    seen: set[type] = set()
    return MappingProxyType(
        {
            name: identity
            for root in roots
            for name, identity in _names_of_sets(root, seen)
            if name in made
        }
    )


def names_items(named: Field) -> bool:
    """Whether *named* or a list below it gives items a reference may name."""
    return _names_here(named) or _names_below(named.node)


@functools.cache
def _names_below(node: Node) -> bool:
    return any_below(node, _provides_named)


def _names_here(named: Field) -> bool:
    return any(
        isinstance(a, Provides) and a.set in _identities() for a in named.annotations
    )


def _provides_named(node: Node) -> bool:
    return isinstance(node, Object) and any(_names_here(f) for f in node.fields)


def _annotated_paths(
    node: Node, at: str, seen: frozenset[type]
) -> Iterator[tuple[object, str]]:
    match node:
        case Object() if node.cls not in seen:
            for named in node.fields:
                here = f"{at}.{named.wire}" if at else named.wire
                for annotation in named.annotations:
                    yield annotation, here
                yield from _annotated_paths(named.node, here, seen | {node.cls})
        case List(item):
            yield from _annotated_paths(item, f"{at}[]", seen)
        case Map(_, item):
            yield from _annotated_paths(item, f"{at}{{}}", seen)
        case Tuple(items) | Union(items):
            for each in items:
                yield from _annotated_paths(each, at, seen)
        case _:
            pass


@functools.cache
def _provider_lists() -> Mapping[str, str]:
    found: dict[str, list[str]] = {}
    for module in sorted(MODULE_ROOTS):
        root = schema_of(MODULE_ROOTS[module])
        for provides, at in _annotated_paths(root, "", frozenset()):
            if isinstance(provides, Provides):
                held = found.setdefault(provides.set, [])
                if at not in held:
                    held.append(at)
    return MappingProxyType({name: ", ".join(ats) for name, ats in found.items()})


@functools.cache
def _declared_places(
    module: str, kind: type[RefersTo | Provides]
) -> tuple[tuple[str, str], ...]:
    root = schema_of(MODULE_ROOTS[module])
    found: dict[tuple[str, str], None] = {}
    for annotation, at in _annotated_paths(root, "", frozenset()):
        if isinstance(annotation, kind):
            place = at.replace("[]", "[*]").replace("{}", "[*]")
            found[annotation.set, place] = None
    return tuple(found)


def sets_provided_at(module: str, places: frozenset[str]) -> frozenset[str]:
    """The sets the lists at *places* in *module* provide."""
    return frozenset(
        name for name, at in _declared_places(module, Provides) if at in places
    )


def places_referring(module: str, sets: frozenset[str]) -> tuple[str, ...]:
    """The places in *module* whose reference names one of *sets*, as patterns."""
    return tuple(at for name, at in _declared_places(module, RefersTo) if name in sets)


@functools.cache
def provider_modules() -> frozenset[str]:
    """The modules whose lists give items a reference may name."""
    return frozenset(
        module for module, cls in MODULE_ROOTS.items() if _names_below(schema_of(cls))
    )


def item_names(
    place: Place, data: Json, scope: Scope, segment: int | None = None
) -> ItemNames:
    """The names of the items *data* at *place* gives, for each named set."""
    here = () if place.field is None or not _names_here(place.field) else (place.field,)
    if not here and not _names_below(place.node):
        return NO_ITEMS
    walk = _Walk(scope, inactive=True, collect=_Collect.NAME)
    within = _Within(segment)
    for named in here:
        for provides in named.annotations:
            if isinstance(provides, Provides):
                walk.provides(provides, place, data, ((), within))
    walk.value(place, data, (), within)
    return ItemNames(walk.named) if walk.named else NO_ITEMS


def item_lookup(
    named: Field,
    items: ItemNames,
    base: NameLookup | None,
    at: tuple[int | None, Mapping[str, Json]],
) -> NameLookup | None:
    """*base* with the items a reference at *named* may name, in its segment."""
    found = names_of(named)
    refers = next((a for a in named.annotations if isinstance(a, RefersTo)), None)
    if found is None or refers is None or refers.set not in _identities():
        return base
    segment, holder = at
    if refers.scope != "segment":
        segment = None
    beside = None if refers.beside is None else holder.get(refers.beside)
    if beside in refers.beside_none:
        beside = None
    ids: dict[str, set[str]] = {}
    for (name, held, parent), names in items.named.items():
        if name == refers.set and held == segment and beside in (None, parent):
            for given, made in names.items():
                ids.setdefault(given, set()).add(made)
    made_by: Callable[[str, uuid.UUID], object] = found.identity
    added = tuple(
        made_by(given, uuid.UUID(made))
        for given, (made,) in ((g, m) for g, m in ids.items() if len(m) == 1)
        if _UUID.fullmatch(made)
    )
    return NameOverlay(base, {found.identity: added}, frozenset())


def missing_required(place: Place, item: Value, scope: Scope) -> tuple[str, ...]:
    """The required fields an item at *place* leaves out, by wire name."""
    chosen = variant(place, item) if is_dict(item) else None
    if chosen is None or not isinstance(chosen.node, Object) or not is_dict(item):
        return ()
    obj, layer = chosen.node, scope.layer
    stated = {f.wire for key in item if (f := obj.by_key(key)) is not None}
    return tuple(
        f.wire
        for f in obj.fields
        if f.required
        and f.wire not in stated
        and (layer is None or not layers.misplaced(f, layer))
    )


def fixed_repeats(root: Object, data: Json, scope: Scope) -> tuple[Violation, ...]:
    """Each key a fixed list of *data* holds more than once."""
    return tuple(_walked(root, data, scope, collect=_Collect(0)).repeats)


def located(
    root: Object, data: Json, scope: Scope, given: Sets | None = None
) -> tuple[tuple[Located, ...], tuple[Located, ...]]:
    """What the data provides, and what it refers to, each where it is, used or not."""
    walk = _walked(root, data, scope, inactive=True, collect=_Collect.LOCATE)
    referred: list[Located] = []
    for pending in walk.pending:
        refers = pending.refers
        if given is not None and not _judged(refers, scope.layer, given):
            continue
        member = _member(pending.value)
        if member is not None:
            segment = pending.segment if refers.scope == "segment" else None
            referred.append(
                Located(
                    _path(pending.trail),
                    (refers.set, segment),
                    member,
                    in_use=pending.in_use,
                )
            )
    return tuple(walk.provided), tuple(referred)


def _joined(
    *sets: Mapping[SetKey, frozenset[Member]] | Mapping[SetKey, set[Member]],
) -> Sets:
    joined: dict[SetKey, set[Member]] = {}
    for one in sets:
        for key, members in one.items():
            joined.setdefault(key, set()).update(members)
    return _frozen(joined)


def _data_text(data: Mapping[str, Json]) -> str:
    return json.dumps(data, sort_keys=True, default=str)


def _step_key(step: Step) -> tuple[int, str | int]:
    match step:
        case FieldStep(wire):
            return 0, wire
        case ItemStep(key):
            return 1, key_text(key)
        case AtStep(index):
            return 2, index
        case EntryStep(key):
            return 3, str(key)


def _order(found: Violation) -> tuple[tuple[tuple[int, str | int], ...], str, str]:
    return (
        tuple(_step_key(s) for s in found.path.steps),
        found.rule,
        _data_text(found.data),
    )


def violations(  # noqa: PLR0913 (whether every provider is loaded decides references)
    root: Object,
    data: Json,
    scope: Scope,
    sets: Sets = _NO_SETS,
    *,
    stored: Json | Absent,
    whole: bool | None = None,
    complete: bool = False,
) -> tuple[Violation, ...]:
    """Each rule *data* breaks; *complete* sets already hold what *data* provides.

    A set nothing loaded holds is judged only if *whole*.
    """
    walk = _walked(root, data, scope)
    if not isinstance(stored, Absent):
        walk.compare_fixed(_walked(root, stored, scope, collect=_Collect(0)).lists)
    every = scope.layer == "profile" if whole is None else whole
    held = sets if complete else _joined(walk.sets, sets)
    walk.references(held, sets, whole=every)
    unique = {(v.path, v.rule, _data_text(v.data)): v for v in walk.found}
    return tuple(sorted(unique.values(), key=_order))


def too_many(field: Field, value: Json) -> int | None:
    """The most items *field* holds, when *value* has more."""
    most = field.annotation(MostItems)
    if most is None or most.count is None or not is_list(value):
        return None
    return most.count if len(value) > most.count else None


def judge(
    unit: Path, before: Sequence[Violation], after: Sequence[Violation]
) -> tuple[Finding, ...]:
    """A violation *before* has too is a warning; any other is a refusal."""
    held = {(v.path, v.rule, _data_text(v.data)) for v in before}

    def severity(found: Violation) -> Severity:
        kept = (found.path, found.rule, _data_text(found.data)) in held
        return "warning" if kept else "refusal"

    return tuple(
        Finding(
            unit,
            v.path,
            v.rule,
            severity(v),
            v.data,
            refused_if_stated=v.refused_if_stated,
        )
        for v in after
    )


def composed_violations(
    value: Json, *, profile: Json = None, firewall: Json = None
) -> tuple[Violation, ...]:
    """The declared rules broken by the effective device settings."""
    if firewall is None:
        broken = (
            *(check(value) for check in schema.COMPOSED_EDGE_CHECKS),
            *(check(value, profile) for check in schema.COMPOSED_PROFILE_CHECKS),
        )
    else:
        broken = tuple(
            check(value, firewall) for check in schema.COMPOSED_FIREWALL_CHECKS
        )
    found = {
        (rule, _data_text(data)): Violation(Path(), rule, data)
        for results in broken
        for rule, data in results
    }
    return tuple(found[key] for key in sorted(found))


def segment_reference_violations(
    root: Object, value: Json, scope: Scope, sets: Sets
) -> tuple[Violation, ...]:
    """The references an inherited rule places on a different segment."""
    return _walked(root, value, scope, collect=_Collect(0)).segment_references(sets)
