import functools
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import cast

from pyvelo.engine.annotations import (
    Default,
    DerivedFrom,
    Equivalent,
    FixedOnceStored,
    NewItemId,
    NoDefault,
    OwnOrder,
    Readded,
    ServerOwned,
    ipv6_text,
)
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    copy_json,
    is_dict,
    is_list,
    same_json,
)
from pyvelo.engine.paths import AtStep, FieldStep, Path
from pyvelo.engine.places import (
    Layer,
    Place,
    Scope,
    entry_place,
    item_place,
    object_children,
    opaque_place,
    root_place,
    tuple_place,
    variant,
)
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    Field,
    Keyed,
    List,
    Map,
    Node,
    Object,
    Opaque,
    Tuple,
    Union,
    node_variants,
    schema_of,
    section_flag,
)
from pyvelo.engine.template_files import family_keyed
from pyvelo.engine.text import key_text

type Pattern = tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ModuleRules:
    server_owned: tuple[Pattern, ...] = ()
    readded: tuple[Pattern, ...] = ()
    ipv6: bool = False


MODULE_RULES: Mapping[str, ModuleRules] = MappingProxyType(
    {
        "deviceSettings": ModuleRules(
            # VCO: the edge client connector's name is derived; no model field holds it
            server_owned=(("**", "clientConnector", "name"),),
            readded=(
                # VCO: BgpBase.ospf is shared by bgp.ospf, which is not re-added
                ("segments", "*", "bgp", "v6Detail", "ospf"),
                # VCO: no path is known for fips
                ("**", "fips"),
            ),
            # VCO: rewrites IPv6 text anywhere in the module; no field marks which
            ipv6=True,
        ),
        "firewall": ModuleRules(
            # VCO: gives services.icmp a new rule ID on insert; no model reads icmp
            server_owned=(("services", "icmp", "ruleLogicalId"),),
        ),
    }
)


@dataclass(frozen=True, slots=True)
class RewriteFacts:
    server_owned: tuple[Pattern, ...]
    readded: tuple[Pattern, ...]
    ipv6: bool
    own_order: tuple[Pattern, ...]


_NO_RULES = ModuleRules()

NO_REWRITE_FACTS = RewriteFacts(server_owned=(), readded=(), ipv6=False, own_order=())


def _rules(scope: Scope) -> ModuleRules:
    return (
        _NO_RULES if scope.module is None else MODULE_RULES.get(scope.module, _NO_RULES)
    )


def field_names(path: Path) -> tuple[str | None, ...]:
    return tuple(s.wire if isinstance(s, FieldStep) else None for s in path.steps)


def _matches(parts: tuple[str | None, ...], pattern: Pattern) -> bool:
    if not pattern:
        return not parts
    head, rest = pattern[0], pattern[1:]
    if head == "**":
        return any(_matches(parts[n:], rest) for n in range(len(parts) + 1))
    if not parts:
        return False
    if head != "*" and parts[0] != head:
        return False
    return _matches(parts[1:], rest)


@functools.cache
def _owned_at(names: tuple[str | None, ...], patterns: tuple[Pattern, ...]) -> bool:
    return any(_matches(names, pattern) for pattern in patterns)


def _matches_any(path: Path, patterns: tuple[Pattern, ...]) -> bool:
    return _owned_at(field_names(path), patterns)


def _held_on(field: Field, layer: Layer | None) -> bool:
    if layer is None:
        return True
    declared = [d for d in field.annotations if isinstance(d, Default)]
    if declared:
        return any(d.layers is None or layer in d.layers for d in declared)
    return field.annotation(NoDefault) is None


def layer_default(field: Field, scope: Scope) -> Value:
    """The default a field declares for the layer alone, not the model's own."""
    for default in field.annotations:
        if (
            isinstance(default, Default)
            and default.layers is not None
            and scope.layer in default.layers
        ):
            return default.json
    return ABSENT


def default_of(field: Field, scope: Scope) -> Value:
    found = layer_default(field, scope)
    if not isinstance(found, Absent):
        return found
    for default in field.annotations:
        if isinstance(default, Default) and default.layers is None:
            return default.json
    return ABSENT


def is_owned(place: Place, scope: Scope) -> bool:
    field = place.field
    if field is not None and (
        field.annotation(ServerOwned) is not None
        or field.annotation(DerivedFrom) is not None
    ):
        return True
    return _matches_any(place.path, _rules(scope).server_owned)


def fixed_record(named: Field | None, *, selector_only: bool = False) -> str | None:
    """The record that holds a field's value fixed once it is stored, if any."""
    found = None if named is None else named.annotation(FixedOnceStored)
    if found is None or (selector_only and not found.selects_record):
        return None
    return found.record


def fixed_change(place: Place, stored: Json, new: Json, scope: Scope) -> str | None:
    """The record of a value fixed once stored that the new value changes, if any."""
    chosen = variant(place, stored)
    if chosen is None or not isinstance(chosen.node, Object):
        return None
    if not is_dict(stored) or not is_dict(new):
        return None
    for key, child in object_children(chosen, stored):
        if child.field is None:
            continue
        now = new.get(child.field.held_key(new) or key, ABSENT)
        record = fixed_record(child.field)
        if record is None:
            found = (
                None
                if isinstance(now, Absent)
                else fixed_change(child, stored[key], now, scope)
            )
            if found is not None:
                return found
        elif isinstance(now, Absent) or not same_json(
            canon(child, stored[key], scope), canon(child, now, scope)
        ):
            return record
    return None


def _sources_changed(
    obj: Object, derived: DerivedFrom, stored: dict[str, Json], sent: dict[str, Json]
) -> bool:
    for attr in derived.fields:
        source = obj.field(attr)
        before, after = source.held_value(stored), source.held_value(sent)
        if isinstance(before, Absent) != isinstance(after, Absent):
            return True
        if not isinstance(before, Absent) and not same_json(
            before, cast("Json", after)
        ):
            return True
    return False


def derived_wires(node: Node) -> frozenset[str]:
    """The wire keys of *node*'s fields that the VCO derives from others."""
    return frozenset(
        field.wire
        for obj in node_variants(node)
        if isinstance(obj, Object)
        for field in obj.fields
        if field.annotation(DerivedFrom) is not None
    )


def without_stale_derived(place: Place, stored: Value, sent: Json) -> Json:
    """*sent* less each derived key whose sources differ from *stored*'s."""
    chosen = variant(place, sent)
    if chosen is None or not isinstance(chosen.node, Object) or not is_dict(sent):
        return sent
    old: dict[str, Json] = stored if is_dict(stored) else {}
    out: dict[str, Json] = {}
    for key, child in object_children(chosen, sent):
        field = child.field
        derived = None if field is None else field.annotation(DerivedFrom)
        if derived is not None and _sources_changed(chosen.node, derived, old, sent):
            continue
        out[key] = without_stale_derived(child, old.get(key, ABSENT), sent[key])
    return out


def is_readded(place: Place, scope: Scope) -> bool:
    readded = None if place.field is None else place.field.annotation(Readded)
    if readded is not None and (
        readded.layers is None or scope.layer is None or scope.layer in readded.layers
    ):
        return True
    return _matches_any(place.path, _rules(scope).readded)


def written_form(field: Field, value: Json) -> Json:
    """*value* in the form *field*'s ``Equivalent`` gives, as it is sent."""
    equivalent = field.annotation(Equivalent)
    if equivalent is None or equivalent.sent_as_stated:
        return value
    return equivalent.canon(value)


def canon(place: Place, value: Json, scope: Scope) -> Json:
    equivalent = None if place.field is None else place.field.annotation(Equivalent)
    out = value if equivalent is None else equivalent.canon(value)
    return ipv6_text(out) if _rules(scope).ipv6 else out


def new_item_id_field(obj: Object) -> Field | None:
    return next((f for f in obj.fields if f.annotation(NewItemId) is not None), None)


def identity_id_field(obj: Object) -> Field | None:
    """The new item ID field of *obj* that also tells its items apart, if any."""
    field = new_item_id_field(obj)
    found = None if field is None else field.annotation(NewItemId)
    return field if found is not None and found.identity else None


def own_order(place: Place) -> bool:
    return place.field is not None and place.field.annotation(OwnOrder) is not None


def _key_part(node: Node, item: Json, dotted: str) -> str | int | float | bool | None:
    current = item
    for attr in dotted.split("."):
        if not isinstance(node, Object) or not is_dict(current):
            return None
        try:
            field = node.field(attr)
        except KeyError:
            return None
        key = next((k for k in (field.wire, *field.keys) if k in current), None)
        if key is None:
            return None
        current, node = current[key], field.node
    return current if isinstance(current, str | int | float | bool) else None


def _order_text(node: List, item: Json) -> str:
    if isinstance(node.identity, Keyed):
        parts = [_key_part(node.item, item, path) for path in node.identity.key]
        if all(part is not None for part in parts):
            return key_text(cast("tuple[str | int | float | bool, ...]", tuple(parts)))
    return json.dumps(item, sort_keys=True)


def _leaves(place: Place, root: Place, value: Json, scope: Scope) -> Json:
    if is_dict(value):
        out: dict[str, Json] = {}
        for key, item in value.items():
            below = opaque_place(place, FieldStep(key))
            if not is_owned(below, scope):
                out[key] = _leaves(below, root, item, scope)
        return out
    if is_list(value):
        return [
            _leaves(opaque_place(place, AtStep(i)), root, item, scope)
            for i, item in enumerate(value)
        ]
    return canon(root, value, scope)


def _object(
    place: Place, value: dict[str, Json], scope: Scope, keep: frozenset[str]
) -> Json:
    out: dict[str, Json] = {}
    for key, child in object_children(place, value):
        if is_owned(child, scope):
            continue
        walked = _walk(child, value[key], scope)
        if key not in keep and is_normal_default(child, walked, scope):
            continue
        out[key] = walked
    return out


def _object_as(
    place: Place, chosen: Place, value: dict[str, Json], scope: Scope
) -> Json:
    def read(keep: frozenset[str]) -> Json:
        return canon(chosen, _object(chosen, value, scope, keep), scope)

    def holds(out: Json) -> bool:
        again = variant(place, out)
        return again is not None and again.node is chosen.node

    out = read(frozenset())
    if not isinstance(place.node, Union) or holds(out):
        return out
    dropped = [key for key in value if not is_dict(out) or key not in out]
    needed = frozenset(key for key in dropped if holds(read(frozenset({key}))))
    out = read(needed)
    if holds(out):
        return out
    restored = _restored(chosen, value, out, scope, holds)
    return restored if restored is not None else read(frozenset(dropped))


def _restored(
    chosen: Place,
    value: dict[str, Json],
    out: Json,
    scope: Scope,
    holds: Callable[[Json], bool],
) -> Json | None:
    """*out* with the first declared nested defaults that make it read as *chosen*."""
    if not is_dict(out) or not isinstance(chosen.node, Object):
        return None
    stated = [f for f in chosen.node.fields if f.held_key(value) is not None]
    entries = [
        (field.wire, key, item)
        for field in stated
        if is_dict(below := out.get(field.wire, {}))
        and is_dict(default := default_of(field, scope))
        for key, item in default.items()
        if key not in below
    ]
    for entry in entries:
        if holds(found := _with(out, [entry])):
            return found
    for count in range(2, len(entries) + 1):
        if holds(found := _with(out, entries[:count])):
            return found
    return None


def _with(out: dict[str, Json], entries: list[tuple[str, str, Json]]) -> Json:
    found = dict(out)
    for wire, key, item in entries:
        below = found.get(wire, {})
        found[wire] = {**below, key: copy_json(item)} if is_dict(below) else below
    return found


def _list(place: Place, node: List, value: list[Json], scope: Scope) -> Json:
    items = [
        _walk(item_place(place, AtStep(index)), item, scope)
        for index, item in enumerate(value)
    ]
    if own_order(place):
        items.sort(key=lambda item: _order_text(node, item))
    return items


def _tuple(place: Place, node: Tuple, value: list[Json], scope: Scope) -> Json:
    return [
        _walk(tuple_place(place, index), item, scope)
        if index < len(node.items)
        else copy_json(item)
        for index, item in enumerate(value)
    ]


def _walk(place: Place, value: Json, scope: Scope) -> Json:
    chosen = variant(place, value)
    if chosen is None:
        return copy_json(value)
    node = chosen.node
    if isinstance(node, Opaque):
        return _leaves(chosen, chosen, value, scope)
    out: Json
    if isinstance(node, Object) and is_dict(value):
        return _object_as(place, chosen, value, scope)
    if isinstance(node, List) and is_list(value):
        out = _list(chosen, node, value, scope)
    elif isinstance(node, Tuple) and is_list(value):
        out = _tuple(chosen, node, value, scope)
    elif isinstance(node, Map) and is_dict(value):
        out = {k: _walk(entry_place(chosen, k), v, scope) for k, v in value.items()}
    else:
        out = copy_json(value)
    return canon(chosen, out, scope)


def _held_at(place: Place, value: Json, scope: Scope) -> Json:
    chosen = variant(place, value)
    node = None if chosen is None else chosen.node
    if chosen is None or not isinstance(node, Object | List) or scope.layer is None:
        return value
    if isinstance(node, List) and is_list(value):
        return [
            _held_at(item_place(chosen, AtStep(i)), item, scope)
            for i, item in enumerate(value)
        ]
    if not is_dict(value):
        return value
    return {
        key: _held_at(child, value[key], scope)
        for key, child in object_children(chosen, value)
        if child.field is None or _held_on(child.field, scope.layer)
    }


_NORMAL_DEFAULTS: dict[
    tuple[int, Scope, tuple[str | None, ...]], tuple[Field, Value]
] = {}


def normal_default(place: Place, scope: Scope) -> Value:
    field = place.field
    if field is None:
        return ABSENT
    key = (id(field), scope, field_names(place.path))
    found = _NORMAL_DEFAULTS.get(key)
    if found is None:
        default = default_of(field, scope)
        normal = (
            default
            if isinstance(default, Absent)
            else _walk(place, _held_at(place, default, scope), scope)
        )
        # the field is held so that its id is not reused while the entry lives
        found = _NORMAL_DEFAULTS[key] = (field, normal)
    return found[1]


def is_normal_default(place: Place, normal: Json, scope: Scope) -> bool:
    if family_keyed(place.path, scope):
        return False
    if scope.layer == "edge" and normal == {} and place.field is not None:
        declaration = section_flag(place.field)
        if declaration is not None and declaration.drop_without is not None:
            return True
    default = normal_default(place, scope)
    return not isinstance(default, Absent) and same_json(
        _held_at(place, normal, scope), default
    )


def _strip_children(place: Place, value: Json, scope: Scope) -> Json:
    node = place.node
    if is_dict(value):
        children = (
            object_children(place, value)
            if isinstance(node, Object)
            else [
                (
                    key,
                    entry_place(place, key)
                    if isinstance(node, Map)
                    else opaque_place(place, FieldStep(key)),
                )
                for key in value
            ]
        )
        return {
            key: strip_owned(child, value[key], scope)
            for key, child in children
            if not is_owned(child, scope)
        }
    if is_list(value):
        return [
            _strip_position(place, index, item, scope)
            for index, item in enumerate(value)
        ]
    return value


def _strip_position(place: Place, index: int, item: Json, scope: Scope) -> Json:
    node = place.node
    if isinstance(node, List):
        return strip_owned(item_place(place, AtStep(index)), item, scope)
    if isinstance(node, Tuple):
        if index < len(node.items):
            return strip_owned(tuple_place(place, index), item, scope)
        return copy_json(item)
    return strip_owned(opaque_place(place, AtStep(index)), item, scope)


def strip_owned(place: Place, value: Json, scope: Scope) -> Json:
    chosen = variant(place, value)
    if chosen is None:
        return copy_json(value)
    node = chosen.node
    fits = (
        isinstance(node, Opaque)
        or (isinstance(node, Object | Map) and is_dict(value))
        or (isinstance(node, List | Tuple) and is_list(value))
    )
    return _strip_children(chosen, value, scope) if fits else copy_json(value)


def normalize_at(place: Place, value: Json, scope: Scope) -> Json:
    return _walk(place, value, scope)


def holds_default(place: Place, value: Json, scope: Scope) -> bool:
    """Whether a present value reads as its absent Default."""
    return is_normal_default(place, normalize_at(place, value, scope), scope)


def normalize(root: Object, value: Json, scope: Scope) -> Json:
    return _walk(root_place(root), value, scope)


def _patterns(
    node: Node, here: Pattern, seen: frozenset[type]
) -> list[tuple[bool, Pattern]]:
    match node:
        case Object(cls) as obj if cls not in seen:
            found: list[tuple[bool, Pattern]] = []
            for field in obj.fields:
                below = (*here, field.wire)
                if field.annotation(Readded) is not None:
                    found.append((True, below))
                if field.annotation(OwnOrder) is not None:
                    found.append((False, below))
                found.extend(_patterns(field.node, below, seen | {cls}))
            return found
        case List(item) | Map(_, item):
            return _patterns(item, (*here, "*"), seen)
        case Tuple(items):
            return [
                pattern
                for item in items
                for pattern in _patterns(item, (*here, "*"), seen)
            ]
        case Union(variants):
            return [
                pattern
                for choice in variants
                for pattern in _patterns(choice, here, seen)
            ]
        case _:
            return []


def _unique(patterns: list[Pattern]) -> tuple[Pattern, ...]:
    return tuple(dict.fromkeys(patterns))


@functools.cache
def vco_rewrites(module: str) -> RewriteFacts:
    rules = MODULE_RULES.get(module, _NO_RULES)
    walked = _patterns(schema_of(MODULE_ROOTS[module]), (), frozenset())
    return RewriteFacts(
        server_owned=rules.server_owned,
        readded=_unique([*(p for readded, p in walked if readded), *rules.readded]),
        ipv6=rules.ipv6,
        own_order=_unique([p for readded, p in walked if not readded]),
    )
