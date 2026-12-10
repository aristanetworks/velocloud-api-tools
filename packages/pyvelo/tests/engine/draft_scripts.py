from collections import Counter
from dataclasses import dataclass, replace
from typing import Any, Final, Literal, cast

from hypothesis import event
from hypothesis import strategies as st
from pairing_oracles import selector_of
from pydantic import ValidationError
from pyvelo.engine.annotations import FixedList
from pyvelo.engine.draft import Draft, UnitKey, edit
from pyvelo.engine.json import ABSENT, Absent, Json, Value, copy_json, is_dict, is_list
from pyvelo.engine.layers import inherits_here, refused_at
from pyvelo.engine.pairing import item_step, key_fields, key_of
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
    variant,
)
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import Field, List, Map, Object, model_of
from pyvelo.engine.secrets import is_secret
from pyvelo.engine.templates import family_changed, held_family
from pyvelo.engine.views import items, node_at

from .schema_support import fixed_list
from .strategies import completed_at, values

type OpKind = Literal[
    "set",
    "delete",
    "append",
    "insert",
    "add_before",
    "remove",
    "move_first",
    "replace_at",
    "set_local",
    "inherit",
    "localize",
]

_VALUED: frozenset[OpKind] = frozenset(
    {"set", "append", "insert", "add_before", "replace_at", "set_local"}
)

_GONE: frozenset[OpKind] = frozenset({"delete", "remove"})

_REPLACED: frozenset[OpKind] = frozenset({"set", "set_local", "inherit"})
_PINNING: frozenset[OpKind] = frozenset({"set_local", "localize"})
_SEGMENT_ID: Final = FieldStep("segmentId")

_FAMILY_AT = ("match", "ipVersion")
_FAMILIES = ("IPv4", "IPv6", "IPv4v6")

OUTCOMES: Counter[tuple[OpKind, str]] = Counter()


@dataclass(frozen=True, slots=True)
class Op:
    kind: OpKind
    path: Path
    value: Json = None


@dataclass(frozen=True, slots=True)
class _Site:
    kind: OpKind
    path: Path
    place: Place
    held: Value = ABSENT
    listed: Place | None = None
    rests: tuple[tuple[Field, ...], ...] = ()
    family: tuple[tuple[str, ...], Value] | None = None
    covers: tuple[Path, ...] = ()


def _object_sites(
    place: Place, obj: Object, value: dict[str, Json], scope: Scope
) -> list[_Site]:
    found: list[_Site] = []
    by_key = obj.by_wire_or_key
    held_by = {by_key[k].attr: k for k in value if k in by_key}
    for field in obj.fields:
        here = field_place(place, field)
        if is_secret(field) or refused_at(here, scope) is not None:
            continue
        key = held_by.get(field.attr)
        held: Value = ABSENT if key is None else value[key]
        if fixed_list(field):
            if key is not None:
                found.extend(_sites(here, value[key], scope))
            continue
        found.append(_Site("set", here.path, here, held))
        if key is not None:
            found.append(_Site("delete", here.path, here))
        if inherits_here(field, scope):
            found.extend(
                _Site(kind, here.path, here)
                for kind in ("set_local", "inherit", "localize")
            )
            continue
        if key is not None:
            found.extend(_sites(here, value[key], scope))
    return found


def _editable_sites(place: Place, items_held: list[Json], scope: Scope) -> list[_Site]:
    held = None if place.field is None else place.field.annotation(FixedList)
    node = place.node
    item = node.item if isinstance(node, List) else None
    fields = item.fields if isinstance(item, Object) else ()
    open_ = {
        w for f in fields if held and f.attr in held.editable for w in (f.wire, *f.keys)
    }
    found: list[_Site] = []
    for index, value in enumerate(items_held):
        item_at = item_place(place, item_step(place, items_held, index, scope))
        depth = len(item_at.path.steps)
        for site in _sites(item_at, value, scope):
            step = site.path.steps[depth] if len(site.path.steps) > depth else None
            if isinstance(step, FieldStep) and step.wire in open_:
                found.append(site)
    return found


def _list_sites(place: Place, items_held: list[Json], scope: Scope) -> list[_Site]:
    if fixed_list(place.field):
        return _editable_sites(place, items_held, scope)
    new = item_place(place, AtStep(len(items_held)))
    found = [_Site("append", place.path, new, listed=place)]
    chains = key_fields(place) or ()
    for index, item in enumerate(items_held):
        step = item_step(place, items_held, index, scope)
        at = place.path.child(AtStep(index))
        named = place.path.child(ItemStep(selector_of(place, items_held, index, scope)))
        new_at = item_place(place, AtStep(index))
        found += [
            _Site("insert", at, new_at, listed=place),
            _Site(
                "replace_at",
                at,
                new_at,
                listed=place,
                covers=(named, item_place(place, step).path),
            ),
            _Site("remove", named, new_at),
            _Site("move_first", named, new_at),
            _Site("add_before", named, new_at, listed=place),
        ]
        item_at = item_place(place, step)
        held = _with_rests(_sites(item_at, item, scope), item_at.path, chains)
        found.extend(_family_kept(held, item_at, item, scope))
    return found


def _family_kept(
    sites: list[_Site], place: Place, item: Json, scope: Scope
) -> list[_Site]:
    if not is_dict(item) or all(
        family_changed(
            place,
            scope,
            item,
            (held_family(place, scope, item), family),
            lambda _: False,
        )[0]
        == item
        for family in _FAMILIES
    ):
        return sites
    held: Value = item
    for key in _FAMILY_AT:
        held = held.get(key, ABSENT) if is_dict(held) else ABSENT
    depth, at = len(place.path.steps), tuple(FieldStep(key) for key in _FAMILY_AT)

    def kept(site: _Site) -> _Site:
        below = site.path.steps[depth:]
        if site.kind in ("set", "set_local") and below and at[: len(below)] == below:
            return replace(site, family=(_FAMILY_AT[len(below) :], held))
        return site

    whole = (*place.path.steps, *at)
    default_family = (
        family_changed(
            place,
            scope,
            item,
            (held_family(place, scope, item), "IPv4"),
            lambda _: False,
        )[0]
        == item
    )

    def dropped(site: _Site) -> bool:
        if site.path.steps != whole:
            return False
        return isinstance(held, Absent) or (
            site.kind == "delete" and not default_family
        )

    return [kept(site) for site in sites if not dropped(site)]


def _family_held(site: _Site, value: Json) -> Json:
    if site.family is None:
        return value
    rest, held = site.family
    if not rest:
        return cast("Json", held)
    *outer, last = rest
    body = copy_json(value)
    found: Json = body
    for key in outer:
        found = found.get(key) if is_dict(found) else None
    if is_dict(found):
        if isinstance(held, Absent):
            _ = found.pop(last, None)
        else:
            found[last] = held
    return body


def _with_rests(
    sites: list[_Site], at: Path, chains: tuple[tuple[Field, ...], ...]
) -> list[_Site]:
    rests: dict[Path, list[tuple[Field, ...]]] = {}
    for chain in chains:
        path = at
        for index, field in enumerate(chain):
            path = path.child(FieldStep(field.wire))
            rests.setdefault(path, []).append(chain[index + 1 :])
    return [
        replace(site, rests=tuple(rests[site.path]))
        if site.kind in ("set", "set_local") and site.path in rests
        else site
        for site in sites
    ]


def _blank_key(key: object) -> bool:
    return key == "" or (isinstance(key, tuple) and "" in key)


def _text_at(value: Json, rest: tuple[Field, ...]) -> Json:
    for field in rest:
        if not is_dict(value):
            return None
        held = field.held_key(value)
        if held is None:
            return None
        value = value[held]
    return value


def _names_blank(place: Place, value: Json, scope: Scope) -> bool:
    chosen = variant(place, value)
    if chosen is None:
        return False
    node = chosen.node
    if isinstance(node, Object) and is_dict(value):
        return any(
            _names_blank(child, value[key], scope)
            for key, child in object_children(chosen, value)
        )
    if isinstance(node, List) and is_list(value):
        return any(
            _blank_key(key_of(chosen, item, scope))
            or _names_blank(item_place(chosen, AtStep(index)), item, scope)
            for index, item in enumerate(value)
        )
    if isinstance(node, Map) and is_dict(value):
        return any(
            key == "" or _names_blank(entry_place(chosen, key), item, scope)
            for key, item in value.items()
        )
    return False


def _blank(site: _Site, value: Json, scope: Scope) -> bool:
    if site.listed is not None:
        return _names_blank(site.listed, [value], scope)
    return _names_blank(site.place, value, scope) or any(
        _text_at(value, rest) == "" for rest in site.rests
    )


def _under(path: Path, gone: Path) -> bool:
    return path.steps[: len(gone.steps)] == gone.steps


def _sites(place: Place, value: Json, scope: Scope) -> list[_Site]:
    chosen = variant(place, value)
    if chosen is None:
        return []
    node = chosen.node
    if isinstance(node, Object) and is_dict(value):
        return _object_sites(chosen, node, value, scope)
    if isinstance(node, List) and is_list(value):
        return _list_sites(chosen, value, scope)
    if isinstance(node, Map) and is_dict(value):
        return [
            site
            for key, item in value.items()
            for site in _sites(entry_place(chosen, key), item, scope)
        ]
    return []


@st.composite
def _op(draw: st.DrawFn, site: _Site, scope: Scope) -> Op:
    if site.kind not in _VALUED:
        return Op(site.kind, site.path)
    value = draw(
        values(site.place.node, max_depth=4)
        .map(lambda drawn: completed_at(site.place, drawn, scope, site.held))
        .filter(lambda done: not _blank(site, done, scope))
        .map(lambda done: _family_held(site, done))
    )
    return Op(site.kind, site.path, value)


type Replaced = list[tuple[Path, frozenset[tuple[OpKind, Path]]]]


def held_sites(place: Place, op: Op, scope: Scope) -> frozenset[tuple[OpKind, Path]]:
    if op.kind == "inherit":
        return frozenset()
    return frozenset((site.kind, site.path) for site in _sites(place, op.value, scope))


def still_held(kind: OpKind, path: Path, replaced: Replaced) -> bool:
    return all(
        (kind, path) in held for at, held in replaced if path != at and _under(path, at)
    )


_EDGE_KEPT: Final = frozenset(
    {
        "services",
        "networkProtectionSettings",
        "networkProtectionSettingsV6",
        "securityFeatures",
        "statefulFirewallSettings",
        "statefulFirewallSettingsV6",
    }
)


def _unsettled(site: _Site, scope: Scope) -> bool:
    first = site.path.steps[:1]
    return (
        scope == Scope("edge", "firewall")
        and len(first) == 1
        and isinstance(first[0], FieldStep)
        and first[0].wire in _EDGE_KEPT
    )


@st.composite
def _scripts(draw: st.DrawFn, root: Object, raw: Json, scope: Scope) -> list[Op]:
    found = [
        site
        for site in _sites(root_place(root), raw, scope)
        if not _unsettled(site, scope)
    ]
    count = draw(st.integers(min_value=1, max_value=5))
    ops: list[Op] = []
    gone: list[Path] = []
    replaced: Replaced = []
    for _ in range(count):
        by_kind: dict[OpKind, list[_Site]] = {}
        pinned = any(op.kind in _PINNING for op in ops)
        moved = any(op.path.steps[-1:] == (_SEGMENT_ID,) for op in ops)
        for site in found:
            if not any(_under(site.path, path) for path in gone) and still_held(
                site.kind, site.path, replaced
            ):
                if (pinned and site.path.steps[-1:] == (_SEGMENT_ID,)) or (
                    moved and site.kind in _PINNING
                ):
                    continue
                by_kind.setdefault(site.kind, []).append(site)
        if not by_kind:
            break
        kind = draw(st.sampled_from(sorted(by_kind)))
        site = draw(st.sampled_from(by_kind[kind]))
        ops.append(draw(_op(site, scope)))
        if kind in _GONE:
            gone.append(site.path)
        if kind in _REPLACED:
            replaced.append((site.path, held_sites(site.place, ops[-1], scope)))
        gone.extend(site.covers)
    return ops


def _segment_id(entry: Json) -> int | None:
    segment = entry.get("segment") if is_dict(entry) else None
    found = segment.get("segmentId") if is_dict(segment) else None
    return found if type(found) is int else None


def distinct_segment_ids(raw: Json) -> Json:
    held = raw.get("segments") if is_dict(raw) else None
    if not is_dict(raw) or not is_list(held):
        return raw
    taken = {i for i in map(_segment_id, held) if i is not None}
    seen: set[int] = set()
    entries = copy_json(held)
    for entry in entries:
        found = _segment_id(entry)
        if found is None:
            continue
        if found in seen:
            found = max(taken) + 1
            taken.add(found)
            cast("dict[str, Any]", entry)["segment"]["segmentId"] = found
        seen.add(found)
    return {**raw, "segments": entries}


def scripts(root: Object, raw: Json, scope: Scope) -> st.SearchStrategy[list[Op]]:
    return _scripts(root, raw, scope)


def _given(place: Place, value: Json, layer: Layer | None) -> object:
    chosen = variant(place, value)
    if chosen is not None and isinstance(chosen.node, Object) and is_dict(value):
        return model_of(chosen.node, value, layer)
    return value


def _child(here: Any, step: object) -> Any:
    match step:
        case FieldStep(wire=wire):
            return getattr(here, _field_of(here, wire).attr)
        case ItemStep(key=key):
            return items(here)[cast("str", key)]
        case AtStep(index=index):
            return here[index]
        case EntryStep(key=key):
            return here[key]
        case _:
            raise TypeError(step)


def _place(here: object) -> Place:
    at = node_at(here)
    if at is None:
        raise TypeError(f"{type(here).__name__} is not a node")
    return at.place


def _field_of(here: object, wire: str) -> Field:
    return cast("Object", _place(here).node).by_wire_or_key[wire]


def _walk(top: object, steps: tuple[Step, ...]) -> Any:
    here: Any = top
    for step in steps:
        here = _child(here, step)
    return here


def _item(xs: object, value: Json, layer: Layer | None) -> object:
    return _given(item_place(_place(xs), AtStep(0)), value, layer)


def _apply(top: object, op: Op, layer: Layer | None) -> None:
    *above, last = op.path.steps
    holder = _walk(top, tuple(above))
    match op.kind, last:
        case "append", _:
            xs = _child(holder, last)
            xs.append(_item(xs, op.value, layer))
        case "insert", AtStep(index=index):
            holder.insert(index, _item(holder, op.value, layer))
        case "replace_at", AtStep(index=index):
            holder[index] = _item(holder, op.value, layer)
        case "add_before", ItemStep(key=key):
            _ = items(holder).add(
                _item(holder, op.value, layer), before=cast("str", key)
            )
        case "remove", ItemStep(key=key):
            del items(holder)[cast("str", key)]
        case "move_first", ItemStep(key=key):
            items(holder).move(cast("str", key), first=True)
        case kind, FieldStep(wire=wire):
            _field_op(holder, _field_of(holder, wire), kind, op.value, layer)
        case _:
            raise TypeError(op)


def _field_op(
    holder: Any,
    field: Field,
    kind: OpKind,
    value: Json,
    layer: Layer | None,
) -> None:
    def given() -> object:
        return _given(field_place(_place(holder), field), value, layer)

    match kind:
        case "set":
            setattr(holder, field.attr, given())
        case "delete":
            delattr(holder, field.attr)
        case "set_local":
            getattr(holder, field.attr).set_local(given())
        case "inherit":
            getattr(holder, field.attr).inherit()
        case "localize":
            _ = getattr(holder, field.attr).localize()
        case _:
            raise TypeError(kind)


def _outcome(top: object, op: Op, layer: Layer | None) -> str:
    try:
        _apply(top, op, layer)
    except DocumentError as error:
        return error.rule
    except ValidationError:
        return "ValidationError"
    return "applied"


def run(
    root: Object, raw: Json, scope: Scope, ops: list[Op], profile: Json | None
) -> Draft:
    key = UnitKey(cast("str", scope.module), scope.layer)
    with edit() as draft:
        top = draft.unit(key, root.cls, raw, profile=profile)
        for op in ops:
            found = _outcome(top, op, scope.layer)
            OUTCOMES[op.kind, found] += 1
            event(f"{op.kind}: {found}")
    return draft
