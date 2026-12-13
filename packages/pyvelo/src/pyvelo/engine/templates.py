import functools
import json
from collections.abc import Callable, Container, Mapping
from dataclasses import dataclass, field
from importlib.resources import files
from typing import Final, Literal, cast

from pyvelo.core.json import ABSENT, Absent, Json, Value, copy_json, is_dict
from pyvelo.engine import layers
from pyvelo.engine.normalize import default_of, is_owned
from pyvelo.engine.owned import OwnedPattern, matches, parse_owned
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.places import Place, Scope, field_place, variant
from pyvelo.engine.schema import MODULE_ROOTS, Field, Object, node_objects, schema_of
from pyvelo.wire import template_text

PACKAGE: Final = "pyvelo.client.models.configuration"
NONE_STATED: Final[frozenset[Path]] = frozenset()


@dataclass(frozen=True, slots=True)
class Declared:
    module: str
    layer: Literal["edge", "profile", "both"]
    place: str
    file: str


TABLE: Final[tuple[Declared, ...]] = (
    Declared("QOS", "both", "segments[*].rules", "business_policy_rule"),
    Declared(
        "firewall",
        "both",
        "segments[*].outbound",
        "outbound_rule",
    ),
    Declared(
        "deviceSettings",
        "both",
        "segments[*].bgp.neighbors",
        "bgp_neighbor",
    ),
    Declared(
        "deviceSettings",
        "both",
        "segments[*].bgp.v6Detail.neighbors",
        "bgp_v6_neighbor",
    ),
    Declared("WAN", "edge", "links", "wan/templates/link.json"),
)


type Steps = tuple[str, ...]


@dataclass(frozen=True, slots=True)
class FamilyChange:
    drop: Mapping[str, tuple[Steps, ...]]
    reset: Mapping[str, tuple[tuple[Steps, Json], ...]]


@dataclass(frozen=True, slots=True)
class Template:
    rule: dict[str, Json]
    switch: tuple[str, ...]
    drops: Mapping[str, tuple[tuple[str, ...], ...]]
    family_change: FamilyChange | None = None
    sets: Mapping[str, tuple[tuple[Steps, Json], ...]] = field(
        default_factory=dict[str, tuple[tuple[Steps, Json], ...]]
    )


def _steps(text: str) -> tuple[str, ...]:
    return tuple(text.split("."))


def text_of(file: str) -> str:
    if "/" not in file:
        return template_text(file)
    return files(PACKAGE).joinpath(file).read_text(encoding="utf-8")


@functools.cache
def loaded(file: str) -> Template:
    data = cast("dict[str, Json]", json.loads(text_of(file)))
    variants = cast("dict[str, Json] | None", data.get("variants"))
    drop = {} if variants is None else cast("dict[str, list[str]]", variants["drop"])
    puts = (
        {}
        if variants is None
        else cast("dict[str, dict[str, Json]]", variants.get("set", {}))
    )
    change = cast("dict[str, dict[str, Json]] | None", data.get("family_change"))
    return Template(
        cast("dict[str, Json]", data["template"]),
        () if variants is None else _steps(cast("str", variants["at"])),
        {value: tuple(_steps(path) for path in paths) for value, paths in drop.items()},
        None if change is None else _family_change(change),
        {
            value: tuple((_steps(path), put) for path, put in values.items())
            for value, values in puts.items()
        },
    )


def _family_change(data: dict[str, dict[str, Json]]) -> FamilyChange:
    drop = cast("dict[str, list[str]]", data.get("drop", {}))
    reset = cast("dict[str, dict[str, Json]]", data.get("reset", {}))
    return FamilyChange(
        {
            family: tuple(_steps(path) for path in paths)
            for family, paths in drop.items()
        },
        {
            family: tuple((_steps(path), value) for path, value in puts.items())
            for family, puts in reset.items()
        },
    )


@functools.cache
def pattern(module: str, text: str) -> OwnedPattern:
    return parse_owned(text, schema_of(MODULE_ROOTS[module]))


def declaration(
    table: tuple[Declared, ...], place: Place, scope: Scope | None
) -> Declared | None:
    steps = place.path.steps
    if scope is None or scope.module is None or not steps:
        return None
    where = Path(steps[:-1])
    return next(
        (
            row
            for row in table
            if row.module == scope.module
            and row.layer in {"both", scope.layer}
            and matches(pattern(row.module, row.place), where)
        ),
        None,
    )


def _declared(place: Place, scope: Scope) -> Declared | None:
    return declaration(TABLE, place, scope)


def template_for(place: Place, scope: Scope) -> Json | Absent:
    row = _declared(place, scope)
    if row is None or not isinstance(place.node, Object):
        return ABSENT
    return copy_json(loaded(row.file).rule)


def held_at(obj: Object, body: Value, steps: tuple[str, ...]) -> Value:
    value: Value = body
    node = obj
    for step in steps:
        if not is_dict(value):
            return ABSENT
        found = node.by_key(step)
        if found is None:
            return value.get(step, ABSENT)
        value = found.held_value(value)
        objects = node_objects(found.node)
        if len(objects) == 1:
            node = objects[0]
    return value


def _pruned(rule: dict[str, Json], steps: tuple[str, ...]) -> None:
    held = rule
    for step in steps[:-1]:
        below = held.get(step)
        if not is_dict(below):
            return
        held = below
    _ = held.pop(steps[-1], None)


def _merged(
    place: Place,
    scope: Scope,
    rule: dict[str, Json],
    body: dict[str, Json],
    stated: Container[Path],
) -> dict[str, Json]:
    obj = cast("Object", place.node)
    result = dict(body)
    for key, value in rule.items():
        found = obj.by_key(key)
        if found is None:
            _ = result.setdefault(key, copy_json(value))
            continue
        there = field_place(place, found)
        if is_owned(there, scope):
            continue
        held = found.held_key(body)
        if held is None:
            if there.path not in stated:
                result[found.wire] = copy_json(value)
            continue
        objects = node_objects(found.node)
        below = body[held]
        if is_dict(value) and is_dict(below) and len(objects) == 1:
            result[held] = _merged(
                Place(there.path, objects[0], found), scope, value, below, stated
            )
    return result


def template_of(place: Place, scope: Scope, value: Value) -> dict[str, Json] | None:
    """The template an item at *place* is built from, for the variant *value* states."""
    row = _declared(place, scope)
    if row is None or not isinstance(place.node, Object):
        return None
    template = loaded(row.file)
    rule = copy_json(template.rule)
    switched = _switched(place, template, value)
    if switched is not None:
        for steps in template.drops.get(switched, ()):
            _pruned(rule, steps)
        for steps, put in template.sets.get(switched, ()):
            rule = _changed(rule, steps, put)
    return rule


def _switched(place: Place, template: Template, value: Value) -> str | None:
    if not isinstance(place.node, Object):
        return None
    switched = held_at(place.node, value, template.switch)
    if isinstance(switched, Absent):
        switched = held_at(place.node, template.rule, template.switch)
    return switched if isinstance(switched, str) else None


def dropped_of(place: Place, scope: Scope, value: Value) -> tuple[Path, ...]:
    """The places the variant *value* states leaves out of the item at *place*."""
    row = _declared(place, scope)
    if row is None:
        return ()
    template = loaded(row.file)
    switched = _switched(place, template, value)
    drops = () if switched is None else template.drops.get(switched, ())
    return tuple(
        Path((*place.path.steps, *(FieldStep(step) for step in steps)))
        for steps in drops
    )


def left_out_template(
    place: Place, scope: Scope, value: Value, *, stored: bool = True
) -> dict[str, Json] | None:
    """The values fields a document leaves out of the object at *place* read as."""
    found = template_of(place, scope, value)
    if found is not None:
        return found
    if scope.layer == "edge" or (scope.layer == "profile" and not stored):
        return layers.section_template(place, scope)
    return None


def item_own_wires(place: Place, scope: Scope, by: Value) -> frozenset[str]:
    """Fields of the item at *place* its profile never decides, keeps chosen by *by*."""
    obj = place.node
    if not isinstance(obj, Object):
        return frozenset()
    judged = {j.field.wire for j in layers.judged_fields(obj, by)}
    flags = {f.wire for f in layers.flag_fields(obj)}
    return frozenset(
        f.wire
        for f in obj.fields
        if f.wire not in flags
        and (f.wire not in judged or is_owned(field_place(place, f), scope))
    )


def item_copy_base(
    place: Place, edge_item: Value, scope: Scope, *, by: Value = ABSENT
) -> dict[str, Json]:
    """An edge copy of an item: its Default, the own values *by* keeps, flags on."""
    obj = cast("Object", place.node)
    held = edge_item if is_dict(edge_item) else {}
    template = template_of(place, scope, edge_item) or {}
    flags = layers.flag_fields(obj)
    out: dict[str, Json] = {}
    for named in obj.fields:
        found = named.held_value(template)
        if isinstance(found, Absent):
            found = default_of(named, scope)
        if isinstance(found, Absent) and named.required:
            found = named.held_value(held)
        if named not in flags and not isinstance(found, Absent):
            out[named.wire] = copy_json(found)
    chooser = out if isinstance(by, Absent) else by
    for wire in item_own_wires(place, scope, chooser):
        named = cast("Field", obj.by_key(wire))
        mine = named.held_value(held)
        if not isinstance(mine, Absent):
            out[named.wire] = copy_json(mine)
    base = layers.with_kept(place, edge_item, out, by=chooser)
    if is_dict(by):
        switches = frozenset(layers.keep_switches(obj))
        base = layers.with_switches(obj, cast("Json", base), by, switches)
    return {**cast("dict[str, Json]", base), **{f.wire: True for f in flags}}


def take_over_base(
    place: Place,
    edge_item: Value,
    scope: Scope,
    *,
    given: Value,
    stated: frozenset[str],
) -> dict[str, Json]:
    """A take-over's copy of *edge_item*: its Default, switched only as stated."""
    obj = cast("Object", place.node)
    base = item_copy_base(place, edge_item, scope)
    by = layers.with_switches(obj, base, given if is_dict(given) else {}, stated)
    return base if by == base else item_copy_base(place, edge_item, scope, by=by)


def taken_over_row(place: Place, profile: Json, scope: Scope) -> Json:
    """The edge's own copy of the profile item *profile* at *place*, flags on."""
    chosen = variant(place, profile) if is_dict(profile) else None
    obj = None if chosen is None else chosen.node
    if chosen is None or not isinstance(obj, Object) or not is_dict(profile):
        return copy_json(profile)
    identity = {
        f.wire: copy_json(value)
        for f in obj.fields
        if f.required
        and isinstance(default_of(f, scope), Absent)
        and not isinstance(value := f.held_value(profile), Absent)
    }
    return {**item_copy_base(chosen, ABSENT, scope), **identity}


def switch_path(place: Place, scope: Scope, value: Value) -> Path | None:
    """The path of the template switch when *value* sets it off the template's own."""
    row = _declared(place, scope)
    if row is None or not isinstance(place.node, Object):
        return None
    template = loaded(row.file)
    held = held_at(place.node, value, template.switch)
    if not template.switch or isinstance(held, Absent):
        return None
    if held == held_at(place.node, template.rule, template.switch):
        return None
    path, node = place.path, place.node
    for step in template.switch:
        found = node.by_key(step)
        path = path.child(FieldStep(step if found is None else found.wire))
        below = [] if found is None else node_objects(found.node)
        if len(below) == 1:
            node = below[0]
    return path


def templated(
    place: Place,
    scope: Scope,
    value: dict[str, Json],
    stated: Container[Path] = NONE_STATED,
) -> dict[str, Json]:
    rule = template_of(place, scope, value)
    if rule is None:
        return value
    return _merged(place, scope, rule, value, stated)


def _changed(
    body: dict[str, Json], steps: Steps, value: Json | Absent
) -> dict[str, Json]:
    head, rest = steps[0], steps[1:]
    below = body.get(head)
    if rest:
        if not is_dict(below):
            return body
        return {**body, head: _changed(below, rest, value)}
    if isinstance(value, Absent):
        return {k: v for k, v in body.items() if k != head}
    return {**body, head: copy_json(value)}


def _rule_value(rule: Json, steps: Steps) -> Value:
    for step in steps:
        if not is_dict(rule) or step not in rule:
            return ABSENT
        rule = rule[step]
    return copy_json(rule)


def _variant_values(
    template: Template, was: str | None, family: str
) -> tuple[tuple[Steps, Value], ...]:
    own = dict(template.sets.get(family, ()))
    governed = dict.fromkeys(
        s for f in (was, family) if f is not None for s, _ in template.sets.get(f, ())
    )
    return tuple(
        (steps, own[steps] if steps in own else _rule_value(template.rule, steps))
        for steps in governed
    )


def held_family(place: Place, scope: Scope, stored: Value) -> str | None:
    """The stored item's family, the template's where it states none."""
    row = _declared(place, scope)
    if row is None or not isinstance(place.node, Object):
        return None
    template = loaded(row.file)
    found = held_at(place.node, stored, template.switch)
    if isinstance(found, Absent):
        found = held_at(place.node, template.rule, template.switch)
    return found if isinstance(found, str) else None


def family_change_of(place: Place, scope: Scope) -> Steps | None:
    """Where a family change is declared for the item, the steps its family is at."""
    row = _declared(place, scope)
    if row is None or loaded(row.file).family_change is None:
        return None
    return loaded(row.file).switch


def family_changed(
    place: Place,
    scope: Scope,
    value: dict[str, Json],
    moved: tuple[str | None, str],
    stated: Callable[[Steps], bool],
) -> tuple[dict[str, Json], tuple[Steps, ...]]:
    """The item with the keys another family holds dropped or reset, unless stated."""
    row = _declared(place, scope)
    template = None if row is None else loaded(row.file)
    change = None if template is None else template.family_change
    if template is None or change is None:
        return value, ()
    family = moved[1]
    puts = [
        *_variant_values(template, *moved),
        *((steps, ABSENT) for steps in change.drop.get(family, ())),
        *change.reset.get(family, ()),
    ]
    result, reached = value, list[Steps]()
    for steps, put in puts:
        if stated(steps):
            continue
        result = _changed(result, steps, put)
        reached.append(steps)
    return result, tuple(reached)
