import functools
import json
from collections.abc import Callable, Container, Mapping
from dataclasses import dataclass, field
from importlib.resources import files
from typing import Final, Literal, cast

from pyvelo.engine.json import ABSENT, Absent, Json, Value, copy_json, is_dict
from pyvelo.engine.normalize import is_owned
from pyvelo.engine.owned import OwnedPattern, matches, parse_owned
from pyvelo.engine.paths import Path
from pyvelo.engine.places import Place, Scope, field_place
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    PACKAGE,
    Object,
    node_objects,
    schema_of,
)
from pyvelo.engine.validate import family_keys, fixed_keys, unused_keys

NONE_STATED: Final[frozenset[Path]] = frozenset()


@dataclass(frozen=True, slots=True)
class Declared:
    module: str
    layer: Literal["edge", "profile", "both"]
    place: str
    file: str


TABLE: Final[tuple[Declared, ...]] = (
    Declared(
        "QOS", "both", "segments[*].rules", "qos/templates/business_policy_rule.json"
    ),
    Declared(
        "firewall",
        "both",
        "segments[*].outbound",
        "firewall/templates/outbound_rule.json",
    ),
    Declared(
        "deviceSettings",
        "both",
        "segments[*].bgp.neighbors",
        "device_settings/templates/bgp_neighbor.json",
    ),
    Declared(
        "deviceSettings",
        "both",
        "segments[*].bgp.v6Detail.neighbors",
        "device_settings/templates/bgp_v6_neighbor.json",
    ),
    Declared("WAN", "edge", "links", "wan/templates/link.json"),
)


type Steps = tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Template:
    rule: dict[str, Json]
    switch: tuple[str, ...]
    sets: Mapping[str, tuple[tuple[Steps, Json], ...]] = field(
        default_factory=dict[str, tuple[tuple[Steps, Json], ...]]
    )


def _steps(text: str) -> tuple[str, ...]:
    return tuple(text.split("."))


@functools.cache
def loaded(file: str) -> Template:
    text = files(PACKAGE).joinpath(file).read_text(encoding="utf-8")
    data = cast("dict[str, Json]", json.loads(text))
    variants = cast("dict[str, Json] | None", data.get("variants"))
    puts = (
        {}
        if variants is None
        else cast("dict[str, dict[str, Json]]", variants.get("set", {}))
    )
    return Template(
        cast("dict[str, Json]", data["template"]),
        () if variants is None else _steps(cast("str", variants["at"])),
        {
            value: tuple((_steps(path), put) for path, put in values.items())
            for value, values in puts.items()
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


def templated(
    place: Place,
    scope: Scope,
    value: dict[str, Json],
    stated: Container[Path] = NONE_STATED,
) -> dict[str, Json]:
    row = _declared(place, scope)
    if row is None or not isinstance(place.node, Object):
        return value
    template = loaded(row.file)
    rule = copy_json(template.rule)
    switched = held_at(place.node, value, template.switch)
    if isinstance(switched, Absent):
        switched = held_at(place.node, rule, template.switch)
    if isinstance(switched, str):
        for steps in unused_keys(place.node, switched):
            _pruned(rule, steps)
        for steps, put in template.sets.get(switched, ()):
            rule = _changed(rule, steps, put)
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
    if row is None or not isinstance(place.node, Object):
        return None
    return loaded(row.file).switch if family_keys(place.node) else None


def family_changed(
    place: Place,
    scope: Scope,
    value: dict[str, Json],
    moved: tuple[str | None, str],
    stated: Callable[[Steps], bool],
) -> tuple[dict[str, Json], tuple[Steps, ...]]:
    """The item with the keys another family holds dropped or reset, unless stated."""
    row = _declared(place, scope)
    obj = place.node
    if row is None or not isinstance(obj, Object) or not family_keys(obj):
        return value, ()
    template = loaded(row.file)
    was, family = moved
    dropped = dict.fromkeys(unused_keys(obj, family))
    gained = (s for s in unused_keys(obj, was) if s not in dropped)
    puts = [
        *_variant_values(template, *moved),
        *((steps, ABSENT) for steps in dropped),
        *((steps, _rule_value(template.rule, steps)) for steps in gained),
        *fixed_keys(obj, family),
    ]
    result, reached = value, list[Steps]()
    for steps, put in puts:
        if stated(steps):
            continue
        result = _changed(result, steps, put)
        reached.append(steps)
    return result, tuple(reached)


def as_moved(
    place: Place, scope: Scope, before: dict[str, Json], after: dict[str, Json]
) -> dict[str, Json]:
    """The stored item as a family change to *after*'s family alone leaves it."""
    switch = family_change_of(place, scope)
    if not switch or not isinstance(place.node, Object):
        return before
    return moved_to(place, scope, before, held_at(place.node, after, switch))


def moved_to(
    place: Place, scope: Scope, before: dict[str, Json], family: Value
) -> dict[str, Json]:
    """The stored item as a change to *family* alone leaves it."""
    was = held_family(place, scope, before)
    if not isinstance(family, str) or family == was:
        return before
    return family_changed(place, scope, before, (was, family), lambda _: False)[0]
