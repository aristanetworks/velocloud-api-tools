import functools
import json
from collections.abc import Mapping
from dataclasses import dataclass
from importlib.resources import files
from typing import Final, Literal, cast

from pyvelo.engine.json import ABSENT, Absent, Json, Value, copy_json, is_dict
from pyvelo.engine.normalize import is_owned
from pyvelo.engine.owned import OwnedPattern, matches, parse_owned
from pyvelo.engine.paths import Path
from pyvelo.engine.places import Place, Scope, field_place
from pyvelo.engine.schema import MODULE_ROOTS, Object, node_objects, schema_of

PACKAGE: Final = "pyvelo.client.models.configuration"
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
)


@dataclass(frozen=True, slots=True)
class Template:
    rule: dict[str, Json]
    switch: tuple[str, ...]
    drops: Mapping[str, tuple[tuple[str, ...], ...]]


def _steps(text: str) -> tuple[str, ...]:
    return tuple(text.split("."))


@functools.cache
def loaded(file: str) -> Template:
    text = files(PACKAGE).joinpath(file).read_text(encoding="utf-8")
    data = cast("dict[str, Json]", json.loads(text))
    variants = cast("dict[str, Json]", data["variants"])
    drop = cast("dict[str, list[str]]", variants["drop"])
    return Template(
        cast("dict[str, Json]", data["template"]),
        _steps(cast("str", variants["at"])),
        {value: tuple(_steps(path) for path in paths) for value, paths in drop.items()},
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
    stated: frozenset[Path],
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
    stated: frozenset[Path] = NONE_STATED,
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
        for steps in template.drops.get(switched, ()):
            _pruned(rule, steps)
    return _merged(place, scope, rule, value, stated)
