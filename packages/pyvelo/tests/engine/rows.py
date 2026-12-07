import functools
from collections.abc import Iterator

from pyvelo.engine import choices
from pyvelo.engine.json import Absent, Json, copy_json, is_dict
from pyvelo.engine.schema import (
    Object,
    node_objects,
)
from pyvelo.engine.template_files import (
    TABLE,
    FamilyChange,
    Template,
    loaded,
    written,
)
from pyvelo.engine.templates import declared_item, held_at

from .chooser import Chooser, chance
from .document_support import PROFILE_QOS, QOS_RULE, qos_rule_place

type Steps = tuple[str, ...]

CHOICE_NAMES = (
    "network_service",
    "priority",
    "service_class",
    "conditional_backhaul",
    "destination",
)
UNDER = {"destination": "match"}


def leaf_steps(patch: Json, steps: Steps = ()) -> Iterator[tuple[Steps, Json]]:
    if is_dict(patch) and patch:
        for key, below in patch.items():
            yield from leaf_steps(below, (*steps, key))
    elif steps:
        yield steps, patch


def without(obj: Object, body: dict[str, Json], steps: Steps) -> dict[str, Json]:
    field = obj.by_key(steps[0])
    key = steps[0] if field is None else field.held_key(body)
    if key is None or key not in body:
        return body
    if len(steps) == 1:
        return {k: v for k, v in body.items() if k != key}
    below = body[key]
    inner = [] if field is None else node_objects(field.node)
    if not is_dict(below) or len(inner) != 1:
        return {k: v for k, v in body.items() if k != key}
    return {**body, key: without(inner[0], below, steps[1:])}


def with_value(
    obj: Object, body: dict[str, Json], steps: Steps, value: Json
) -> dict[str, Json]:
    field = obj.by_key(steps[0])
    key = steps[0] if field is None else field.held_key(body) or field.wire
    if len(steps) == 1:
        return {**body, key: copy_json(value)}
    below = body.get(key)
    inner = [] if field is None else node_objects(field.node)
    return {
        **body,
        key: with_value(
            inner[0] if len(inner) == 1 else obj,
            below if is_dict(below) else {},
            steps[1:],
            value,
        ),
    }


def choice_in(body: Json, name: str) -> Json:
    under = UNDER.get(name)
    holder = body.get(under) if under is not None and is_dict(body) else body
    return holder.get(name) if is_dict(holder) else None


def stating(name: str, value: Json) -> dict[str, Json]:
    under = UNDER.get(name)
    return {under: {name: value}} if under is not None else {name: value}


def stated_in(obj: Object, body: dict[str, Json], steps: Steps) -> bool:
    return not isinstance(held_at(obj, body, steps), Absent)


def apply_row(body: dict[str, Json], rng: Chooser) -> dict[str, Json]:
    rows = choices.declared(qos_rule_place(), PROFILE_QOS)
    name = rng.choice(CHOICE_NAMES)
    value = rng.choice(sorted(rows[name]))
    row = rows[name][value]
    for steps, found in leaf_steps(row.sets):
        body = with_value(QOS_RULE, body, steps, found)
    if row.holds and chance(rng, 0.3):
        for steps, found in leaf_steps(rng.choice(row.holds)):
            body = with_value(QOS_RULE, body, steps, found)
    for steps, found in leaf_steps(row.fills):
        if chance(rng, 0.7):
            body = with_value(QOS_RULE, body, steps, found)
    return body


@functools.cache
def _family_rules() -> tuple[tuple[Object, Template, FamilyChange], ...]:
    return tuple(
        (declared_item(row), template, change)
        for row in TABLE
        if (change := (template := loaded(row.file)).family_change) is not None
    )


def family_rule(node: object) -> bool:
    return isinstance(node, Object) and any(
        node.cls is held.cls for held, _, _ in _family_rules()
    )


def _template_value(rule: Json, steps: Steps) -> Json:
    for step in steps:
        assert is_dict(rule)
        rule = rule[step]
    return copy_json(rule)


def in_family(node: Object, body: dict[str, Json]) -> dict[str, Json]:
    held, template, change = next(r for r in _family_rules() if r[0].cls is node.cls)
    found = held_at(held, body, template.switch)
    if isinstance(found, Absent):
        found = held_at(held, template.rule, template.switch)
    family = found if isinstance(found, str) else ""
    other = change.drop.get(family, ())
    for steps in other:
        body = without(held, body, steps)
    for steps in written(change):
        if steps not in other and not stated_in(held, body, steps):
            body = with_value(held, body, steps, _template_value(template.rule, steps))
    reset = dict(change.reset.get(family, ()))
    for fixed in template.fixed:
        for steps in fixed.at.get(family, ()):
            body = with_value(held, body, steps, reset[steps])
    return body


def rule_bodies(doc: Json) -> dict[str, Json]:
    found: dict[str, Json] = {}
    segments = doc.get("segments") if is_dict(doc) else None
    for segment in segments.values() if is_dict(segments) else []:
        rules = segment.get("rules") if is_dict(segment) else None
        found.update(rules if is_dict(rules) else {})
    return found
