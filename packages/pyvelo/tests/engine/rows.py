from collections.abc import Iterable, Iterator
from typing import cast

from pyvelo.engine import choices
from pyvelo.engine.diff import Edit
from pyvelo.engine.json import Absent, Json, copy_json, is_dict
from pyvelo.engine.paths import FieldStep
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import Object, node_objects
from pyvelo.engine.templates import held_at

from .chooser import Chooser, chance
from .document_support import PROFILE_QOS, QOS, QOS_RULE, qos_rule_place

type Steps = tuple[str, ...]

CHOICE_NAMES = (
    "network_service",
    "priority",
    "service_class",
    "conditional_backhaul",
    "destination",
)
UNDER = {"destination": "match"}
NSD_STEPS: tuple[Steps, ...] = (
    ("match", "dip"),
    ("match", "dsm"),
    ("match", "d_rule_type"),
    ("action", "routeType"),
    ("action", "edge2EdgeRouteAction", "routeCfg"),
    ("action", "edge2CloudRouteAction", "routeCfg"),
    ("action", "edge2DataCenterRouteAction", "routePolicy"),
    ("action", "edge2DataCenterRouteAction", "routeCfg"),
)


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


def without_choice(body: dict[str, Json], name: str) -> dict[str, Json]:
    under = UNDER.get(name)
    if under is None:
        return {k: v for k, v in body.items() if k != name}
    holder = body.get(under)
    if not is_dict(holder) or name not in holder:
        return body
    kept = {k: v for k, v in holder.items() if k != name}
    rest = {k: v for k, v in body.items() if k != under}
    return {**rest, under: kept} if kept else rest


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


NEEDS = {"conditional_backhaul": "network_service"}


def rule_bodies(doc: Json) -> dict[str, Json]:
    found: dict[str, Json] = {}
    segments = doc.get("segments") if is_dict(doc) else None
    for segment in segments.values() if is_dict(segments) else []:
        rules = segment.get("rules") if is_dict(segment) else None
        found.update(rules if is_dict(rules) else {})
    return found


def spelled_canonically(scope: Scope, body: Json) -> Json:
    if not is_dict(body):
        return body
    place = qos_rule_place()
    return {choices.canonical(place, scope, k) or k: v for k, v in body.items()}


def _row(scope: Scope, name: str, value: Json) -> choices.Row | None:
    if is_dict(value):
        text: Json = choices.value_text(value)
    else:
        text = str(value).lower() if isinstance(value, bool) else value
    if not isinstance(text, str):
        return None
    return choices.declared(qos_rule_place(), scope)[name].get(text)


def _sets_steps(row: choices.Row, value: Json) -> list[Steps]:
    found = [steps for steps, _ in leaf_steps(row.sets)]
    return [*found, row.target_at] if is_dict(value) else found


def _stated(body: dict[str, Json], steps: Steps) -> bool:
    return stated_in(QOS_RULE, body, steps)


def _written(scope: Scope, body: dict[str, Json], name: str) -> dict[str, Json]:
    row = _row(scope, name, choice_in(body, name))
    if row is None:
        return body
    out = without_choice(body, name)
    kept = {
        steps: value
        for other in CHOICE_NAMES
        if (found := _row(scope, other, choice_in(out, other))) is not None
        for steps, value in leaf_steps(found.sets)
    }
    for steps, value in leaf_steps(row.sets):
        if steps in kept and kept[steps] == value:
            continue
        exact: Json = {EXACT: value} if is_dict(value) else value
        out = with_value(QOS_RULE, out, steps, exact)
    return out


EXACT = "_exact"


def _exact_over(earlier: Json, later: Json) -> Json:
    if not (is_dict(earlier) and is_dict(later)):
        return later
    if EXACT in later:
        return later
    if EXACT in earlier:
        return {EXACT: _exact_over(earlier[EXACT], later)}
    merged = {k: copy_json(v) for k, v in earlier.items()}
    for key, value in later.items():
        merged[key] = _exact_over(merged[key], value) if key in merged else value
    return merged


def _drop(body: dict[str, Json], steps: Steps) -> dict[str, Json]:
    out = without(QOS_RULE, body, steps)
    for end in range(len(steps) - 1, 0, -1):
        if (
            held_at(QOS_RULE, out, steps[:end])
            == {}
            != held_at(QOS_RULE, body, steps[:end])
        ):
            out = without(QOS_RULE, out, steps[:end])
    return out


def _dropped(scope: Scope, earlier: dict[str, Json], later: dict[str, Json]) -> Json:
    for name in (n for n in CHOICE_NAMES if choice_in(later, n) is not None):
        earlier = without_choice(earlier, name)
        value = choice_in(later, name)
        row = _row(scope, name, value)
        for steps in () if row is None else _sets_steps(row, value):
            earlier = _drop(earlier, steps)
    return earlier


def _to_nsd(body: dict[str, Json]) -> bool:
    match = body.get("match")
    return is_dict(match) and "nsd" in match


def _overlaid_rule(scope: Scope, p: Json, q: Json) -> Json | None:
    later = cast("dict[str, Json]", spelled_canonically(scope, q))
    earlier = cast(
        "dict[str, Json]",
        _dropped(scope, cast("dict[str, Json]", spelled_canonically(scope, p)), later),
    )
    if (
        not _to_nsd(later)
        and _to_nsd(earlier)
        and any(_stated(later, steps) for steps in NSD_STEPS)
    ):
        return None
    for name in CHOICE_NAMES:
        value = choice_in(earlier, name)
        row = _row(scope, name, value)
        if choice_in(later, name) is not None or row is None:
            continue
        if not any(_stated(later, s) for s in _sets_steps(row, value)):
            continue
        if is_dict(value):
            return None
        if any(
            not _stated(earlier, steps) and not _stated(later, steps)
            for steps, _ in leaf_steps(row.fills)
        ):
            return None
        earlier = _written(scope, earlier, name)
        for needing in (n for n, needed in NEEDS.items() if needed == name):
            earlier = _written(scope, earlier, needing)
            later = _written(scope, later, needing)
    earlier = cast("dict[str, Json]", _dropped(scope, earlier, later))
    if _to_nsd(later):
        for steps in NSD_STEPS:
            earlier = _drop(earlier, steps)
    return _exact_over(earlier, later)


def overlay(scope: Scope, p: Json, q: Json) -> dict[str, Json] | None:
    first, then = rule_bodies(p), rule_bodies(q)
    out: dict[str, Json] = {}
    for name in {**first, **then}:
        if name in first and name in then:
            found = _overlaid_rule(scope, first[name], then[name])
            if found is None:
                return None
            out[name] = found
        else:
            out[name] = spelled_canonically(scope, then.get(name, first.get(name)))
    return out


def _listed(value: Json) -> list[Json]:
    if is_dict(value):
        return list(value.values())
    return value if isinstance(value, list) else []


def _stated_choices(docs: tuple[Json, ...]) -> set[tuple[str, str]]:
    return {
        (name, choices.value_text(value))
        for doc in docs
        for segment in _listed(doc.get("segments") if is_dict(doc) else None)
        for rule in _listed(segment.get("rules") if is_dict(segment) else None)
        for name in CHOICE_NAMES
        if (value := choice_in(_spelled(rule), name)) is not None
    }


def _spelled(rule: Json) -> Json:
    if not is_dict(rule):
        return {}
    place = qos_rule_place()
    return {choices.canonical(place, PROFILE_QOS, k) or k: v for k, v in rule.items()}


def at_stated_choices(
    root: Object, docs: tuple[Json, ...], edits: Iterable[Edit]
) -> bool:
    if root.cls is not QOS.cls:
        return False
    rows = choices.declared(qos_rule_place(), PROFILE_QOS)
    paths = {
        steps
        for name, value in _stated_choices(docs)
        if (row := rows[name].get(value)) is not None
        for patch in (row.sets, row.fills)
        for steps, _ in leaf_steps(patch)
    }
    wholes = {
        row.target_at
        for name, value in _stated_choices(docs)
        if (row := rows[name].get(value)) is not None and row.targets
    }
    tails = [
        tuple(s.wire if isinstance(s, FieldStep) else None for s in e.path.steps[4:])
        for e in edits
    ]
    return bool(paths) and all(
        tail in paths or any(tail[: len(w)] == w for w in wholes) for tail in tails
    )
