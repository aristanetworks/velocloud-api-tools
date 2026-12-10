import itertools
from typing import cast

import ui_bases
from pyvelo.client.models.configuration import FirewallData, QosData
from pyvelo.client.models.configuration.profile_segments import module_template_value
from pyvelo.engine import layers
from pyvelo.engine.annotations import Dead
from pyvelo.engine.diff import (
    Add,
    Edit,
    Locator,
    Move,
    Remove,
    Replace,
    Set,
    place_at,
)
from pyvelo.engine.document import (
    Context,
    DocumentError,
    nest,
    read_document,
    target,
)
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    copy_json,
    is_dict,
    same_json,
)
from pyvelo.engine.pairing import item_step, value_at
from pyvelo.engine.paths import AtStep, FieldStep, Path
from pyvelo.engine.places import Place, Scope, field_place, item_place, root_place
from pyvelo.engine.schema import Object, schema_of
from pyvelo.engine.stated import StatedPlaces
from pyvelo.engine.templates import item_copy_base, template_for

QOS = schema_of(QosData)
FIREWALL = schema_of(FirewallData)
PROFILE_QOS = Scope(layer="profile", module="QOS")
EDGE_QOS = Scope(layer="edge", module="QOS")
PROFILE_FW = Scope(layer="profile", module="firewall")
EDGE_FW = Scope(layer="edge", module="firewall")


def _segment(*rules: dict[str, Json]) -> dict[str, Json]:
    descriptor: dict[str, Json] = {"segmentId": 0, "name": "Global Segment"}
    entry = ui_bases.ui_segment_entry("QOS", descriptor)
    entry["rules"] = list(rules)
    return entry


def qos(*rules: dict[str, Json]) -> Json:
    return ui_bases.ui_module("QOS", [_segment(*rules)])


def _rules_path() -> Path:
    segments = field_place(root_place(QOS), QOS.field("segments"))
    step = item_step(segments, [_segment()], 0, PROFILE_QOS)
    return Path((FieldStep("segments"), step, FieldStep("rules")))


RULES = _rules_path()


def rules_place() -> Place:
    segments = field_place(root_place(QOS), QOS.field("segments"))
    segment = item_place(segments, AtStep(0))
    assert isinstance(segment.node, Object)
    return field_place(segment, segment.node.field("rules"))


def qos_rule_place() -> Place:
    return item_place(rules_place(), AtStep(0))


QOS_RULE = cast("Object", qos_rule_place().node)


def is_qos_rule(node: object) -> bool:
    return isinstance(node, Object) and node.cls is QOS_RULE.cls


def rules_of(value: Json) -> list[Json]:
    assert isinstance(value, dict)
    segments = value["segments"]
    assert isinstance(segments, list)
    segment = segments[0]
    assert isinstance(segment, dict)
    rules = segment["rules"]
    assert isinstance(rules, list)
    return rules


def over(template: Json, given: Json) -> Json:
    if is_dict(template) and is_dict(given):
        merged = {k: copy_json(v) for k, v in template.items()}
        for key, value in given.items():
            merged[key] = over(merged[key], value) if key in merged else value
        return merged
    return given


def built_rule(rule: dict[str, Json], scope: Scope = PROFILE_QOS) -> dict[str, Json]:
    template = template_for(item_place(rules_place(), AtStep(0)), scope)
    assert not isinstance(template, Absent)
    return cast("dict[str, Json]", over(template, rule))


ROUTES = ("edge2EdgeRouteAction", "edge2DataCenterRouteAction", "edge2CloudRouteAction")


def stored(scope: Scope, **choice: Json) -> dict[str, Json]:
    document = nest(RULES, {"Web": {"_op": "add", "match": {"appid": 5}, **choice}})
    (added,) = rules_of(read_document(QOS, document, qos(), ctx=Context(scope)).value)
    assert is_dict(added)
    return added


def layout(
    rule: dict[str, Json], edge: str, center: str, cloud: str
) -> dict[str, Json]:
    held = copy_json(rule)
    action = held["action"]
    assert is_dict(action)
    for route, policy in zip(ROUTES, (edge, center, cloud), strict=True):
        found = action[route]
        assert is_dict(found)
        found["routePolicy"] = policy
    return held


def numbered(scope: Scope) -> Context:
    ids = itertools.count()
    return Context(scope, new_id=lambda _: f"00000000-0000-4000-9000-{next(ids):012d}")


def sequential(scope: Scope, held: Json, *docs: Json) -> Json:
    here, ctx = held, numbered(scope)
    for doc in docs:
        here = target(QOS, doc, here, ctx=ctx)
    return here


def css_config(*configs: Json) -> Json:
    segments: list[Json] = [
        {"segment": {"name": name}, "css": {"override": True, "config": config}}
        for name, config in zip("abcdefgh", configs, strict=False)
    ]
    return {"segments": segments}


def with_segment(value: Json, **extra: Json) -> Json:
    assert is_dict(value)
    segments = cast("list[dict[str, Json]]", value["segments"])
    return {**value, "segments": [{**segments[0], **extra}, *segments[1:]]}


COS_MAPPING: Json = {
    "transactional": {
        "high": {"value": 21, "ratelimit": False},
        "normal": {"value": 7, "ratelimit": False},
        "low": {"value": 1, "ratelimit": False},
    }
}


def firewall_default(wire: str) -> dict[str, Json]:
    section = FIREWALL.by_wire_or_key[wire].node
    assert isinstance(section, Object)
    dead = {f.wire for f in section.fields if f.annotation(Dead) is not None}
    found = cast("dict[str, Json]", module_template_value("firewall", wire))
    return {k: v for k, v in found.items() if k not in dead}


def _profile_item(where: Path, before: Locator, ctx: Context) -> Value:
    profile: Value = ctx.profile
    parent = root_place(before.root)
    path = parent.path
    for step in where.steps:
        path = path.child(step)
        item = before.value_at(path)
        profile = layers.counterpart(
            parent, profile, step, None if isinstance(item, Absent) else item, ctx.scope
        )
        chosen = before.place_at(path)
        if isinstance(profile, Absent) or chosen is None:
            return ABSENT
        parent = chosen
    return profile


def _taken_over(path: Path, before: Locator, after: Locator) -> Place | None:
    here = before.place_at(path)
    if here is None or here.field is not None or not isinstance(here.node, Object):
        return None
    old, new = before.value_at(path), after.value_at(path)
    if not layers.item_flags_off(here.node, old) or not is_dict(new):
        return None
    return None if layers.item_flags_off(here.node, new) else here


def _moved_to(edit: Edit, after: Locator) -> tuple[Path, Value]:
    match edit:
        case Set() | Replace():
            return edit.path, edit.after
        case Add():
            return edit.path, after.value_at(edit.path)
        case Move() | Remove():
            listed = Path(edit.path.steps[:-1])
            return listed, after.value_at(listed)


def _agrees(base: Value, value: Value, path: Path, held: StatedPlaces | None) -> bool:
    if same_json(base, value):
        return True
    if held is None:
        return False
    if is_dict(base) and is_dict(value):
        return all(
            _agrees(
                base.get(key, ABSENT),
                value.get(key, ABSENT),
                path.child(FieldStep(key)),
                held,
            )
            for key in {*base, *value}
        )
    return held.says(path)


def follows_item_take_over(
    edit: Edit,
    before: Locator,
    after: Locator,
    ctx: Context,
    held: StatedPlaces | None = None,
) -> bool:
    if ctx.scope.layer != "edge":
        return False
    path, value = _moved_to(edit, after)
    steps = path.steps
    for end in range(1, len(steps) + 1):
        here = _taken_over(Path(steps[:end]), before, after)
        if here is None:
            continue
        old = before.value_at(here.path)
        profile = _profile_item(here.path, before, ctx)
        new = after.value_at(here.path)
        choosers = [ABSENT, old, new, *([profile] if is_dict(profile) else [])]
        bases = [item_copy_base(here, old, ctx.scope, by=by) for by in choosers]
        inner = Path(steps[end:])
        node = cast("Object", here.node)
        return any(
            _agrees(Locator(node, base, ctx.scope).value_at(inner), value, path, held)
            for base in bases
        )
    return False


def anchors_an_inheriting_copy(
    root: Object, error: DocumentError, s: Json, scope: Scope
) -> bool:
    if error.rule != "anchor" or scope.layer != "edge":
        return False
    steps = error.path.steps
    for end in range(1, len(steps)):
        place = place_at(root, s, Path(steps[:end]), scope)
        if (
            place is not None
            and place.field is None
            and isinstance(place.node, Object)
            and layers.item_flags_off(
                place.node, value_at(root, s, Path(steps[:end]), scope=scope)
            )
        ):
            return True
    return False
