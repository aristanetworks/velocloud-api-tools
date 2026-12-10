import itertools
from typing import cast

import ui_bases
from pyvelo.client.models.configuration import FirewallData, QosData
from pyvelo.client.models.configuration.profile_segments import module_template_value
from pyvelo.engine.annotations import Dead
from pyvelo.engine.document import Context, nest, read_document, target
from pyvelo.engine.json import Absent, Json, copy_json, is_dict
from pyvelo.engine.pairing import item_step
from pyvelo.engine.paths import AtStep, FieldStep, Path
from pyvelo.engine.places import Place, Scope, field_place, item_place, root_place
from pyvelo.engine.schema import Object, schema_of
from pyvelo.engine.templates import template_for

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
