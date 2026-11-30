from typing import cast

from pyvelo.client.models.configuration import FirewallData, QosData
from pyvelo.engine.diff import Add, Edit, Move, Remove
from pyvelo.engine.document import Reading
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
    return {
        "segment": {"segmentId": 0, "name": "Global Segment"},
        "rules": list(rules),
    }


def qos(*rules: dict[str, Json]) -> Json:
    return {"segments": [_segment(*rules)]}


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


def _list_of(edit: Edit) -> Path | None:
    if isinstance(edit, Add):
        return edit.path
    if isinstance(edit, Remove | Move):
        return Path(edit.path.steps[:-1])
    return None


def covered(reading: Reading, edit: Edit) -> bool:
    reached = any(edit.path.steps[: len(p.steps)] == p.steps for p in reading.reached)
    return reached or _list_of(edit) in reading.ordered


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
