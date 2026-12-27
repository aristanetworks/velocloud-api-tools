"""The QoS module's kinds as declared and the display defaults it reads.

And what each layer holds.
"""

import copy
from typing import Any, cast

import pytest
from pydantic import MISSING
from pyvelo.client.models.configuration import QosData
from pyvelo.client.models.configuration.qos import (
    CosMapping,
    QosSegment,
    SlaSettings,
)
from pyvelo.core import (
    ByFlag,
    ByPresence,
    Default,
    Edge,
    Kind,
    Profile,
    field_kind,
    wire_name,
)
from pyvelo.core.effective import effective_dump, effective_view
from pyvelo.core.field_kind import Effective
from pyvelo.core.model import VcoModel
from pyvelo.core.resolved import Origin
from segment_helpers import GLOBAL, GUEST, descriptor, qos_entry

from .write_helpers import qos_mod

RULE: dict[str, Any] = {
    "name": "r1",
    "match": {},
    "action": {
        "edge2EdgeRouteAction": {},
        "edge2DataCenterRouteAction": {},
        "edge2CloudRouteAction": {},
        "QoS": {},
    },
}

# (class, field, kind, encoding type, wire key)
KIND_TABLE: list[tuple[type[VcoModel], str, Kind, type | None, str]] = [
    (QosData, "segments", Kind.STRUCTURAL, None, "segments"),
    (QosData, "service_rate_limit", Kind.INHERITABLE, ByPresence, "serviceRateLimit"),
    (QosData, "qoe", Kind.INHERITABLE, ByPresence, "qoe"),
    (QosSegment, "segment", Kind.STRUCTURAL, None, "segment"),
    (QosSegment, "rules", Kind.ADDITIVE, None, "rules"),
    (QosSegment, "defaults", Kind.PROFILE_ONLY, None, "defaults"),
    (QosSegment, "cos_mapping", Kind.INHERITABLE, ByFlag, "cosMapping"),
    (QosSegment, "web_proxy", Kind.UNCONVERTED, None, "webProxy"),
]


def test_the_qos_kinds_are_as_declared() -> None:
    for model, name, kind, encoding, key in KIND_TABLE:
        for layer in (Edge, Profile):
            layered: Any = model
            fields = layered[layer].model_fields
            found = field_kind(fields[name])
            where = f"{model.__name__}[{layer.__name__}].{name}"
            assert found.kind is kind, where
            assert (
                found.encoding is None
                if encoding is None
                else isinstance(found.encoding, encoding)
            ), where
            assert wire_name(layered[layer], name) == key, where
            has_default = any(isinstance(m, Default) for m in found.metadata)
            assert has_default is (kind is Kind.INHERITABLE), where
    assert {n for _, n, _, _, _ in KIND_TABLE if n} == set(
        QosData[Edge].model_fields
    ) | set(QosSegment[Edge].model_fields)
    cos = field_kind(QosSegment[Edge].model_fields["cos_mapping"])
    assert cos.encoding == ByFlag("override", presence_wins=True)
    assert not any(
        isinstance(m, ByPresence | ByFlag)
        for m in field_kind(QosSegment[Edge].model_fields["rules"]).metadata
    )


def test_profile_qos_reads_the_template_display_defaults() -> None:
    profile = QosData[Profile].model_validate({"segments": []})
    assert profile.service_rate_limit.model_dump(mode="json", by_alias=True) == {
        "enabled": False,
        "inputType": "percent",
        "value": 1,
    }
    qoe = profile.qoe
    assert (qoe.voice.latency.yellow, qoe.voice.latency.red) == (25, 65)
    assert (qoe.video.latency.yellow, qoe.video.latency.red) == (25, 65)
    assert (qoe.transactional.latency.yellow, qoe.transactional.latency.red) == (50, 80)
    assert profile.model_fields_set == {"segments"}
    assert profile.model_dump(mode="json", by_alias=True) == {"segments": []}


def test_a_display_default_is_a_fresh_object() -> None:
    one = QosData[Profile].model_validate({"segments": []})
    two = QosData[Profile].model_validate({"segments": []})
    assert one.qoe is not two.qoe
    one.service_rate_limit.value = 50
    assert two.service_rate_limit.value == 1


def test_a_profile_segment_without_a_cos_mapping_reads_the_default_one() -> None:
    segment = QosSegment[Profile].model_validate(
        {"segment": descriptor(GLOBAL), "rules": []}
    )
    assert segment.cos_mapping == CosMapping()
    assert segment.cos_mapping.override is False
    assert "cos_mapping" not in segment.model_fields_set
    assert "cosMapping" not in segment.model_dump(mode="json", by_alias=True)


def test_edge_qos_values_are_owned() -> None:
    raw: dict[str, Any] = {
        "segments": [],
        "serviceRateLimit": {"enabled": False, "inputType": "rate", "value": 5},
    }
    edge = QosData[Edge].model_validate(raw)
    assert edge.service_rate_limit.is_local  # a disabled limit is local
    assert edge.qoe.is_local is False
    assert edge.model_dump(mode="json", by_alias=True) == raw


def test_a_cos_mapping_stored_with_its_flag_off_is_kept_and_not_local() -> None:
    stored = {
        "lsInputType": "bandwidth",
        "realtime": {
            "high": {"value": 40, "ratelimit": True},
            "normal": {"value": 15, "ratelimit": False},
            "low": {"value": 1, "ratelimit": False},
        },
        "transactional": {
            "high": {"value": 20, "ratelimit": False},
            "normal": {"value": 7, "ratelimit": False},
            "low": {"value": 1, "ratelimit": False},
        },
        "bulk": {
            "high": {"value": 15, "ratelimit": False},
            "normal": {"value": 5, "ratelimit": False},
            "low": {"value": 1, "ratelimit": False},
        },
        "override": False,
    }
    segment: dict[str, Any] = {
        "segment": descriptor(GLOBAL),
        "rules": [],
        "cosMapping": stored,
    }
    edge = qos_mod({"segments": [segment]}, layer=Edge)
    profile = qos_mod(
        {"segments": [{"segment": descriptor(GLOBAL), "rules": []}]},
        layer=Profile,
        module_id=2,
    )
    owned = edge.data.segments[0].cos_mapping
    assert owned.is_local is False
    assert isinstance(owned.stored, CosMapping)
    assert owned.stored.override is False
    assert owned.stored.realtime.high.value == 40
    assert owned.local is MISSING
    assert (
        edge.data.segments[0].model_dump(mode="json", by_alias=True)["cosMapping"]
        == stored
    )
    # The backend takes a present object without reading its flag.
    view = effective_view(edge.data, profile.data, QosData[Effective])
    assert view.segments[0].cos_mapping.origin is Origin.EDGE
    assert view.segments[0].cos_mapping.value.realtime.high.value == 40


CONNECTORS: list[object] = [None, {"enabled": True, "x": 1}]


@pytest.mark.parametrize("layer", [Edge, Profile])
@pytest.mark.parametrize("stored", CONNECTORS)
def test_a_stored_client_connector_is_kept_in_the_raw_data(
    stored: object, layer: type[Edge] | type[Profile]
) -> None:
    raw: dict[str, Any] = {"segments": [], "qosClientConnector": stored}
    module = qos_mod(raw, layer=layer)
    assert "qos_client_connector" not in type(module.data).model_fields
    assert module.raw_data == raw


def test_a_profile_segment_without_defaults_stays_without_them() -> None:
    raw: dict[str, Any] = {"segments": [{"segment": descriptor(GUEST), "rules": []}]}
    module = qos_mod(raw, layer=Profile)
    segment = module.data.segments[0]
    assert segment.defaults is MISSING
    assert "defaults" not in segment.model_dump(mode="json", by_alias=True)
    edge = qos_mod(raw, layer=Edge, module_id=2)
    view = effective_view(edge.data, module.data, QosData[Effective])
    defaults = view.segments[0].defaults
    assert (defaults.origin, defaults.value) == (Origin.FACTORY, MISSING)
    # A dump of the view leaves it out, and gives the rest of the segment.
    dumped, found = effective_dump(view)
    (dumped_segment,) = cast("list[dict[str, object]]", dumped["segments"])
    assert "defaults" not in dumped_segment
    assert not [path for path in found if path.endswith(".defaults")]
    assert "cosMapping" in dumped_segment


def test_edge_defaults_are_not_the_edge_s() -> None:
    entry = qos_entry(GUEST)
    assert entry["defaults"]
    module = qos_mod({"segments": [entry]}, layer=Edge)
    segment = module.data.segments[0]
    assert segment.defaults is MISSING  # pyright: ignore[reportAttributeAccessIssue, reportUnknownMemberType]
    assert "defaults" not in segment.model_dump(mode="json", by_alias=True)
    raw = module.raw_data
    assert isinstance(raw, dict)
    assert raw["segments"][0]["defaults"] == entry["defaults"]


def test_the_effective_rules_are_the_edge_s_then_the_profile_s() -> None:
    def rule(name: str) -> dict[str, Any]:
        return {**copy.deepcopy(RULE), "name": name}

    edge = qos_mod(
        {"segments": [{"segment": descriptor(GLOBAL), "rules": [rule("E")]}]},
        layer=Edge,
    )
    profile = qos_mod(
        {
            "segments": [
                {
                    "segment": descriptor(GLOBAL),
                    "rules": [rule("P1"), rule("P2")],
                }
            ]
        },
        layer=Profile,
        module_id=2,
    )
    view = effective_view(edge.data, profile.data, QosData[Effective])
    rules = view.segments[0].rules
    assert [(r.value.name, r.origin) for r in rules] == [
        ("E", Origin.EDGE),
        ("P1", Origin.PROFILE),
        ("P2", Origin.PROFILE),
    ]


def test_a_rule_s_sla_reads_the_loss_at_the_vco_s_key() -> None:
    sla = {"latencyMs": "10", "jitterMs": "5", "lossPct": "0.5"}
    rule = {**RULE, "action": {**RULE["action"], "sla": sla}}
    module = qos_mod(
        {"segments": [{"segment": descriptor(GLOBAL), "rules": [rule]}]}, layer=Edge
    )
    read = module.data.segments[0].rules[0].action.sla
    assert isinstance(read, SlaSettings)
    assert read.loss_percent == "0.5"
    dumped = read.model_dump(mode="json", by_alias=True)
    assert dumped["lossPct"] == "0.5"
    assert "loss_pct" not in dumped
