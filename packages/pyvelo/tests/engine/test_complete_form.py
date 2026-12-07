from typing import cast

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.client.models.configuration.device_settings.common import InterfaceL2
from pyvelo.client.models.configuration.device_settings.segment import (
    EdgeDirectSiteData,
)
from pyvelo.engine.document import Context, nest, read_document
from pyvelo.engine.fallbacks import Fallback, fallback
from pyvelo.engine.grammar import parse, unparse
from pyvelo.engine.json import Json, is_dict
from pyvelo.engine.owned import configuration_documents
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import Object, schema_of

from .document_support import (
    EDGE_QOS,
    PROFILE_QOS,
    QOS,
    QOS_RULE,
    RULES,
    built_rule,
    qos,
)
from .test_target_lists import rule


def test_form_complete_is_recorded_and_removed_by_parse() -> None:
    parsed = parse(QOS, {"_form": "complete", "segments": []}, PROFILE_QOS)
    assert parsed.form == "complete"
    assert unparse(parsed) == {"_form": "complete", "segments": []}


def test_a_document_without_form_is_a_patch() -> None:
    parsed = parse(QOS, {"segments": []}, PROFILE_QOS)
    assert parsed.form == "patch"
    assert unparse(parsed) == {"segments": []}


def test_form_unknown_is_refused() -> None:
    with pytest.raises(DocumentError) as raised:
        parse(QOS, {"_form": "full"}, PROFILE_QOS)
    assert (raised.value.rule, raised.value.path) == (
        "form_unknown",
        Path((FieldStep("_form"),)),
    )
    assert raised.value.data == {"value": "full"}


def test_form_below_the_top_is_refused_as_a_directive() -> None:
    stored = qos(built_rule(rule("a")))
    document: Json = {"segments": [{"_form": "complete"}]}
    with pytest.raises(DocumentError) as raised:
        read_document(QOS, document, stored, ctx=Context(PROFILE_QOS))
    assert raised.value.rule == "directive"


def test_form_at_the_top_of_a_document_read_at_an_address_stays_at_the_top() -> None:
    nested = nest(RULES, {"_form": "complete", "x": 1})
    assert is_dict(nested)
    assert nested["_form"] == "complete"


def test_form_at_an_address_is_read_as_the_form_of_the_whole_document() -> None:
    stored = qos(built_rule(rule("a")))
    reading = read_document(
        QOS, {"_form": "complete"}, stored, ctx=Context(PROFILE_QOS), at=RULES
    )
    assert reading.value == stored


def test_form_beside_module_names_is_copied_into_each_module() -> None:
    split = configuration_documents({"_form": "complete", "QOS": {}, "firewall": {}})
    assert split == {"QOS": {"_form": "complete"}, "firewall": {"_form": "complete"}}


def _sla_owner() -> Object:
    return cast("Object", QOS_RULE.field("action").node)


EDGE_DS = Scope(layer="edge", module="deviceSettings")
PROFILE_DS = Scope(layer="profile", module="deviceSettings")


@pytest.mark.parametrize(
    ("obj", "attr", "scope", "expected"),
    [
        (schema_of(DeviceSettingsData), "ntp", EDGE_DS, Fallback("inherit")),
        (
            schema_of(EdgeDirectSiteData),
            "use_custom_source_ip",
            PROFILE_DS,
            Fallback("value", value=False),
        ),
        (schema_of(InterfaceL2), "mtu", PROFILE_DS, Fallback("value", value=1500)),
        (_sla_owner(), "sla", EDGE_QOS, Fallback("absent")),
        (QOS_RULE, "name", PROFILE_QOS, Fallback("none")),
        (
            schema_of(EdgeDirectSiteData),
            "inner_cidr_ip",
            PROFILE_DS,
            Fallback("none"),
        ),
    ],
    ids=["inherit", "reset", "default", "absent", "required", "reset_without_value"],
)
def test_fallback_order_on_each_kind_of_field(
    obj: Object, attr: str, scope: Scope, expected: Fallback
) -> None:
    named = obj.field(attr)
    assert fallback(obj, named, Path((FieldStep(named.wire),)), scope) == expected


@pytest.mark.parametrize(
    "document",
    [
        {"QOS": {"_form": "complete"}},
        {"_form": "complete", "QOS": {"_form": "complete"}},
    ],
    ids=["module_only", "doubled"],
)
def test_form_inside_a_module_of_a_configuration_is_refused(
    document: dict[str, Json],
) -> None:
    with pytest.raises(DocumentError) as raised:
        configuration_documents(document)
    assert (raised.value.rule, raised.value.path) == (
        "directive",
        Path((FieldStep("QOS"), FieldStep("_form"))),
    )
