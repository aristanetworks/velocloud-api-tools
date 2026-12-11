from __future__ import annotations

import uuid
from typing import TYPE_CHECKING, Final, Literal

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.client.models.configuration.device_settings.root import EdgeHaSettings
from pyvelo.client.models.configuration.device_settings.segment import (
    CssGreSite,
    CssIpsecSite,
    SegmentCss,
)
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.contracts import ModuleStep
from pyvelo.engine.document import read_document
from pyvelo.engine.effective import effective
from pyvelo.engine.export import named
from pyvelo.engine.facts import Facts, SegmentFact, ServiceFact
from pyvelo.engine.findings import refusals
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.records import Context, DocumentError
from pyvelo.engine.schema import schema_of
from segment_helpers import GLOBAL, descriptor

from .document_support import profile_for

if TYPE_CHECKING:
    from pyvelo.engine.json import Json
    from pyvelo.engine.schedule import Plan

DS: Final = schema_of(DeviceSettingsData)
MODULE: Final = "deviceSettings"
EDGE: Final = Scope("edge", MODULE)
SITE_ID: Final = "22222222-2222-4222-8222-222222222222"
LINK_ID: Final = "33333333-3333-4333-8333-333333333333"
PROVIDER: Final = "44444444-4444-4444-8444-444444444444"
REF: Final = "deviceSettings:css:provider"
FACTS: Final = Facts(
    segments={GLOBAL[0]: SegmentFact(GLOBAL[3], GLOBAL[1], GLOBAL[2])},
    services={PROVIDER: ServiceFact(710, "cloudSecurityService")},
)


def _plan(
    layer: Literal["edge", "profile"],
    stored: Json,
    document: Json,
    *,
    profile: Json = None,
) -> Plan:
    return plan_configuration(
        layer,
        100,
        {MODULE: Unit(MODULE, 10, 5, stored, {})},
        {MODULE: document},
        FACTS,
        Context(route_services=FACTS),
        profile={MODULE: profile} if profile is not None else None,
    )


def _payload(plan: Plan) -> Json:
    assert not refusals(plan.findings)
    ((step,),) = plan.rounds
    assert isinstance(step, ModuleStep)
    return step.data


def test_ha_node_serial_numbers_are_readable_but_omitted_from_exports() -> None:
    ha: Json = {"nodes": [{"instanceId": 1, "serialNumber": "synthetic-serial"}]}
    model = EdgeHaSettings.model_validate(ha)
    assert model.model_dump(by_alias=True, exclude_unset=True) == ha
    assert named(DS, {"ha": ha}, EDGE, profile=profile_for(EDGE)) == {
        "_form": "complete",
        "ha": {"nodes": [{"instance_id": 1}]},
    }


def test_a_stated_ha_node_serial_number_is_refused() -> None:
    stored: Json = {
        "ha": {"nodes": [{"instanceId": 1, "serialNumber": "synthetic-serial"}]}
    }
    document: Json = {"ha": {"nodes": [{"instance_id": 1, "serial_number": "another"}]}}
    with pytest.raises(DocumentError) as raised:
        _ = read_document(DS, document, stored, ctx=Context(EDGE))
    assert raised.value.rule == "server_owned"
    assert raised.value.path.steps[-1] == FieldStep("serialNumber")


@pytest.mark.parametrize("address", ["", "bad-address", "2001:db8::1", "192.0.2.1/32"])
def test_an_explicit_invalid_edge_management_address_is_refused(
    address: str,
) -> None:
    stored: Json = {"lan": {"management": {"cidrIp": "192.0.2.1", "cidrPrefix": 32}}}
    found = _plan("edge", stored, {"lan": {"management": {"cidr_ip": address}}})
    assert found.rounds == ()
    (refused,) = refusals(found.findings)
    assert refused.path == Path((FieldStep("lan"), FieldStep("management")))
    assert "IPv4" in str(refused.data["why"])


def test_a_null_edge_management_address_is_refused() -> None:
    stored: Json = {"lan": {"management": {"cidrIp": "192.0.2.1", "cidrPrefix": 32}}}
    found = _plan("edge", stored, {"lan": {"management": {"cidr_ip": None}}})
    assert found.rounds == ()
    (refused,) = refusals(found.findings)
    assert refused.path == Path(
        (FieldStep("lan"), FieldStep("management"), FieldStep("cidrIp"))
    )


def test_an_explicitly_restated_invalid_edge_management_address_is_refused() -> None:
    stored: Json = {"lan": {"management": {"cidrIp": "bad-address", "cidrPrefix": 32}}}
    document: Json = {
        "lan": {"management": {"cidr_ip": "bad-address"}},
        "ntp": {"enabled": True},
    }
    found = _plan("edge", stored, document, profile={})
    assert found.rounds == ()
    (refused,) = refusals(found.findings)
    assert "IPv4" in str(refused.data["why"])


@pytest.mark.parametrize(
    "stored_lan",
    [
        {},
        {"management": {"cidrPrefix": 32}},
        {"management": {"cidrPrefix": 32, "cidrIp": "bad-address"}},
    ],
)
def test_a_prefix_only_management_edit_requires_a_stored_ipv4(stored_lan: Json) -> None:
    profile: Json = {"lan": {"management": {"cidrIp": "192.0.2.1", "cidrPrefix": 32}}}
    stored: Json = {"lan": stored_lan}
    document: Json = {"lan": {"management": {"cidr_prefix": 24}}}
    found = _plan("edge", stored, document, profile=profile)
    assert found.rounds == ()
    (refused,) = refusals(found.findings)
    assert refused.path == Path((FieldStep("lan"), FieldStep("management")))
    assert "IPv4" in str(refused.data["why"])


@pytest.mark.parametrize("address_key", ["cidrIp", "cidr_ip"])
def test_a_prefix_only_management_edit_keeps_the_valid_edge_ipv4(
    address_key: str,
) -> None:
    profile: Json = {"lan": {"management": {"cidrIp": "192.0.2.1", "cidrPrefix": 32}}}
    stored: Json = {"lan": {"management": {address_key: "192.0.2.7", "cidrPrefix": 32}}}
    document: Json = {"lan": {"management": {"cidr_prefix": 24}}}
    after = _payload(_plan("edge", stored, document, profile=profile))
    assert effective(DS, after, profile, None).value == {
        "lan": {"management": {address_key: "192.0.2.7", "cidrPrefix": 24}}
    }


def test_a_valid_edge_management_address_replaces_inherited_management() -> None:
    profile: Json = {"lan": {"management": {"cidrIp": "192.0.2.1", "cidrPrefix": 32}}}
    before: Json = {"lan": {}}
    document: Json = {
        "lan": {"management": {"cidr_ip": "192.0.2.7", "cidr_prefix": 32}}
    }
    after = _payload(_plan("edge", before, document, profile=profile))
    assert effective(DS, after, profile, None).value == {
        "lan": {"management": {"cidrIp": "192.0.2.7", "cidrPrefix": 32}}
    }


@pytest.mark.parametrize("legacy", [{}, {"management": {"cidrIp": "bad-address"}}])
def test_an_unrelated_edge_edit_keeps_inherited_management(legacy: Json) -> None:
    management: Json = {"cidrIp": "192.0.2.1", "cidrPrefix": 32}
    profile: Json = {"lan": {"management": management}}
    before = {"lan": legacy}
    document: Json = {"ntp": {"enabled": True}}
    after = _payload(_plan("edge", before, document, profile=profile))
    assert isinstance(after, dict)
    assert after["lan"] == legacy
    running = effective(DS, after, profile, None).value
    assert isinstance(running, dict)
    assert running["lan"] == {"management": management}


def _with_css(css: Json) -> dict[str, Json]:
    return {"segments": [{"segment": descriptor(GLOBAL), "css": css}]}


def _css_edit(css: Json) -> Json:
    return {"segments": {GLOBAL[1]: {"css": css}}}


def _gre_addressing() -> dict[str, Json]:
    return {
        "internalRouterIp": "192.0.2.1",
        "internalRouterMask": "255.255.255.252",
        "internalZenIp": "192.0.2.2",
        "internalZenMask": "255.255.255.252",
    }


@pytest.mark.parametrize("layer", ["profile", "edge"])
@pytest.mark.parametrize("protocol", ["GRE", "IPSEC"])
def test_css_sites_keep_their_wire_variant_and_accept_an_edit(
    layer: Literal["edge", "profile"], protocol: str
) -> None:
    change: dict[str, Json]
    data: dict[str, Json]
    edited: dict[str, Json]
    if protocol == "GRE":
        data = {
            "linkInternalLogicalId": LINK_ID,
            "primaryAddressing": _gre_addressing(),
            "secondaryAddressing": _gre_addressing(),
            "customSourceIp": "",
        }
        change = {"custom_source_ip": "192.0.2.7"}
        edited = {**data, "customSourceIp": "192.0.2.7"}
        variant = CssGreSite
    else:
        data = {"ikeId": "before.example"}
        change = {"ike_id": "after.example"}
        edited = {"ikeId": "after.example"}
        variant = CssIpsecSite
    site: Json = {"logicalId": SITE_ID, "data": data}
    css: dict[str, Json] = {
        "enabled": False,
        "config": {"tunnelingProtocol": protocol},
        "sites": [site],
    }
    model = SegmentCss.model_validate(css)
    assert isinstance(model.sites[0], variant)
    assert model.sites[0].logical_id == uuid.UUID(SITE_ID)
    assert model.model_dump(mode="json", by_alias=True, exclude_unset=True) == css

    stored = _with_css({**css, "override": True} if layer == "edge" else css)
    untouched = _payload(_plan(layer, stored, {"ntp": {"enabled": True}}, profile={}))
    assert isinstance(untouched, dict)
    assert untouched["segments"] == stored["segments"]

    document = _css_edit({"sites": {SITE_ID: {"data": change}}})
    sent = _payload(_plan(layer, stored, document))
    expected: dict[str, Json] = {
        **css,
        "sites": [{"logicalId": SITE_ID, "data": edited}],
    }
    if layer == "edge":
        expected["override"] = True
    assert sent == _with_css(expected)
    assert _plan(layer, sent, document).rounds == ()


@pytest.mark.parametrize("layer", ["profile", "edge"])
@pytest.mark.parametrize(
    "provider",
    [
        {},
        {"provider": {"logicalId": "", "ref": REF}},
        {"provider": {"logicalId": "", "logical_id": PROVIDER, "ref": REF}},
    ],
)
def test_enabling_css_without_a_provider_is_refused(
    layer: Literal["edge", "profile"], provider: dict[str, Json]
) -> None:
    stored = _with_css({"enabled": False, **provider})
    found = _plan(layer, stored, _css_edit({"enabled": True}))
    assert found.rounds == ()
    (refused,) = refusals(found.findings)
    assert refused.path == Path(
        (
            FieldStep("segments"),
            ItemStep(GLOBAL[1]),
            FieldStep("css"),
            FieldStep("enabled"),
        )
    )
    assert "provider" in str(refused.data["why"])


def test_enabling_css_accepts_the_stored_provider_alias() -> None:
    provider: Json = {"logical_id": PROVIDER, "ref": REF}
    stored = _with_css({"enabled": False, "provider": provider})
    document = _css_edit({"enabled": True})
    assert _payload(_plan("profile", stored, document)) == _with_css(
        {"enabled": True, "provider": provider}
    )


def test_enabling_css_with_a_provider_emits_its_row() -> None:
    stored = _with_css({"enabled": False, "provider": {"logicalId": "", "ref": REF}})
    document = _css_edit({"enabled": True, "provider": {"logical_id": PROVIDER}})
    found = _plan("profile", stored, document)
    assert not refusals(found.findings)
    ((step,),) = found.rounds
    assert isinstance(step, ModuleStep)
    assert step.data == _with_css(
        {"enabled": True, "provider": {"logicalId": PROVIDER, "ref": REF}}
    )
    assert isinstance(step.refs, dict)
    assert step.refs[REF] == [
        {
            "enterpriseObjectId": 710,
            "segmentObjectId": GLOBAL[3],
            "configurationId": 100,
            "moduleId": 10,
            "ref": REF,
        }
    ]
