import copy
from typing import Any, Final, cast

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.client.models.configuration.device_settings.segment import (
    DeviceSegment,
    EdgeDirectSite,
    SegmentEdgeDirectProviderConfig,
)
from pyvelo.engine.annotations import DEAD_FIELD
from pyvelo.engine.contracts import plan_row
from pyvelo.engine.diff import Edit
from pyvelo.engine.document import Context, DocumentError, read_document
from pyvelo.engine.export import named
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import ABSENT, Json, is_dict
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import schema_of
from pyvelo.engine.secrets import MASK
from pyvelo.engine.validate import violations
from ui_bases import ui_profile, ui_segment_entry

SCHEMA = schema_of(EdgeDirectSite)
UNSCOPED = Scope()
SITE_ID: Final = "11111111-1111-4111-8111-111111111111"
LINK_ID: Final = "22222222-2222-4222-8222-222222222222"
IN_FILTER: Final = "33333333-3333-4333-8333-333333333333"
OUT_FILTER: Final = "44444444-4444-4444-8444-444444444444"
GLOBAL_SEGMENT: Final = {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}


def test_ipsec_site_round_trips_with_ike_auth_and_keepalive() -> None:
    stored: Json = {
        "logicalId": SITE_ID,
        "data": {
            "enabled": True,
            "linkInternalLogicalId": LINK_ID,
            "maxTunnelsPerIkeIdentity": 2,
            "primaryTunnel": {
                "nvsPublicIp": "203.0.113.10",
                "localLinkIp": "192.0.2.1",
                "peerLinkIp": "192.0.2.2",
                "keepalive": {
                    "destinationIp": "192.0.2.2",
                    "sourceIp": "192.0.2.1",
                    "intervalSeconds": 5,
                    "payloadSize": 0,
                },
                "ikeAuth": {
                    "authenticationMethod": "PSK",
                    "ikeId": "example.net",
                    "ikeIdType": "FQDN",
                    "peerIkeId": "",
                    "peerIkeIdType": "",
                    "psk": "{ENCRYPTED}site-psk",
                    "pskType": "alpha",
                    "__comment__": "IKE settings",
                },
                "__comment__": "Primary tunnel",
                "bgpNeighbor": {
                    "neighborIp": "192.0.2.2",
                    "neighborAS": "64512",
                    "localIP": "192.0.2.1",
                },
            },
        },
    }
    parsed = EdgeDirectSite.model_validate(stored)
    assert parsed.model_dump(mode="json", exclude_unset=True) == stored

    doc = named(SCHEMA, stored, UNSCOPED)
    assert is_dict(doc)
    data = doc["data"]
    assert is_dict(data)
    tunnel = data["primary_tunnel"]
    assert is_dict(tunnel)
    auth = tunnel["ike_auth"]
    assert is_dict(auth)
    assert auth["psk"] == MASK
    assert auth["authentication_method"] == "PSK"
    assert auth["comment"] == "IKE settings"
    assert tunnel["comment"] == "Primary tunnel"
    assert tunnel["bgp_neighbor"] == {
        "neighbor_ip": "192.0.2.2",
        "neighbor_as": "64512",
        "local_ip": "192.0.2.1",
    }
    assert read_document(SCHEMA, doc, stored).value == stored


def test_gre_site_round_trips_with_a_list_of_bgp_neighbors() -> None:
    stored: Json = {
        "logicalId": SITE_ID,
        "data": {
            "linkInternalLogicalId": LINK_ID,
            "interfaceLogicalName": "GE3",
            "useCustomSourceIp": True,
            "customSourceIp": "198.51.100.15",
            "innerCidrIp": "192.0.2.0",
            "innerCidrPrefix": 30,
            "primaryTunnel": {
                "nvsPublicIp": "203.0.113.1",
                "innerSrcIp": "192.0.2.1",
                "innerSrcIpMask": "255.255.255.252",
                "innerDestIp": "192.0.2.2",
                "innerDestIpMask": "255.255.255.252",
                "connectPeerName": "primary",
                "bgpNeighbor": [
                    {
                        "id": SITE_ID,
                        "localIP": "192.0.2.1",
                        "neighborIp": "192.0.2.2",
                        "neighborAS": 64512,
                        "maxHop": "3",
                        "uplink": True,
                        "allowAS": True,
                        "defaultRoute": True,
                        "enableBfd": True,
                        "enableMd5": True,
                        "md5Password": "{ENCRYPTED}bgp-password",
                        "neighborTag": "UPLINK",
                        "keepalive": "10",
                        "holdtime": "30",
                        "connect": "120",
                        "inboundFilter": {"ids": [IN_FILTER]},
                        "outboundFilter": {"ids": [OUT_FILTER]},
                        "defaultRouteFilterIds": ["sameAsOutbound"],
                    },
                    {"neighborIp": "192.0.2.3", "neighborAS": None},
                ],
            },
        },
    }
    parsed = EdgeDirectSite.model_validate(stored)
    assert parsed.model_dump(mode="json", exclude_unset=True) == stored

    doc = named(SCHEMA, stored, UNSCOPED)
    assert is_dict(doc)
    data = doc["data"]
    assert is_dict(data)
    tunnel = data["primary_tunnel"]
    assert is_dict(tunnel)
    neighbors = tunnel["bgp_neighbor"]
    assert isinstance(neighbors, list)
    assert is_dict(neighbor := neighbors[0])
    assert neighbor["md5_password"] == MASK
    assert neighbor["neighbor_as"] == 64512
    assert neighbor["inbound_filter"] == {"ids": [IN_FILTER]}
    assert neighbors[1] == {"neighbor_ip": "192.0.2.3", "neighbor_as": None}
    assert read_document(SCHEMA, doc, stored).value == stored


def test_a_document_cannot_state_an_unmodeled_site_data_key() -> None:
    provider = "33333333-3333-4333-8333-333333333333"
    stored: Json = {
        "segments": [
            {
                "segment": {"segmentId": 0, "name": "Global", "type": "REGULAR"},
                "edgeDirect": {
                    "enabled": True,
                    "override": True,
                    "providers": [{"logicalId": provider, "config": {"enabled": True}}],
                },
            }
        ]
    }
    edit: Json = {
        "segments": {
            "Global": {
                "edge_direct": {
                    "providers": {
                        provider: {
                            "sites": [
                                {
                                    "data": {
                                        "link_internal_logical_id": LINK_ID,
                                        "unsupportedValue": True,
                                    },
                                }
                            ],
                        },
                    },
                },
            },
        },
    }
    with pytest.raises(DocumentError) as raised:
        _ = read_document(
            schema_of(DeviceSettingsData),
            edit,
            stored,
            ctx=Context(Scope("edge", "deviceSettings")),
        )
    assert raised.value.rule == "unknown_key"
    assert raised.value.path == Path(
        (
            FieldStep("segments"),
            ItemStep("Global"),
            FieldStep("edgeDirect"),
            FieldStep("providers"),
            ItemStep(provider),
            FieldStep("sites"),
            AtStep(0),
            FieldStep("data"),
            FieldStep("unsupportedValue"),
        ),
    )


def test_generated_route_maps_and_versions_are_omitted_from_the_document() -> None:
    stored: Json = {
        "segment": {"segmentId": 0, "name": "Global", "type": "REGULAR"},
        "routeMapsVersion": "100",
        "edgeDirect": {"routeMaps": [], "routeMapsVersion": "200"},
    }
    parsed = DeviceSegment.model_validate(stored)
    assert parsed.model_dump(mode="json", exclude_unset=True) == stored
    assert named(schema_of(DeviceSegment), stored, UNSCOPED) == {
        "_form": "complete",
        "segment": {"name": "Global"},
        "edge_direct": {},
    }


def test_missing_all_public_wan_links_defaults_to_true() -> None:
    assert SegmentEdgeDirectProviderConfig.model_validate({}).use_all_public_wan_links
    assert not SegmentEdgeDirectProviderConfig.model_validate(
        {"useAllPublicWanLinks": False}
    ).use_all_public_wan_links


BASE_VQM: Final[Json] = {
    "enabled": False,
    "protocol": "RFC6035",
    "collectors": [{"address": "", "port": 4739}],
}
PROFILE_DS: Final = Context(scope=Scope("profile", "deviceSettings"))


def _stored_profile() -> dict[str, Any]:
    entries = ui_profile()["deviceSettings"]["segments"]
    stored = {"segments": [{"segment": e["segment"], "vqm": e["vqm"]} for e in entries]}
    assert all(entry["vqm"] == BASE_VQM for entry in stored["segments"])
    return stored


def _without_vqm(stored: dict[str, Any]) -> dict[str, Any]:
    document = copy.deepcopy(stored)
    for entry in document["segments"]:
        del entry["vqm"]
    return document


def _touches_vqm(edit: Edit) -> bool:
    return FieldStep("vqm") in edit.path.steps


def test_stored_vqm_is_kept_as_read() -> None:
    stored = _stored_profile()
    planned = plan_row("deviceSettings", stored, _without_vqm(stored), PROFILE_DS)
    assert is_dict(planned.payload)
    segments = cast("list[dict[str, Json]]", planned.payload["segments"])
    assert [entry["vqm"] for entry in segments] == [BASE_VQM] * len(segments)
    assert not any(_touches_vqm(edit) for edit in planned.edits)


def test_export_does_not_show_vqm() -> None:
    entry = ui_segment_entry("deviceSettings", GLOBAL_SEGMENT)
    assert entry["vqm"] == BASE_VQM
    exported = named(schema_of(DeviceSegment), entry, Scope("profile"))
    assert is_dict(exported)
    assert "vqm" not in exported


def test_a_restated_unchanged_vqm_is_accepted() -> None:
    stored = _stored_profile()
    planned = plan_row("deviceSettings", stored, copy.deepcopy(stored), PROFILE_DS)
    assert not planned.edits
    assert not refusals(planned.findings)
    assert planned.payload == stored


@pytest.mark.parametrize(
    ("stored_vqm", "stated"),
    [
        (BASE_VQM, {**cast("dict[str, Json]", BASE_VQM), "enabled": True}),
        (None, BASE_VQM),
    ],
    ids=["changed", "added"],
)
def test_a_changed_or_added_vqm_is_refused(stored_vqm: Json, stated: Json) -> None:
    stored = _stored_profile()
    if stored_vqm is None:
        stored = _without_vqm(stored)
    document = copy.deepcopy(stored)
    document["segments"][0]["vqm"] = stated
    with pytest.raises(DocumentError) as raised:
        plan_row("deviceSettings", stored, document, PROFILE_DS)
    assert raised.value.rule == "dead_field"
    assert raised.value.path.steps[-1] == FieldStep("vqm")
    assert raised.value.data["why"] == DEAD_FIELD


DEAD_SEGMENT_KEYS: Final = (
    "vqm",
    "ntp",
    "snmp",
    "analyticsSettings",
    "multiSourceQos",
    "authOverride",
)


DEAD_ROOT_KEYS: Final = (
    "tacacs",
    "analyticsSettings",
    "analyticsSettingsOverride",
    "clientConnector",
    "clientConnectorOverride",
    "softwareUpdate",
    "wan",
)


def _dead_base(key: str, *, root: bool) -> dict[str, Any]:
    settings = ui_profile()["deviceSettings"]
    if root:
        return {key: settings[key]}
    entries = [
        {"segment": entry["segment"], key: entry[key]}
        for entry in settings["segments"]
        if key in entry
    ]
    assert entries
    return {"segments": entries}


def _holders(document: dict[str, Any], *, root: bool) -> list[dict[str, Any]]:
    return [document] if root else document["segments"]


@pytest.mark.parametrize(
    ("key", "root"),
    [(key, False) for key in DEAD_SEGMENT_KEYS]
    + [(key, True) for key in DEAD_ROOT_KEYS],
)
def test_a_dead_key_is_kept_unexported_restatable_and_unchangeable(
    key: str, *, root: bool
) -> None:
    stored = _dead_base(key, root=root)
    held = _holders(stored, root=root)
    without = copy.deepcopy(stored)
    for holder in _holders(without, root=root):
        del holder[key]
    planned = plan_row("deviceSettings", stored, without, PROFILE_DS)
    assert is_dict(planned.payload)
    assert planned.payload == stored
    assert not any(FieldStep(key) in edit.path.steps for edit in planned.edits)

    restated = plan_row("deviceSettings", stored, copy.deepcopy(stored), PROFILE_DS)
    assert not restated.edits
    assert restated.payload == stored

    for holder in held:
        exported = named(
            schema_of(DeviceSettingsData if root else DeviceSegment),
            holder,
            Scope("profile"),
        )
        assert is_dict(exported)
        assert key not in exported

    changed = copy.deepcopy(stored)
    first = _holders(changed, root=root)[0]
    first[key] = (
        not first[key] if isinstance(first[key], bool) else {**first[key], "x": 1}
    )
    added = copy.deepcopy(stored)
    for refused_document, base in ((changed, stored), (added, without)):
        with pytest.raises(DocumentError) as raised:
            plan_row("deviceSettings", base, refused_document, PROFILE_DS)
        assert raised.value.rule == "dead_field"
        assert raised.value.path.steps[-1] == FieldStep(key)
        assert raised.value.data["why"] == DEAD_FIELD


DEVICE_SETTINGS = schema_of(DeviceSettingsData)
EDGE = Scope("edge", "deviceSettings")
GLOBAL: Json = {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}


def _edge_direct(primary: Json, **held: Json) -> Json:
    site: Json = {
        "logicalId": SITE_ID,
        "data": {
            "linkInternalLogicalId": LINK_ID,
            "interfaceLogicalName": "GE3",
            "innerCidrIp": "192.0.2.0",
            "innerCidrPrefix": 30,
            "primaryTunnel": primary,
        },
    }
    provider: Json = {
        "config": {},
        "logicalId": "55555555-5555-4555-8555-555555555555",
        "sites": [site],
    }
    edge_direct: Json = {"enabled": True, "override": True, "providers": [provider]}
    return {"segments": [{"segment": GLOBAL, "edgeDirect": edge_direct, **held}]}


NEIGHBOUR: Json = {"bgpNeighbor": [{"neighborIp": "192.0.2.2"}]}


def test_an_edge_direct_bgp_neighbour_needs_the_edge_to_override_segment_bgp() -> None:
    data = _edge_direct(NEIGHBOUR)
    (found,) = violations(DEVICE_SETTINGS, data, EDGE, stored=ABSENT)
    assert found.rule == "edge_direct_bgp_needs_segment_bgp"
    assert "must override segment BGP first" in str(found.data["why"])


def test_an_edge_direct_bgp_neighbour_on_an_edge_overriding_segment_bgp_is_kept() -> (
    None
):
    data = _edge_direct(NEIGHBOUR, bgp={"enabled": False, "ASN": "65000"})
    assert violations(DEVICE_SETTINGS, data, EDGE, stored=ABSENT) == ()


def test_an_edge_direct_site_with_no_bgp_neighbour_needs_no_segment_bgp() -> None:
    data = _edge_direct({})
    assert violations(DEVICE_SETTINGS, data, EDGE, stored=ABSENT) == ()


def test_a_profile_edge_direct_bgp_neighbour_needs_no_override() -> None:
    data = _edge_direct(NEIGHBOUR)
    profile = Scope("profile", "deviceSettings")
    assert violations(DEVICE_SETTINGS, data, profile, stored=ABSENT) == ()
