from typing import Final

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.client.models.configuration.device_settings.segment import (
    DeviceSegment,
    EdgeDirectSite,
    SegmentEdgeDirectProviderConfig,
)
from pyvelo.engine.document import Context, DocumentError, read_document
from pyvelo.engine.export import named
from pyvelo.engine.json import Json, is_dict
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import schema_of
from pyvelo.engine.secrets import MASK

SCHEMA = schema_of(EdgeDirectSite)
UNSCOPED = Scope()
SITE_ID: Final = "11111111-1111-4111-8111-111111111111"
LINK_ID: Final = "22222222-2222-4222-8222-222222222222"
IN_FILTER: Final = "33333333-3333-4333-8333-333333333333"
OUT_FILTER: Final = "44444444-4444-4444-8444-444444444444"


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
        "segment": {"segment_id": 0, "name": "Global", "type_": "REGULAR"},
        "edge_direct": {},
    }


def test_missing_all_public_wan_links_defaults_to_true() -> None:
    assert SegmentEdgeDirectProviderConfig.model_validate({}).use_all_public_wan_links
    assert not SegmentEdgeDirectProviderConfig.model_validate(
        {"useAllPublicWanLinks": False}
    ).use_all_public_wan_links
