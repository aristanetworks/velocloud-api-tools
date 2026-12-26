"""The models of hub lists and backhaul entries, and the identities they name."""

import dataclasses
import json

import segment_helpers
from hub_helpers import (
    CLUSTER,
    HUB_A,
    HUB_B,
    backhaul_entry,
    backhaul_rule,
    ds_with_vpn,
)
from pyvelo.client.models.configuration.device_settings.lan import LanNetwork
from pyvelo.client.models.configuration.device_settings.root import (
    LoopbackInterface,
)
from pyvelo.client.models.configuration.device_settings.routed_interface import (
    RoutedInterfaceBase,
)
from pyvelo.client.models.configuration.device_settings.segment import (
    DeviceSegment,
    EdgeToEdgeDetail,
    EdgeToEdgeHub,
    SegmentVpn,
    VpnHub,
)
from pyvelo.client.models.configuration.qos.rule import BackhaulEdge, RouteConfig
from pyvelo.core import (
    HubIdentity,
    HubLogicalId,
    HubName,
    SegmentIdentity,
    get_resolvable,
)
from pyvelo.core.fields import KeySpec, get_key_spec

GLOBAL = segment_helpers.GLOBAL


def test_the_hub_lists_are_keyed_by_logical_id() -> None:
    for model, name in (
        (EdgeToEdgeHub, "vpn_hubs"),
        (EdgeToEdgeDetail, "vpn_hubs"),
        (SegmentVpn, "backhaul_edges"),
    ):
        assert get_key_spec(model.model_fields[name]) == KeySpec(("logical_id",))
    assert get_key_spec(RouteConfig.model_fields["backhaul_edges"]) == KeySpec(
        ("edge_logical_id",), "logical_id"
    )


def test_a_hub_list_and_a_backhaul_entry_round_trip() -> None:
    entry = ds_with_vpn(
        GLOBAL, hubs=(HUB_A,), bridges=(HUB_B,), backhaul=(CLUSTER,), edge_to_edge=True
    )
    segment = DeviceSegment.model_validate(entry)
    vpn = segment.vpn.model_dump(by_alias=True, mode="json")
    wire = entry["vpn"]
    assert vpn["edgeToEdgeHub"]["vpnHubs"] == wire["edgeToEdgeHub"]["vpnHubs"]
    assert vpn["edgeToEdgeDetail"]["vpnHubs"] == wire["edgeToEdgeDetail"]["vpnHubs"]
    assert vpn["backHaulEdges"] == wire["backHaulEdges"]

    rule_entry = backhaul_entry(HUB_A, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
    rule = backhaul_rule("Box", rule_entry)
    action = rule["action"]["edge2EdgeRouteAction"]
    route = RouteConfig.model_validate(action["routeCfg"])
    dumped = route.model_dump(by_alias=True, mode="json", exclude_unset=True)
    assert dumped["backhaulEdges"] == [rule_entry]
    assert json.loads(route.model_dump_json(by_alias=True))["backhaulEdges"] == [
        rule_entry
    ]


def test_a_backhaul_entry_without_edge_id_dumps_without_it() -> None:
    entry = backhaul_entry(HUB_A, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
    del entry["edgeId"]
    parsed = BackhaulEdge.model_validate(entry)
    assert parsed.model_dump(by_alias=True, mode="json") == entry


def test_a_backhaul_entry_without_edge_logical_id_round_trips_unchanged() -> None:
    entry = backhaul_entry(HUB_A, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
    del entry["edgeLogicalId"]
    del entry["edgeId"]
    del entry["name"]
    parsed = BackhaulEdge.model_validate(entry)
    assert parsed.model_dump(by_alias=True, mode="json") == entry


def test_a_segment_id_is_a_segment_in_each_kind_of_interface() -> None:
    for model in (RoutedInterfaceBase, LanNetwork, LoopbackInterface):
        resolvable = get_resolvable(model.model_fields["segment_id"])
        assert resolvable is not None
        assert (resolvable.identity_type, resolvable.attribute) == (
            SegmentIdentity,
            "segment_id",
        )


def test_resolvable_attrs_exist() -> None:
    # The Resolvable checks run at class creation: importing the models above did not
    # raise.
    for model, name, attribute in (
        (VpnHub, "type_", "type_"),
        (VpnHub, "logical_id", "logical_id"),
        (BackhaulEdge, "type_", "type_"),
        (BackhaulEdge, "edge_logical_id", "logical_id"),
        (BackhaulEdge, "edge_id", "edge_id"),
    ):
        resolvable = get_resolvable(model.model_fields[name])
        assert resolvable is not None
        assert (resolvable.identity_type, resolvable.attribute) == (
            HubIdentity,
            attribute,
        )
    assert get_resolvable(BackhaulEdge.model_fields["logical_id"]) is None
    assert [f.name for f in dataclasses.fields(HubIdentity)] == [
        "name",
        "kind",
        "type_",
        "logical_id",
        "edge_id",
        "edge_logical_id",
        "cluster_id",
        "cluster_logical_id",
    ]
    assert HubName.identity_type is HubIdentity
    assert HubLogicalId.identity_type is HubIdentity
