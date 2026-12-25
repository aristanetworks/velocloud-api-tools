"""A list value in a patch is paired with the list item by item.

A value item that pairs with a current item (by alt key, by key, or by position)
is a change of it, so a field the item leaves out keeps its value, and an
item given back as read is no change. A value item with no partner is an add,
and a current item with no partner is deleted. The result is in the value's
order.
"""

import copy
import uuid
from typing import Annotated, Any, Literal

import pytest
from pydantic import MISSING, Field
from pyvelo.client.models.configuration.device_settings.root import DeviceSettingsData
from pyvelo.client.models.configuration.device_settings.segment import (
    NsdEdgeRoute,
    NsdVcgRoute,
    SegmentBgp,
)
from pyvelo.client.models.configuration.qos.rule import QosRule
from pyvelo.client.schemas.configuration import (
    DeviceSettingsConfigurationModule,
    QosConfigurationModule,
    WanConfigurationModule,
)
from pyvelo.core import (
    ByPresence,
    Default,
    Edge,
    Inheritable,
    KeyField,
    Layered,
    Profile,
    VcoModel,
    bind_layers,
)
from pyvelo.core.errors import UnboundError
from pyvelo.core.field_kind import L
from pyvelo.testing import make_module_json

I1 = "11111111-1111-4111-8111-111111111111"
I2 = "22222222-2222-4222-8222-222222222222"
K0 = "33333333-3333-4333-8333-333333333333"


def _is_v4(value: object) -> bool:
    return isinstance(value, uuid.UUID) and value.version == 4


# --- QoS rules: a keyed list with an alt key --------------------------------


def guest_rules(module: QosConfigurationModule[Profile]) -> list[QosRule]:
    return module.data.segments[1].rules


def rules_patch(value: list[dict[str, Any]]) -> dict[str, object]:
    return {"segments": {"Guest": {"rules": value}}}


def low(rule: dict[str, Any]) -> dict[str, Any]:
    rule = copy.deepcopy(rule)
    rule["action"]["qos"]["tx_scheduler"]["priority"] = "low"
    return rule


# --- BGP filters and neighbors: an alt key the library makes ------------------

GLOBAL_SEGMENT = {
    "segmentId": 0,
    "name": "Global Segment",
    "type": "REGULAR",
    "segmentLogicalId": "00000000-0000-4000-8000-000000000000",
}
FILTER_RULE = {
    "match": {"exactMatch": False, "type": "PREFIX", "value": "10.0.0.0/8"},
    "action": {"type": "PERMIT", "values": []},
}


def bgp_module(**bgp: object) -> DeviceSettingsConfigurationModule:
    raw = {
        "lan": {"networks": [], "interfaces": []},
        "segments": [
            {
                "segment": GLOBAL_SEGMENT,
                "bgp": {"enabled": True, "ASN": "65000", **bgp},
            }
        ],
    }
    return DeviceSettingsConfigurationModule.model_validate(
        make_module_json("deviceSettings", copy.deepcopy(raw), module_id=1)
    )


def bgp_config(mod: DeviceSettingsConfigurationModule) -> SegmentBgp:
    bgp = mod.data.segments[0].bgp
    assert bgp is not MISSING
    return bgp


def bgp_patch(**bgp: object) -> dict[str, object]:
    return {"segments": {"Global Segment": {"bgp": bgp}}}


def test_an_item_left_out_is_deleted_and_a_new_one_is_added() -> None:
    mod = bgp_module(
        filters=[
            {"name": "f1", "id": I1, "rules": [FILTER_RULE]},
            {"name": "f2", "id": I2, "rules": [FILTER_RULE]},
        ]
    )
    f1, f2 = bgp_config(mod).filters
    value = [
        f.model_dump(mode="json", by_alias=False, exclude_unset=True) for f in (f2,)
    ]
    value[0]["rules"][0]["action"]["type_"] = "DENY"
    value.append({"name": "f3", "rules": []})

    _ = mod.data.merge_patch(bgp_patch(filters=value))

    filters = bgp_config(mod).filters
    assert [f.name for f in filters] == ["f2", "f3"]
    assert filters[0] is f2
    assert f2.id_ == uuid.UUID(I2)
    assert f2.rules[0].action.type_ == "DENY"
    assert not f2.is_added
    assert _is_v4(filters[1].id_)
    assert filters[1].is_added
    assert f1 not in filters


def test_an_alt_key_in_another_text_form_pairs_with_the_item_that_holds_it() -> None:
    lettered = "abcdefab-2222-4222-8222-222222222222"
    mod = bgp_module(filters=[{"name": "f1", "id": lettered, "rules": [FILTER_RULE]}])
    (held,) = bgp_config(mod).filters

    patch = bgp_patch(filters=[{"name": "renamed", "id": lettered.upper()}])
    _ = mod.data.merge_patch(patch)

    (after,) = bgp_config(mod).filters
    assert after is held
    assert not after.is_added
    assert after.name == "renamed"
    assert after.id_ == uuid.UUID(lettered)
    assert len(after.rules) == 1


# --- a WAN link's classes of service: a positional list ------------------------

LINK = {
    "type": "WIRED",
    "name": "l1",
    "logicalId": "x",
    "internalId": "11111111-1111-4111-8111-111111111111",
}


def test_a_positional_list_pairs_by_position() -> None:
    classes = [
        {"id": K0, "dscpTags": ["AF11"]},
        {"dscpTags": ["AF12"]},
    ]
    link = {**LINK, "classesOfService": {"classesOfService": classes}}
    mod = WanConfigurationModule.model_validate(
        make_module_json("WAN", {"links": [copy.deepcopy(link)]})
    )
    links = mod.data.links
    assert links is not MISSING
    c0, c1 = links[0].classes_of_service.classes_of_service
    value = [
        c.model_dump(mode="json", by_alias=False, exclude_unset=True) for c in (c0, c1)
    ]
    value[0]["policing"] = True
    value.append({"dscp_tags": ["AF13"]})

    _ = mod.data.merge_patch(
        {"links": {"#0": {"classes_of_service": {"classes_of_service": value}}}}
    )

    after = links[0].classes_of_service.classes_of_service
    assert after[0] is c0
    assert after[1] is c1
    assert c0.id == uuid.UUID(K0)
    assert c0.policing
    assert c1.id is MISSING
    assert _is_v4(after[2].id)


# --- lists of several model types ---------------------------------------------


class _A(VcoModel):
    kind: Literal["a"] = "a"
    x: int = 0


class _B(VcoModel):
    kind: Literal["b"] = "b"
    y: int = 0


class _Mixed(VcoModel):
    things: list[Annotated[_A | _B, Field(discriminator="kind")]] = Field(
        default_factory=list
    )


def test_a_positional_item_of_another_type_changes_the_kind_of_its_partner() -> None:
    holder = _Mixed.model_validate({"things": [{"kind": "a", "x": 1}, {"kind": "a"}]})
    first, second = holder.things

    _ = holder.merge_patch({"things": [{"x": 5}, {"kind": "b", "y": 2}]})

    after = holder.things
    assert after[0] is first
    assert isinstance(first, _A)
    assert first.x == 5
    assert isinstance(after[1], _B)
    assert after[1].y == 2
    assert not after[1].is_added
    assert second not in after


NSD_ROUTE: dict[str, Any] = {
    "cidrIp": "10.5.0.0",
    "cidrPrefix": 24,
    "netMask": "255.255.255.0",
    "destination": "10.5.0.0",
    "nsdLogicalId": str(uuid.UUID(int=5)),
}


def unions() -> DeviceSettingsData:
    data = {
        "lan": {"networks": [], "interfaces": []},
        "routedInterfaces": [{"name": "GE3"}, {"name": "SFP1"}],
        "segments": [
            {
                "segment": {"segmentId": 0, "name": "Global Segment"},
                "routes": {
                    "static": [],
                    "nsd": [
                        {**NSD_ROUTE, "name": "by-edge"},
                        {
                            **NSD_ROUTE,
                            "name": "by-gateway",
                            "nsdType": "dataCenter",
                            "nextHop": ["10.0.0.1"],
                        },
                    ],
                },
            }
        ],
    }
    return DeviceSettingsData.model_validate(data).for_edge()


def test_an_nsd_route_of_another_type_changes_the_kind_of_its_partner() -> None:
    data = unions()
    routes = data.segments[0].routes
    assert routes is not MISSING
    by_edge, by_gateway = routes.nsd
    edge_dump = by_edge.model_dump(mode="json", by_alias=False, exclude_unset=True)
    value = [
        {**edge_dump, "cost": 9},
        {**edge_dump, "name": "now-by-edge", "metric": 7},
    ]

    _ = data.merge_patch({"segments": {"Global Segment": {"routes": {"nsd": value}}}})

    after = routes.nsd
    assert after[0] is by_edge
    assert by_edge.cost == 9
    assert isinstance(after[1], NsdEdgeRoute)
    assert (after[1].name, after[1].metric) == ("now-by-edge", 7)
    assert not after[1].is_added
    assert after[1].nsd_logical_id == by_gateway.nsd_logical_id
    assert by_gateway not in after
    assert isinstance(by_gateway, NsdVcgRoute)


def test_a_routed_interface_of_another_type_changes_the_kind_of_its_key() -> None:
    data = unions()
    assert data.routed_interfaces is not None
    ge3, sfp1 = data.routed_interfaces
    assert type(sfp1).__name__ == "RoutedInterfaceSfpStandard"
    gpon = {
        "name": "SFP1",
        "sfp_type": "gpon",
        "gpon_settings": {
            "subscriber_location_id": "x",
            "subscriber_location_mode": "ASCII",
        },
    }

    _ = data.merge_patch({"routed_interfaces": [{"name": "GE3"}, gpon]})

    after = data.routed_interfaces
    assert after is not None
    assert after[0] is ge3
    assert type(after[1]).__name__ == "RoutedInterfaceSfpGpon"
    assert after[1].name == "SFP1"
    assert not after[1].is_added
    assert sfp1 not in after


# --- an inherited list ----------------------------------------------------------


class _Item(VcoModel):
    name: str
    value: int = 0
    note: str = ""


class _Listed(Layered[L]):
    items: Annotated[
        Inheritable[list[_Item]],
        ByPresence(),
        KeyField("name"),
        Default(factory=list),
    ] = Field(default=...)


def test_an_inherited_list_value_starts_from_the_profile_list() -> None:
    edge = _Listed[Edge].model_validate({})
    profile = _Listed[Profile].model_validate(
        {"items": [{"name": "a", "value": 2, "note": "kept"}, {"name": "b"}]}
    )
    bind_layers(edge, profile)

    _ = edge.merge_patch({"items": [{"name": "b"}, {"name": "a", "value": 5}]})

    assert edge.items.is_local
    assert edge.model_dump(mode="json", by_alias=True)["items"] == [
        {"name": "b", "value": 0, "note": ""},
        {"name": "a", "value": 5, "note": "kept"},
    ]
    assert [i.value for i in profile.items] == [2, 0]
    stored = edge.items.stored
    assert isinstance(stored, list)
    assert not any(i.is_added for i in stored)


def test_a_list_value_on_an_unbound_edge_list_is_new_and_local() -> None:
    # The edge does not know its profile, so nothing is there to pair with.
    edge = _Listed[Edge].model_validate({})
    _ = edge.merge_patch({"items": [{"name": "z", "value": 1}]})
    assert edge.items.is_local
    stored = edge.items.stored
    assert isinstance(stored, list)
    assert [(i.name, i.value, i.is_added) for i in stored] == [("z", 1, True)]
    with pytest.raises(UnboundError):
        _ = _Listed[Edge].model_validate({}).merge_patch({"items": {"a": {}}})


# --- a fixed list ----------------------------------------------------------------
