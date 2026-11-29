"""A change of kind keeps what the two kinds share.

An item of a union of models (a routed interface, an NSD route) or a field
typed as one (the DSL settings of an SFP port, the config of a CSS) that a
change makes another member of the union becomes that member with the fields
the two kinds share as it held them: the fields their nearest common base
class declares. The fields only the old kind has are dropped, and so are the
stored keys no model declares; the fields only the new kind has take what
the change gives, or their defaults. The item keeps its key and its place,
and is no add.
"""

import copy
import uuid
from typing import Annotated, Any, Literal

import pytest
from pydantic import MISSING, Field
from pyvelo.client.models.configuration.device_settings.lan import LanWiredInterface
from pyvelo.client.models.configuration.device_settings.routed_interface import (
    AdslSettings,
    RoutedInterfaceSfpDsl,
    RoutedInterfaceSfpGpon,
    RoutedInterfaceSfpStandard,
    VdslSettings,
)
from pyvelo.client.models.configuration.device_settings.segment import (
    CssConfigGenericIpsec,
    CssConfigZscalerIpsec,
    NsdEdgeRoute,
    NsdVcgRoute,
    SegmentCss,
)
from pyvelo.client.module_write import plan_module
from pyvelo.client.schemas.configuration import DeviceSettingsConfigurationModule
from pyvelo.core import HIDDEN, Alias, ConfigContext, NewItemId, PatchError, VcoModel
from pyvelo.core.kinds import changed_kind, common_base, shared_fields
from pyvelo.testing import make_module_json

from .test_list_value_reconcile import NSD_ROUTE
from .test_module_write import desc

EDGE = ConfigContext.EDGE

GPON_SETTINGS: dict[str, Any] = {
    "subscriberLocationId": "x",
    "subscriberLocationMode": "ASCII",
}
SFP1_GPON: dict[str, Any] = {
    "name": "SFP1",
    "sfpType": "gpon",
    "gponSettings": GPON_SETTINGS,
    "addressing": {
        "type": "STATIC",
        "cidrIp": "10.0.0.2",
        "cidrPrefix": 24,
        "gateway": "10.0.0.1",
        "netmask": "255.255.255.0",
    },
    "ospf": {"enabled": True, "area": [1], "cost": 7},
    "trusted": True,
    "override": True,
    "futureKey": 7,
}


def ds_raw(sfp1: dict[str, Any]) -> dict[str, Any]:
    return {
        "lan": {"networks": [], "interfaces": []},
        "segments": [{"segment": desc(0, "Global Segment")}],
        "routedInterfaces": [{"name": "GE3"}, copy.deepcopy(sfp1), {"name": "SFP2"}],
    }


def edge_ds(sfp1: dict[str, Any]) -> DeviceSettingsConfigurationModule:
    module = DeviceSettingsConfigurationModule.model_validate(
        make_module_json("deviceSettings", ds_raw(sfp1))
    )
    _ = module.data.for_edge()
    return module


def interfaces(module: DeviceSettingsConfigurationModule) -> list[Any]:
    held = module.data.routed_interfaces
    assert held is not None
    return list(held)


def assert_now_standard(
    module: DeviceSettingsConfigurationModule, before: list[Any]
) -> None:
    after = interfaces(module)
    assert [i.name for i in after] == ["GE3", "SFP1", "SFP2"]
    assert after[0] is before[0]
    assert after[2] is before[2]
    sfp1, gpon = after[1], before[1]
    assert type(sfp1) is RoutedInterfaceSfpStandard
    assert not sfp1.is_added
    shared = shared_fields(RoutedInterfaceSfpGpon, RoutedInterfaceSfpStandard)
    assert {"addressing", "ospf", "trusted", "name"} <= set(shared)
    for name in shared:
        assert getattr(sfp1, name) == getattr(gpon, name), name
    assert sfp1.sfp_type == "standard"
    assert "gpon_settings" not in type(sfp1).model_fields
    assert sfp1.model_extra in (None, {})

    plan = plan_module(module, level=EDGE)
    assert plan.operation == "update"
    expected = copy.deepcopy(SFP1_GPON)
    del expected["gponSettings"], expected["futureKey"]
    expected["sfpType"] = "standard"
    assert plan.data["routedInterfaces"][1] == expected
    assert plan.data["routedInterfaces"][0] == {"name": "GE3"}
    assert plan.data["routedInterfaces"][2] == {"name": "SFP2"}


def test_gpon_to_standard_sfp_keeps_the_shared_fields() -> None:
    module = edge_ds(SFP1_GPON)
    before = interfaces(module)
    assert type(before[1]) is RoutedInterfaceSfpGpon

    _ = module.data.merge_patch(
        {"routed_interfaces": {"SFP1": {"sfp_type": "standard"}}}
    )

    assert_now_standard(module, before)


def test_the_same_change_as_a_list_value() -> None:
    module = edge_ds(SFP1_GPON)
    before = interfaces(module)
    value: list[dict[str, Any]] = module.data.model_dump(mode="json")[
        "routedInterfaces"
    ]
    assert value[1]["gponSettings"] == GPON_SETTINGS
    value[1]["sfpType"] = "standard"

    _ = module.data.merge_patch({"routed_interfaces": value})

    assert_now_standard(module, before)


def test_a_field_only_the_old_kind_has_given_another_value_is_refused() -> None:
    # Given back as held it goes with the old kind; given another value it is
    # an edit the new kind cannot hold, and would be lost with the old kind.
    module = edge_ds(SFP1_GPON)
    other = {**GPON_SETTINGS, "subscriberLocationId": "y"}

    with pytest.raises(PatchError) as raised:
        _ = module.data.merge_patch(
            {
                "routed_interfaces": {
                    "SFP1": {"sfp_type": "standard", "gpon_settings": other}
                }
            }
        )
    assert str(raised.value.path) == "routed_interfaces[SFP1].gpon_settings"
    assert raised.value.message == (
        "this change makes routed_interfaces[SFP1] a RoutedInterfaceSfpStandard "
        "(sfp_type 'standard'), and gpon_settings is a field of "
        "RoutedInterfaceSfpGpon, the kind it leaves: the field goes with that "
        "kind, and the value given with it. Leave gpon_settings out, or give it "
        "as the item holds it"
    )


def test_a_secret_only_the_old_kind_has_given_as_the_mask_goes_with_it() -> None:
    # A named dump shows a secret as the mask: given back with the kind
    # changed, it is the secret as held, and goes with the old kind.
    raw = {
        "lan": {
            "networks": [],
            "interfaces": [
                {"name": "WLAN1", "type": "wireless", "ssid": "s", "passphrase": "pw"}
            ],
        },
        "segments": [{"segment": desc(0, "Global Segment")}],
        "routedInterfaces": [],
    }
    module = DeviceSettingsConfigurationModule.model_validate(
        make_module_json("deviceSettings", raw)
    )
    _ = module.data.for_edge()
    lan = module.data.lan
    assert lan is not None
    body = lan.interfaces[0].model_dump(mode="json", by_alias=False)
    assert body["passphrase"] == "pw"
    body.update(name="LAN2", type_="wired", passphrase=HIDDEN)

    _ = module.data.merge_patch({"lan": {"interfaces": {"WLAN1": body}}})

    wired = lan.interfaces[0]
    assert type(wired) is LanWiredInterface
    assert wired.name == "LAN2"
    assert "passphrase" not in type(wired).model_fields
    assert wired.model_extra in (None, {})
    assert (
        "passphrase" not in plan_module(module, level=EDGE).data["lan"]["interfaces"][0]
    )


def test_a_field_of_neither_kind_is_refused() -> None:
    module = edge_ds(SFP1_GPON)

    with pytest.raises(PatchError, match="has no field 'colour'"):
        _ = module.data.merge_patch(
            {"routed_interfaces": {"SFP1": {"sfp_type": "standard", "colour": "red"}}}
        )


def test_standard_to_gpon_takes_the_required_settings_from_the_change() -> None:
    standard = {
        k: v for k, v in SFP1_GPON.items() if k not in ("sfpType", "gponSettings")
    }
    module = edge_ds(standard)
    before = interfaces(module)
    assert type(before[1]) is RoutedInterfaceSfpStandard

    _ = module.data.merge_patch(
        {
            "routed_interfaces": {
                "SFP1": {
                    "sfp_type": "gpon",
                    "gpon_settings": {
                        "subscriber_location_id": "x",
                        "subscriber_location_mode": "ASCII",
                    },
                    "trusted": False,
                }
            }
        }
    )

    sfp1 = interfaces(module)[1]
    assert type(sfp1) is RoutedInterfaceSfpGpon
    assert sfp1.gpon_settings.subscriber_location_id == "x"
    assert sfp1.addressing == before[1].addressing
    assert sfp1.trusted is False
    assert not sfp1.is_added


MISSING_SETTINGS: dict[str, Any] = {"subscriber_location_mode": "ASCII"}


STANDARD: dict[str, Any] = {
    k: v for k, v in SFP1_GPON.items() if k not in ("sfpType", "gponSettings")
}


def refusal(module: DeviceSettingsConfigurationModule, change: object) -> PatchError:
    before = interfaces(module)
    with pytest.raises(PatchError) as raised:
        _ = module.data.merge_patch({"routed_interfaces": change})
    assert interfaces(module) == before
    return raised.value


def made(new: str, by: str, old: str, item: str = "SFP1") -> str:
    """The part of a refusal that says the change makes the item another kind."""
    keys = " and ".join(part.split(" ")[0] for part in by.split(", "))
    return (
        f"this change makes routed_interfaces[{item}] a {new} ({by}), so what it "
        f"holds must be what a {new} takes. Give that, or leave out {keys} to "
        f"keep it a {old}"
    )


def test_a_new_kind_with_a_required_field_the_change_lacks_is_refused() -> None:
    error = refusal(
        edge_ds(STANDARD),
        {"SFP1": {"sfp_type": "gpon", "gpon_settings": MISSING_SETTINGS}},
    )

    assert str(error.path) == "routed_interfaces[SFP1]"
    assert error.message == (
        "invalid value: gpon_settings.subscriber_location_id: Field required; "
        + made(
            "RoutedInterfaceSfpGpon", "sfp_type 'gpon'", "RoutedInterfaceSfpStandard"
        )
    )


def test_a_new_kind_whose_required_field_the_change_leaves_out_is_refused() -> None:
    error = refusal(edge_ds(STANDARD), {"SFP1": {"sfp_type": "gpon"}})

    assert str(error.path) == "routed_interfaces[SFP1]"
    assert error.message.startswith("invalid value: gpon_settings: Field required; ")
    assert error.message.endswith(
        made("RoutedInterfaceSfpGpon", "sfp_type 'gpon'", "RoutedInterfaceSfpStandard")
    )


@pytest.mark.parametrize(
    ("raw", "change", "new", "old"),
    [
        (
            STANDARD,
            {
                "sfp_type": "gpon",
                "trusted": "zz",
                "gpon_settings": {
                    "subscriber_location_id": "x",
                    "subscriber_location_mode": "ASCII",
                },
            },
            ("RoutedInterfaceSfpGpon", "sfp_type 'gpon'"),
            "RoutedInterfaceSfpStandard",
        ),
        (
            SFP1_GPON,
            {"sfp_type": "standard", "trusted": "zz"},
            ("RoutedInterfaceSfpStandard", "sfp_type 'standard'"),
            "RoutedInterfaceSfpGpon",
        ),
    ],
)
def test_a_bad_value_in_a_change_of_kind_is_refused_as_the_new_kind(
    raw: dict[str, Any], change: dict[str, Any], new: tuple[str, str], old: str
) -> None:
    error = refusal(edge_ds(raw), {"SFP1": change})

    assert str(error.path) == "routed_interfaces[SFP1].trusted"
    assert error.message.startswith("invalid value: ")
    assert "valid boolean" in error.message
    assert error.message.endswith(made(*new, old))


def test_a_rename_to_a_kind_whose_criteria_the_item_does_not_meet_is_refused() -> None:
    error = refusal(edge_ds(STANDARD), {"GE3": {"name": "SFP5", "sfp_type": "gpon"}})

    assert str(error.path) == "routed_interfaces[GE3]"
    assert error.message.startswith("invalid value: gpon_settings: Field required; ")
    assert error.message.endswith(
        made(
            "RoutedInterfaceSfpGpon",
            "name 'SFP5', sfp_type 'gpon'",
            "RoutedInterfaceGe",
            item="GE3",
        )
    )


def test_a_rename_to_a_lag_keeps_a_field_both_kinds_declare() -> None:
    # A GE port and a LAG each declare evdsl_modem_attached: the value held
    # is one a LAG takes, so the LAG keeps it.
    module = edge_ds(STANDARD)
    _ = module.data.merge_patch(
        {"routed_interfaces": {"GE3": {"evdsl_modem_attached": True}}}
    )

    _ = module.data.merge_patch({"routed_interfaces": {"GE3": {"name": "LAG7"}}})

    lag = interfaces(module)[0]
    assert type(lag).__name__ == "RoutedInterfaceLag"
    assert lag.evdsl_modem_attached is True


# --- NSD routes: an undeclared list ----------------------------------------------


def nsd_routes() -> tuple[DeviceSettingsConfigurationModule, list[Any]]:
    raw = {
        "lan": {"networks": [], "interfaces": []},
        "segments": [
            {
                "segment": desc(0, "Global Segment"),
                "routes": {
                    "static": [],
                    "nsd": [
                        {
                            **NSD_ROUTE,
                            "name": "by-edge",
                            "cost": 3,
                            "advertise": True,
                            "metric": 9,
                            "gateway": "PRIMARY",
                        }
                    ],
                },
            }
        ],
    }
    module = DeviceSettingsConfigurationModule.model_validate(
        make_module_json("deviceSettings", raw)
    )
    _ = module.data.for_edge()
    routes = module.data.segments[0].routes
    assert routes is not MISSING
    return module, routes.nsd


def test_an_nsd_route_changing_kind_keeps_its_shared_fields() -> None:
    module, nsd = nsd_routes()
    (by_edge,) = list(nsd)
    assert type(by_edge) is NsdEdgeRoute

    _ = module.data.merge_patch(
        {
            "segments": {
                "Global Segment": {
                    "routes": {
                        "nsd": [{"nsd_type": "dataCenter", "next_hop": ["10.0.0.9"]}]
                    }
                }
            }
        }
    )

    (route,) = list(nsd)
    assert type(route) is NsdVcgRoute
    assert not route.is_added
    shared = shared_fields(NsdEdgeRoute, NsdVcgRoute)
    assert {"name", "cost", "advertise", "cidr_ip", "nsd_logical_id"} <= set(shared)
    for name in shared:
        assert getattr(route, name) == getattr(by_edge, name), name
    assert route.next_hop == ["10.0.0.9"]


def test_fields_only_the_old_kind_has_are_dropped() -> None:
    module, nsd = nsd_routes()

    _ = module.data.merge_patch(
        {
            "segments": {
                "Global Segment": {
                    "routes": {
                        "nsd": [{"nsd_type": "dataCenter", "next_hop": ["10.0.0.9"]}]
                    }
                }
            }
        }
    )

    (route,) = list(nsd)
    for name in ("metric", "gateway", "tunnel_protocol"):
        assert name not in type(route).model_fields
    plan = plan_module(module, level=EDGE)
    (written,) = plan.data["segments"][0]["routes"]["nsd"]
    assert "metric" not in written
    assert "tunnelProtocol" not in written
    assert "gateway" not in written
    assert written["nsdType"] == "dataCenter"
    assert written["cost"] == 3


def test_fields_only_the_new_kind_has_take_the_body_or_their_defaults() -> None:
    module, nsd = nsd_routes()

    _ = module.data.merge_patch(
        {
            "segments": {
                "Global Segment": {
                    "routes": {
                        "nsd": [{"nsd_type": "dataCenter", "next_hop": ["10.0.0.9"]}]
                    }
                }
            }
        }
    )

    (route,) = list(nsd)
    assert isinstance(route, NsdVcgRoute)
    assert route.next_hop == ["10.0.0.9"]
    assert "next_hop" in route.model_fields_set
    assert route.gateway_logical_id is None
    assert route.gateway_name is MISSING
    assert "gateway_logical_id" not in route.model_fields_set
    assert "gateway_name" not in route.model_fields_set


# --- a field typed as a union of models -------------------------------------------


def dsl_sfp() -> DeviceSettingsConfigurationModule:
    return edge_ds(
        {
            "name": "SFP1",
            "sfpType": "dsl",
            "trusted": True,
            "dslSettings": {
                "mode": "adsl2",
                "properties": {
                    "pvc": "1",
                    "vpi": "8",
                    "vci": "35",
                    "vlan": "0",
                    "vlanidtx": "0",
                    "vlanidrx": "0",
                    "vlanoptx": "0",
                    "vlanoprx": "0",
                },
            },
        }
    )


def test_a_union_field_changing_kind_keeps_its_shared_fields() -> None:
    # The two DSL kinds share no base but VcoModel: the change keeps the port
    # and gives the new kind what it requires.
    module = dsl_sfp()
    before = interfaces(module)
    port = before[1]
    assert type(port) is RoutedInterfaceSfpDsl
    assert type(port.dsl_settings) is AdslSettings
    assert shared_fields(AdslSettings, VdslSettings) == ()

    _ = module.data.merge_patch(
        {
            "routed_interfaces": {
                "SFP1": {
                    "dsl_settings": {"mode": "vdsl2", "properties": {"profile": "17a"}}
                }
            }
        }
    )

    after = interfaces(module)
    assert after[1] is port
    assert type(port.dsl_settings) is VdslSettings
    assert port.dsl_settings.properties.profile == "17a"
    plan = plan_module(module, level=EDGE)
    assert plan.data["routedInterfaces"][1]["dslSettings"] == {
        "mode": "vdsl2",
        "properties": {"profile": "17a"},
    }


def dsl_sfp_with_a_future_key() -> DeviceSettingsConfigurationModule:
    module = dsl_sfp()
    raw = ds_raw(
        {
            "name": "SFP1",
            "sfpType": "dsl",
            "trusted": True,
            "dslSettings": {
                **module.data.model_dump(mode="json")["routedInterfaces"][1][
                    "dslSettings"
                ],
                "futureDsl": 1,
            },
        }
    )
    module = DeviceSettingsConfigurationModule.model_validate(
        make_module_json("deviceSettings", raw)
    )
    _ = module.data.for_edge()
    return module


def test_a_union_field_changing_kind_drops_the_keys_no_model_declares() -> None:
    module = dsl_sfp_with_a_future_key()

    _ = module.data.merge_patch(
        {
            "routed_interfaces": {
                "SFP1": {
                    "dsl_settings": {"mode": "vdsl2", "properties": {"profile": "17a"}}
                }
            }
        }
    )

    plan = plan_module(module, level=EDGE)
    assert plan.data["routedInterfaces"][1]["dslSettings"] == {
        "mode": "vdsl2",
        "properties": {"profile": "17a"},
    }


def test_a_union_field_edit_that_keeps_its_kind_keeps_the_undeclared_keys() -> None:
    module = dsl_sfp_with_a_future_key()

    _ = module.data.merge_patch(
        {"routed_interfaces": {"SFP1": {"dsl_settings": {"properties": {"pvc": "2"}}}}}
    )

    written = plan_module(module, level=EDGE).data["routedInterfaces"][1]
    assert written["dslSettings"]["futureDsl"] == 1
    assert written["dslSettings"]["mode"] == "adsl2"
    assert written["dslSettings"]["properties"]["pvc"] == "2"


def test_a_css_config_changing_kind_keeps_its_shared_fields() -> None:
    css = SegmentCss.model_validate(
        {
            "config": {
                "redirect": "web",
                "authenticationAlgorithm": "SHA_256",
                "encryptionAlgorithm": "AES_128_CBC",
                "tunnelingProtocol": "IPSEC",
                "IKEPROP": {"protocolVersion": 2},
            }
        }
    ).for_edge()
    zscaler = css.config
    assert type(zscaler) is CssConfigZscalerIpsec

    _ = css.merge_patch({"config": {"ipsec_proposal": {"life_time_seconds": 3600}}})

    generic = css.config
    assert type(generic) is CssConfigGenericIpsec
    shared = shared_fields(CssConfigZscalerIpsec, CssConfigGenericIpsec)
    assert {"redirect", "encryption_algorithm", "tunneling_protocol"} <= set(shared)
    for name in shared:
        assert getattr(generic, name) == getattr(zscaler, name), name
    assert generic.ipsec_proposal.life_time_seconds == 3600
    # Both kinds declare it, with other values: the one held is one the new
    # kind takes, so it is kept. The IKE proposals are models of their own.
    assert generic.authentication_algorithm == "SHA_256"
    assert type(generic.ike_proposal) is not type(zscaler.ike_proposal)


# --- local models -------------------------------------------------------------------


class _Kind(VcoModel):
    id_: Annotated[uuid.UUID | MISSING, Alias("id"), NewItemId()] = MISSING
    name: str = ""


class _KindA(_Kind):
    kind: Literal["a"] = "a"
    a: int = 0
    own_id: Annotated[uuid.UUID | MISSING, NewItemId()] = MISSING


class _KindB(_Kind):
    kind: Literal["b"] = "b"
    b: int = 0
    own_id: Annotated[uuid.UUID | MISSING, NewItemId()] = MISSING


class _Kinds(VcoModel):
    things: list[Annotated[_KindA | _KindB, Field(discriminator="kind")]] = Field(
        default_factory=list
    )


ID = "44444444-4444-4444-8444-444444444444"
OWN = "55555555-5555-4555-8555-555555555555"


def test_a_change_of_kind_keeps_the_item_id() -> None:
    # No union of the modules has a base that declares an item ID.
    read = _KindA.model_validate({"id": ID, "name": "n", "a": 3, "ownId": OWN})

    changed = changed_kind(read, _KindB)

    assert type(changed) is _KindB
    assert changed.id_ == uuid.UUID(ID)
    assert changed.name == "n"
    assert changed.own_id is MISSING
    assert changed.model_fields_set == {"id_", "name"}
    assert not changed.is_added

    unread = changed_kind(_KindA.model_validate({"name": "m"}), _KindB)
    assert unread.id_ is MISSING
    assert unread.own_id is MISSING


def test_changed_kind_takes_the_config_context_and_drops_extra_keys() -> None:
    class _Open(VcoModel, extra="allow"):
        name: str = ""

    class _OpenA(_Open):
        a: int = 0

    class _OpenB(_Open):
        b: int = 0

    read = _OpenA.model_validate({"name": "n", "futureKey": 1}).for_edge()
    assert read.model_extra == {"futureKey": 1}

    changed = changed_kind(read, _OpenB)

    assert changed.model_extra == {}
    assert changed.config_context is EDGE


def test_a_change_of_kind_is_a_change_when_the_shared_fields_are_equal() -> None:
    holder = _Kinds.model_validate({"things": [{"kind": "a", "id": ID, "name": "n"}]})
    (first,) = holder.things

    _ = holder.merge_patch({"things": [{"kind": "b"}]})

    (now,) = holder.things
    assert type(now) is _KindB
    assert now.id_ == first.id_
    assert now.name == "n"
    assert "things" in holder.model_fields_set
    assert holder.model_dump(mode="json")["things"] == [
        {"id": ID, "name": "n", "kind": "b", "b": 0}
    ]


class _Sized(VcoModel):
    name: str = ""


class _SizedA(_Sized):
    size: Literal["s", "m"] = "s"
    weight: int = 1


class _SizedB(_Sized):
    size: Literal["m", "l"] = "l"
    weight: Literal[1, 2] = 2


def test_a_field_both_kinds_declare_keeps_a_held_value_the_new_kind_takes() -> None:
    changed = changed_kind(_SizedA.model_validate({"size": "m", "weight": 1}), _SizedB)

    assert (changed.size, changed.weight) == ("m", 1)
    assert changed.model_fields_set == {"size", "weight"}


def test_a_field_both_kinds_declare_takes_its_default_for_a_value_it_refuses() -> None:
    changed = changed_kind(_SizedA.model_validate({"size": "s", "weight": 5}), _SizedB)

    assert (changed.size, changed.weight) == ("l", 2)
    assert changed.model_fields_set == set()


# --- the helpers ----------------------------------------------------------------------


class _Base(VcoModel):
    x: int = 0
    y: Annotated[int, Alias("why")] = 0


class _Left(_Base):
    left: int = 0


class _Right(_Base):
    y: Annotated[int, Alias("other")] = 0
    right: int = 0


class _Child(_Left):
    child: int = 0


class _Other(VcoModel):
    x: int = 0


def test_kinds_helpers() -> None:
    assert common_base(_Left, _Right) is _Base
    assert common_base(_Right, _Left) is _Base
    assert common_base(_Left, _Child) is _Left
    assert common_base(_Child, _Left) is _Left
    assert common_base(_Left, _Other) is VcoModel
    assert common_base(_Left, _Left) is _Left

    assert shared_fields(_Left, _Right) == ("x",)
    assert shared_fields(_Left, _Child) == ("x", "y", "left")
    assert shared_fields(_Child, _Left) == ("x", "y", "left")
    assert shared_fields(_Left, _Other) == ()
