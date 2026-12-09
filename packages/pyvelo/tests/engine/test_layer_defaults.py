from typing import TYPE_CHECKING, Final, cast

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.client.models.configuration.device_settings.root import Ntp
from pyvelo.engine.annotations import LayerFlag
from pyvelo.engine.document import (
    Context,
    plan_edits,
    read_document,
    target,
)
from pyvelo.engine.json import ABSENT, Json
from pyvelo.engine.layers import with_defaults
from pyvelo.engine.normalize import default_of
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.schema import Object, schema_of
from pyvelo.engine.stated import stated

from .test_ds_rules import _ds, _seg  # pyright: ignore[reportPrivateUsage]
from .test_names import LOOKUP
from .test_object_defaults import RADIO
from .test_three_way import _three_way, _unheld_and_unnamed  # pyright: ignore[reportPrivateUsage]

if TYPE_CHECKING:
    from .strategies import ThreeWayCase

EDGE_HA: Final[Json] = {
    "enabled": False,
    "interface": "GE1",
    "vmacoverride": False,
    "wanmacoverride": False,
    "haGracefulSwitchover": False,
    "haFailoverCount": 7.0,
    "preEmptSwitchover": False,
}


def test_a_profile_edge_local_object_sends_only_what_is_stated() -> None:
    sub = {"subinterfaceId": 1, "segmentId": -1, "subinterfaceType": "SECONDARY_IP"}
    routed = {"name": "SFP2", "segmentId": -1, "subinterfaces": [sub]}
    stored = _ds(
        _seg(0),
        models={"edge6X0": {"lan": {"interfaces": []}, "routedInterfaces": [routed]}},
    )
    held = {**sub, "dhcpServer": {"baseDhcpAddr": 5}}
    routes = cast("Json", {"routedInterfaces": {"SFP2": {"subinterfaces": [held]}}})
    after: Json = {"models": {"edge6X0": routes}}
    ctx = Context(Scope("profile", "deviceSettings"), names=LOOKUP)
    case: ThreeWayCase = (schema_of(DeviceSettingsData), ctx, {}, after, stored, False)
    left, _ = _unheld_and_unnamed(case, _three_way(case).payload)
    assert left == []


_SUB: Final = {"subinterfaceId": 1, "segmentId": -1, "subinterfaceType": "SECONDARY_IP"}
_V6: Final = {"v6Detail": {"addressing": {"type": "STATIC"}}}


@pytest.mark.parametrize(
    ("held", "stated_v6"),
    [
        ({}, _V6),
        ({"subinterfaces": [_SUB]}, {"subinterfaces": [{**_SUB, **_V6}]}),
    ],
    ids=["routed interface", "subinterface"],
)
def test_a_profile_document_adding_ipv6_details_sends_only_what_it_states(
    held: Json, stated_v6: Json
) -> None:
    root, scope = schema_of(DeviceSettingsData), Scope("profile", "deviceSettings")
    routed = cast(
        "Json", {"name": "GE4", "segmentId": -1, **cast("dict[str, Json]", held)}
    )
    stored = _ds(
        _seg(0),
        models={"edge6X0": {"lan": {"interfaces": []}, "routedInterfaces": [routed]}},
    )
    v6 = {"GE4": stated_v6}
    doc = cast("Json", {"models": {"edge6X0": {"routedInterfaces": v6}}})
    reading = read_document(root, doc, stored, ctx=Context(scope))
    edits = plan_edits(root, stored, reading, scope)
    assert stated(root, doc, stored, scope).unheld(edits) == []


def test_a_built_ha_takes_its_layers_default() -> None:
    root = schema_of(DeviceSettingsData)
    ha = root.field("ha")
    assert isinstance(ha.node, Object)
    profile, edge = Scope("profile", "deviceSettings"), Scope("edge", "deviceSettings")
    assert default_of(ha, profile) == {}
    assert default_of(ha, edge) == EDGE_HA
    assert with_defaults(ha.node, {}, profile) is None
    assert with_defaults(ha.node, {}, edge) == EDGE_HA
    built = target(root, {"ha": {"enabled": True}}, {}, ctx=Context(edge))
    assert built == {"ha": {**cast("dict[str, Json]", EDGE_HA), "enabled": True}}


def test_an_edge_ha_change_sends_only_what_is_stated() -> None:
    root, scope = schema_of(DeviceSettingsData), Scope("edge", "deviceSettings")
    stored: Json = {"ha": EDGE_HA}
    doc: Json = {"ha": {"enabled": True}}
    reading = read_document(root, doc, stored, ctx=Context(scope))
    edits = plan_edits(root, stored, reading, scope)
    assert [e.path for e in edits] == [Path((FieldStep("ha"), FieldStep("enabled")))]
    assert stated(root, doc, stored, scope).unheld(edits) == []


@pytest.mark.parametrize("layer", ["edge", "profile", None])
def test_a_flag_field_takes_no_default_on_any_layer(layer: Layer | None) -> None:
    flag = schema_of(Ntp).field("override")
    assert flag.annotation(LayerFlag) is not None
    assert default_of(flag, Scope(layer, "deviceSettings")) is ABSENT


_LOCAL_SFP: Final = {
    "name": "SFP1",
    "override": True,
    "segmentId": 0,
    "addressing": {"type": "PPPOE", "netmask": "b51"},
    "wanOverlay": "USER_DEFINED",
}


@pytest.mark.parametrize(
    "fragment",
    [{}, {"v6Detail": {"trusted": True, "advertise": False}}],
    ids=["no v6Detail", "v6Detail fragment"],
)
def test_an_edge_local_routed_interface_gets_no_dhcp_section_it_does_not_hold(
    fragment: Json,
) -> None:
    root, scope = schema_of(DeviceSettingsData), Scope("edge", "deviceSettings")
    stored = _ds(_seg(0), routedInterfaces=[_LOCAL_SFP])
    item = {**_LOCAL_SFP, **cast("dict[str, Json]", fragment)}
    doc = cast("Json", {"routedInterfaces": [item]})
    reading = read_document(root, doc, stored, ctx=Context(scope))
    edits = plan_edits(root, stored, reading, scope)
    assert stated(root, doc, stored, scope).unheld(edits) == []
    assert all("dhcpServer" not in repr(e) for e in edits)


def test_inheritable_root_documents_default_or_keep_stated_values() -> None:
    root = schema_of(DeviceSettingsData)
    profile, edge = Scope("profile", "deviceSettings"), Scope("edge", "deviceSettings")
    assert default_of(root.field("ntp"), edge) is ABSENT
    assert default_of(root.field("ntp"), profile) == {
        "override": True,
        "enabled": False,
        "servers": [],
    }
    assert default_of(root.field("models"), profile) == {}
    assert default_of(root.field("radio_settings"), edge) is ABSENT
    assert default_of(root.field("radio_settings"), profile) == RADIO
    assert target(
        root, {"ntp": {"enabled": True}}, {}, ctx=Context(edge, profile={})
    ) == {
        "ntp": {"override": True, "enabled": True, "servers": []},
        "ntpServer": {
            "override": True,
            "enabled": False,
            "authentication": "NONE",
            "keys": [],
        },
    }
    assert target(
        root,
        {"radioSettings": {"country": "CA"}},
        {"radioSettings": {"country": "US"}},
        ctx=Context(edge),
    ) == {"radioSettings": {"country": "CA"}}
