from typing import Final, cast

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.engine.checks import COPY_NOT_OVERRIDING, ROUTER_ADVERTISEMENT_UNDER_STATIC
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.contracts import plan_row
from pyvelo.engine.document import (
    Context,
    DocumentError,
    plan_edits,
    read_document,
    target,
)
from pyvelo.engine.export import named
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json, copy_json, is_dict, is_list
from pyvelo.engine.places import Scope
from pyvelo.engine.repairs import stored_repairs
from pyvelo.engine.schema import schema_of
from pyvelo.engine.validate import violations

from .document_support import profile_for

DS: Final = schema_of(DeviceSettingsData)
PROFILE: Final = Scope("profile", "deviceSettings")
EDGE: Final = Scope("edge", "deviceSettings")
VISIBILITY: Final[Json] = {"mode": "MAC", "override": False}
RADIO: Final[Json] = {
    "country": "auto",
    "radios": [
        {
            "radioId": 0,
            "isEnabled": True,
            "name": "Radio1",
            "band": "2.4",
            "channel": "auto",
            "width": "auto",
            "mode": "n",
        },
        {
            "radioId": 1,
            "isEnabled": False,
            "name": "Radio2",
            "band": "5",
            "channel": "auto",
            "width": "auto",
            "mode": "ac",
        },
    ],
}
DHCP: Final[Json] = {
    "baseDhcpAddr": "",
    "enabled": False,
    "leaseTimeSeconds": 3600,
    "numDhcpAddr": 0,
    "options": [],
    "staticReserved": 10,
}
RA: Final[Json] = {
    "mtu": True,
    "defaultRoutes": True,
    "specificRoutes": True,
    "nd6Timers": True,
}
GLOBAL: Final[Json] = {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}
SECTIONS: Final[list[tuple[Json, Json]]] = [
    (
        {"lan": {"visibility": {"mode": "IP", "override": False}}},
        {"lan": {"visibility": VISIBILITY}},
    ),
    ({"radioSettings": {"country": "US", "radios": []}}, {"radioSettings": RADIO}),
]
PROFILE_SECTIONS: Final[Json] = {
    "lan": {"visibility": VISIBILITY},
    "radioSettings": RADIO,
}
LEFT_OUT: Final[Json] = {"_form": "complete", "lan": {}}
OVERRIDES: Final[list[tuple[Json, Json, Json]]] = [
    (
        {"lan": {"visibility": {"mode": "IP"}}},
        {"lan": {"visibility": {"mode": "IP", "override": True}}},
        {"lan": {"visibility": None}},
    ),
    (
        {"radioSettings": {"country": "US"}},
        {"radioSettings": {**RADIO, "country": "US"}},
        {"radioSettings": None},
    ),
]


def _plans_nothing(stored: Json, scope: Scope) -> None:
    ctx = Context(scope, profile=profile_for(scope))
    document = named(DS, stored, scope, profile=ctx.profile)
    reading = read_document(DS, document, stored, ctx=ctx)
    assert plan_edits(DS, stored, reading, scope) == ()


def _without_lan(value: Json) -> Json:
    assert is_dict(value)
    out = dict(value)
    lan = out.pop("lan", {})
    assert is_dict(lan)
    visibility = lan.get("visibility")
    return out if visibility is None else {**out, "lan": {"visibility": visibility}}


@pytest.mark.parametrize(("stored", "expected"), SECTIONS, ids=["visibility", "radio"])
def test_a_profile_leaving_out_visibility_or_radio_settings_reads_its_default(
    stored: Json, expected: Json
) -> None:
    found = target(DS, LEFT_OUT, stored, ctx=Context(PROFILE))
    assert _without_lan(found) == expected
    assert named(DS, found, PROFILE) == {"_form": "complete"}


@pytest.mark.parametrize(
    ("stated", "written", "removed"), OVERRIDES, ids=["visibility", "radio"]
)
def test_an_edge_overrides_visibility_or_radio_settings_by_presence(
    stated: Json, written: Json, removed: Json
) -> None:
    ctx = Context(EDGE, profile=PROFILE_SECTIONS)
    assert _without_lan(target(DS, stated, {}, ctx=ctx)) == written
    assert _without_lan(target(DS, removed, written, ctx=ctx)) == {}
    assert _without_lan(target(DS, LEFT_OUT, written, ctx=ctx)) == {}


def _other_radios() -> Json:
    radios = cast("list[Json]", copy_json(cast("dict[str, Json]", RADIO)["radios"]))
    second = cast("dict[str, Json]", radios[1])
    second["isEnabled"] = True
    second["channel"] = 36
    return {"country": "GB", "radios": radios}


@pytest.mark.parametrize(
    ("document", "stored"),
    [
        ({"radioSettings": {"country": "US"}}, {}),
        ({**LEFT_OUT, "radioSettings": {"country": "US"}}, {}),
        (
            {**LEFT_OUT, "radioSettings": {"country": "US"}},
            {"radioSettings": _other_radios()},
        ),
    ],
    ids=["partial", "complete", "complete over a stored copy"],
)
def test_an_edge_radio_copy_takes_the_defaults_radios_never_the_profiles(
    document: Json, stored: Json
) -> None:
    ctx = Context(EDGE, profile={"radioSettings": _other_radios()})
    written = target(DS, document, stored, ctx=ctx)
    assert _without_lan(written) == {"radioSettings": {**RADIO, "country": "US"}}


@pytest.mark.parametrize("document", [{}, LEFT_OUT], ids=["partial", "complete"])
def test_an_edge_radio_copy_stating_only_radios_takes_the_defaults_country(
    document: Json,
) -> None:
    radios = cast("dict[str, Json]", _other_radios())["radios"]
    ctx = Context(EDGE, profile={"radioSettings": _other_radios()})
    stated: Json = {
        **cast("dict[str, Json]", document),
        "radioSettings": {"radios": radios},
    }
    written = target(DS, stated, {}, ctx=ctx)
    assert _without_lan(written) == {
        "radioSettings": {"country": "auto", "radios": radios}
    }


@pytest.mark.parametrize("document", [{}, LEFT_OUT], ids=["partial", "complete"])
def test_an_edge_stating_empty_radio_settings_holds_a_copy_at_the_default(
    document: Json,
) -> None:
    ctx = Context(EDGE, profile={"radioSettings": _other_radios()})
    stated: Json = {**cast("dict[str, Json]", document), "radioSettings": {}}
    assert _without_lan(target(DS, stated, {}, ctx=ctx)) == {"radioSettings": RADIO}


def test_an_exported_radio_copy_at_the_default_reads_back_over_an_inheriting_edge() -> (
    None
):
    ctx = Context(EDGE, profile={"radioSettings": _other_radios()})
    document = named(DS, {"radioSettings": copy_json(RADIO)}, EDGE, profile=ctx.profile)
    assert _without_lan(target(DS, document, {}, ctx=ctx)) == {"radioSettings": RADIO}


def test_an_edge_radio_copy_needs_no_profile() -> None:
    written = target(DS, {"radioSettings": {"country": "US"}}, {}, ctx=Context(EDGE))
    assert _without_lan(written) == {"radioSettings": {**RADIO, "country": "US"}}


def test_an_edge_visibility_stored_with_its_flag_false_is_repaired_away() -> None:
    stored: Json = {"lan": {"visibility": {"mode": "IP", "override": False}}}
    fix: Json = {"lan": {"visibility": None}}
    ctx = Context(EDGE, profile=PROFILE_SECTIONS)
    plan = plan_row("deviceSettings", stored, {}, ctx)
    assert plan.payload == stored
    (repair,) = plan.repairs
    assert (repair.kind, repair.reason, repair.fix) == (
        "rule_broken",
        {"rule": "copy_not_overriding", "why": COPY_NOT_OVERRIDING},
        fix,
    )
    fixed = plan_row("deviceSettings", stored, fix, ctx).payload
    assert _without_lan(fixed) == {}
    assert stored_repairs(DS, fixed, EDGE, profile=PROFILE_SECTIONS) == ()


def test_an_edge_radio_copy_runs_local_by_presence_and_is_not_repaired() -> None:
    stored: Json = {"radioSettings": {"country": "US", "radios": [], "override": False}}
    assert stored_repairs(DS, stored, EDGE, profile=PROFILE_SECTIONS) == ()
    ctx = Context(EDGE, profile=PROFILE_SECTIONS)
    assert _without_lan(target(DS, {"radioSettings": None}, stored, ctx=ctx)) == {}


def test_no_stale_inherited_repair_is_reported_under_a_copy_a_repair_removes() -> None:
    stored: Json = {"lan": {"visibility": {"mode": "IP", "override": False}}}
    profile: Json = {"lan": {"networks": []}}
    found = stored_repairs(DS, stored, EDGE, profile=profile)
    assert [(r.kind, r.fix) for r in found] == [
        ("rule_broken", {"lan": {"visibility": None}})
    ]


def _interface(**extra: Json) -> Json:
    return {"name": "GE3", "override": True, "addressing": {"type": "DHCP"}, **extra}


def test_an_edge_routed_interface_dhcp_server_reads_its_default_when_left_out() -> None:
    held = {**DHCP, "enabled": True, "numDhcpAddr": 20}
    stored: Json = {"routedInterfaces": [_interface(dhcpServer=held)]}
    document: Json = {"_form": "complete", "routedInterfaces": [{"name": "GE3"}]}
    found = target(DS, document, stored, ctx=Context(EDGE))
    assert is_dict(found)
    (interface,) = found["routedInterfaces"]  # pyright: ignore[reportGeneralTypeIssues]
    assert is_dict(interface)
    assert interface["dhcpServer"] == DHCP


@pytest.mark.parametrize("held", [DHCP, None], ids=["at its default", "absent"])
def test_an_edge_dhcp_server_at_its_default_or_absent_exports_nothing(
    held: Json,
) -> None:
    extra: dict[str, Json] = {} if held is None else {"dhcpServer": held}
    stored: Json = {"routedInterfaces": [_interface(**extra)]}
    document = named(DS, stored, EDGE, profile=profile_for(EDGE))
    assert is_dict(document)
    (interface,) = document["routed_interfaces"]  # pyright: ignore[reportGeneralTypeIssues]
    assert is_dict(interface)
    assert "dhcp_server" not in interface
    _plans_nothing(stored, EDGE)


def _v6(kind: str, **extra: Json) -> Json:
    addressing: Json = {"type": kind}
    if kind == "STATIC":
        addressing = {"type": kind, "cidrIp": "2001:db8::1", "cidrPrefix": 64}
    return {"addressing": addressing, **extra}


def test_router_advertisement_settings_under_static_v6_are_repaired_away() -> None:
    stored: Json = {
        "routedInterfaces": [
            _interface(v6Detail=_v6("STATIC", routerAdvertisementHostSettings=RA))
        ]
    }
    ctx = Context(EDGE)
    plan = plan_row("deviceSettings", stored, {}, ctx)
    (repair,) = plan.repairs
    assert repair.reason == {
        "rule": "router_advertisement_with_static_address",
        "why": ROUTER_ADVERTISEMENT_UNDER_STATIC,
    }
    assert repair.fix == {
        "routedInterfaces": {
            "GE3": {"v6Detail": {"routerAdvertisementHostSettings": None}}
        }
    }
    fixed = plan_row("deviceSettings", stored, repair.fix, ctx).payload
    assert fixed == {"routedInterfaces": [_interface(v6Detail=_v6("STATIC"))]}
    assert stored_repairs(DS, fixed, EDGE) == ()


def test_router_advertisement_settings_stated_under_static_v6_are_refused() -> None:
    stored: Json = {"routedInterfaces": [_interface(v6Detail=_v6("STATIC"))]}
    units = {"deviceSettings": Unit("deviceSettings", 10, 5, stored, {})}
    stated: Json = {"v6Detail": {"routerAdvertisementHostSettings": RA}}
    document: Json = {"routedInterfaces": {"GE3": stated}}
    plan = plan_configuration(
        "edge", 10, units, {"deviceSettings": document}, Facts(), Context(EDGE)
    )
    assert [f.rule for f in refusals(plan.findings)] == [
        "router_advertisement_with_static_address"
    ]


def test_router_advertisement_settings_under_dhcp_v6_are_kept() -> None:
    stored: Json = {
        "routedInterfaces": [
            _interface(
                v6Detail=_v6("DHCP_STATELESS", routerAdvertisementHostSettings=RA)
            )
        ]
    }
    assert stored_repairs(DS, stored, EDGE) == ()
    _plans_nothing(stored, EDGE)


def test_a_profile_segment_leaving_out_hub_interconnect_reads_it_disabled() -> None:
    stored: Json = {
        "segments": [{"segment": GLOBAL, "hubInterconnect": {"enabled": True}}]
    }
    document: Json = {"_form": "complete", "segments": [{"segment": {"segment_id": 0}}]}
    found = target(DS, document, stored, ctx=Context(PROFILE))
    assert found == {
        "segments": [{"segment": GLOBAL, "hubInterconnect": {"enabled": False}}]
    }
    exported = named(DS, found, PROFILE)
    assert exported == {
        "_form": "complete",
        "segments": [{"segment": {"name": "Global Segment"}}],
    }


def _hub_interconnect(*, enabled: bool) -> Json:
    return {"segments": [{"segment": GLOBAL, "hubInterconnect": {"enabled": enabled}}]}


def test_an_edge_copy_of_hub_interconnect_is_no_finding_and_no_repair() -> None:
    stored = _hub_interconnect(enabled=True)
    profile = _hub_interconnect(enabled=False)
    assert violations(DS, stored, EDGE, stored=stored) == ()
    assert stored_repairs(DS, stored, EDGE, profile=profile) == ()


def test_an_edge_save_keeps_a_stored_hub_interconnect_copy() -> None:
    stored = _hub_interconnect(enabled=True)
    ctx = Context(EDGE, profile=_hub_interconnect(enabled=False))
    complete: Json = {"_form": "complete", "segments": [{"segment": {"segment_id": 0}}]}
    assert target(DS, complete, stored, ctx=ctx) == stored
    assert target(DS, {"segments": {"Global Segment": {}}}, stored, ctx=ctx) == stored
    exported = named(DS, stored, EDGE, profile=ctx.profile)
    assert is_dict(exported)
    segments = exported["segments"]
    assert is_list(segments)
    assert all(is_dict(s) and "hubInterconnect" not in s for s in segments)


def test_an_edge_document_stating_hub_interconnect_is_refused() -> None:
    stored = _hub_interconnect(enabled=True)
    copy: Json = {"hubInterconnect": {"enabled": False}}
    stated: Json = {"segments": {"Global Segment": copy}}
    with pytest.raises(DocumentError) as raised:
        read_document(DS, stated, stored, ctx=Context(EDGE))
    assert raised.value.rule == "layer"


MAC_ROW: Final[Json] = {"macAddress": "00:00:00:00:00:01", "lanIp": "fd00::5"}
BFD: Final = "bfd_outside_global_segment"
PD: Final = "prefix_delegated_form"


def _rules(data: Json, rule: str) -> set[str]:
    return {v.rule for v in violations(DS, data, EDGE, stored=data)} & {rule}


@pytest.mark.parametrize(("segment", "found"), [(-1, set()), (0, set()), (2, {BFD})])
def test_interface_ospf_bfd_runs_only_on_the_global_segment(
    segment: int, found: set[str]
) -> None:
    row = _interface(segmentId=segment, ospf={"enableBfd": True})
    assert _rules({"routedInterfaces": [row]}, BFD) == found


def _pd_network(**server: Json) -> Json:
    v6: Json = {
        "addressing": {"type": "DHCP_PD", "cidrPrefix": 64, "netmask": None},
        "dhcpServer": {"enabled": False, "fixedIp": [], **server},
    }
    network: Json = {"name": "v1", "vlanId": 1, "disableV6": False, "v6Detail": v6}
    return {"lan": {"networks": [network]}}


@pytest.mark.parametrize(
    ("server", "found"),
    [({}, set()), ({"enabled": True}, {PD}), ({"fixedIp": [MAC_ROW]}, {PD})],
)
def test_a_prefix_delegated_vlan_keeps_the_ui_form(
    server: dict[str, Json], found: set[str]
) -> None:
    assert _rules(_pd_network(**server), PD) == found


def test_a_prefix_delegated_vlan_with_ipv6_off_is_not_judged() -> None:
    data = _pd_network(enabled=True)
    lan = cast("dict[str, Json]", cast("dict[str, Json]", data)["lan"])
    cast("list[dict[str, Json]]", lan["networks"])[0]["disableV6"] = True
    assert _rules(data, PD) == set()
