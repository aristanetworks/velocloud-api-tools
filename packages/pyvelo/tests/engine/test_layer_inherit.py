from dataclasses import replace
from typing import TYPE_CHECKING, Any, Final, cast
from uuid import UUID

import pytest
import ui_bases
from hypothesis import given
from hypothesis import strategies as st
from layered_models import Holder
from pydantic import MISSING
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.client.models.configuration.device_settings.root import EdgeZscaler
from pyvelo.client.models.configuration.device_settings.routed_interface import (
    RoutedInterfaceGe,
    RoutedSubInterface,
)
from pyvelo.client.models.configuration.device_settings.segment import (
    DeviceSegment,
    NatDualRule,
    NatRule,
    SegmentEdgeDirect,
    SegmentNat,
)
from pyvelo.engine import layers
from pyvelo.engine.change import three_way
from pyvelo.engine.check import check
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.contracts import ModuleStep, RowRead
from pyvelo.engine.diff import Edit, Set, apply, diff
from pyvelo.engine.document import (
    Context,
    DocumentError,
    document,
    plan_edits,
    read_document,
)
from pyvelo.engine.draft import UnitKey, edit_one
from pyvelo.engine.effective import (
    _inherited,  # pyright: ignore[reportPrivateUsage]
    effective,
)
from pyvelo.engine.export import named
from pyvelo.engine.facts import Facts, SegmentFact
from pyvelo.engine.json import ABSENT, Absent, Json, Value, is_dict, is_list
from pyvelo.engine.owned import Owns, parse_owned
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import schema_of
from pyvelo.engine.stated import stated
from pyvelo.engine.views import effective_of, segment_entry, view
from segment_helpers import GLOBAL, ds_entry

from .laws import judged
from .strategies import PROPERTY_SETTINGS, fills_its_layer_defaults

if TYPE_CHECKING:
    from pyvelo.core.owned import Owned

EDGE: Final = Scope(layer="edge", module="deviceSettings")
DS: Final = schema_of(DeviceSettingsData)
GE: Final = schema_of(RoutedInterfaceGe)
SUB: Final = schema_of(RoutedSubInterface)


def _seg(**sections: Json) -> dict[str, Json]:
    descriptor = {"segmentId": 0, "name": "S0", "type": "REGULAR"}
    entry = ui_bases.ui_segment_entry("deviceSettings", descriptor, layer="edge")
    entry.update(sections)
    return entry


def _ds(**root: Json) -> dict[str, Json]:
    data = ui_bases.ui_module("deviceSettings", [_seg()], layer="edge")
    data.update(root)
    return data


def _read(stored: Any, doc: Json, profile: Any) -> tuple[tuple[Edit, ...], Json]:
    reading = read_document(DS, doc, stored, ctx=Context(EDGE, profile=profile))
    edits = plan_edits(DS, stored, reading, EDGE)
    return edits, apply(DS, edits, stored, EDGE)


def _at(*steps: str) -> Path:
    return Path(tuple(FieldStep(s) for s in steps))


def _routed_at(*steps: str, name: str = "GE3") -> Path:
    return Path(
        (FieldStep("routedInterfaces"), ItemStep(name), *(FieldStep(s) for s in steps))
    )


def _sets(edits: tuple[Edit, ...]) -> dict[Path, Json]:
    return {e.path: cast("Json", e.after) for e in edits if isinstance(e, Set)}


NTP_PROFILE: Final = _ds(
    ntp={"enabled": False, "servers": [{"server": "a"}], "override": False}
)


def test_an_edge_change_takes_ntp_over_at_its_default() -> None:
    _, saved = _read(_ds(), {"ntp": {"enabled": True}}, NTP_PROFILE)
    assert is_dict(saved)
    assert saved["ntp"] == {"enabled": True, "servers": [], "override": True}


def test_an_edge_ntp_taken_over_from_a_profile_without_ntp_starts_from_default() -> (
    None
):
    _, saved = _read(_ds(), {"ntp": {"sourceInterface": "091"}}, {})
    assert is_dict(saved)
    assert saved["ntp"] == {
        "override": True,
        "enabled": False,
        "servers": [],
        "sourceInterface": "091",
    }


def test_a_pinned_empty_ntp_is_the_edges_own_at_its_default() -> None:
    _, saved = _read(_ds(), {"ntp": {"_pin": {}}}, NTP_PROFILE)
    assert is_dict(saved)
    assert saved["ntp"] == {"enabled": False, "servers": [], "override": True}


def test_null_hands_ntp_back_to_the_profile() -> None:
    edits, saved = _read(_ds(ntp={"enabled": True}), {"ntp": None}, NTP_PROFILE)
    assert is_dict(saved)
    assert "ntp" not in saved
    assert [e.path for e in edits] == [_at("ntp")]


def test_an_edge_ntp_server_change_takes_ntp_over_with_it() -> None:
    doc: Json = {"ntpServer": {"enabled": True}}
    _, saved = _read(_ds(), doc, NTP_PROFILE)
    assert is_dict(saved)
    assert saved["ntp"] == {"override": True, "enabled": False, "servers": []}
    assert saved["ntpServer"] == {
        "override": True,
        "enabled": True,
        "authentication": "NONE",
        "keys": [],
    }


@pytest.mark.parametrize("wire", ["ntp", "ntpServer"])
def test_null_on_either_ntp_section_hands_both_back(wire: str) -> None:
    stored = _ds(ntp={"enabled": True}, ntpServer={"enabled": True})
    _, saved = _read(stored, {wire: None}, NTP_PROFILE)
    assert is_dict(saved)
    assert "ntp" not in saved
    assert "ntpServer" not in saved


def test_ntp_runs_with_the_edges_copy_else_the_profiles() -> None:
    field = DS.field("ntp")
    profile = NTP_PROFILE["ntp"]
    own: Json = {"enabled": True}
    assert layers.runs_with(field, own, profile, EDGE) == own
    assert layers.runs_with(field, ABSENT, profile, EDGE) == profile


BFD_PROFILE: Final = {
    "segments": [_seg(bfd={"enabled": False, "override": False, "rules": []})]
}


def test_an_edge_change_takes_bfd_over_at_its_default_and_sets_its_marker() -> None:
    doc: Json = {"segments": {"S0": {"bfd": {"enabled": True}}}}
    _, saved = _read(_ds(), doc, BFD_PROFILE)
    assert is_dict(saved)
    segment = cast("list[dict[str, Json]]", saved["segments"])[0]
    assert segment["bfd"] == {
        "enabled": True,
        "override": True,
        "rules": [],
        "rulesV6": [],
    }


def test_null_hands_bfd_back_to_the_profile() -> None:
    stored = {"segments": [_seg(bfd={"enabled": True, "override": True})]}
    doc: Json = {"segments": {"S0": {"bfd": None}}}
    _, saved = _read(stored, doc, BFD_PROFILE)
    assert is_dict(saved)
    assert "bfd" not in cast("list[dict[str, Json]]", saved["segments"])[0]


def test_bfd_runs_with_the_edges_copy_else_the_profiles() -> None:
    field = schema_of(DeviceSegment).field("bfd")
    profile: Json = {"enabled": False, "override": False}
    assert layers.runs_with(field, ABSENT, profile, EDGE) == profile
    own: Json = {"enabled": True}
    assert layers.runs_with(field, own, profile, EDGE) == own


NAT_RULE: Final[Json] = {
    "type": "source",
    "insideCidrIp": "10.0.0.1",
    "insideCidrPrefix": 32,
    "insideNetmask": "255.255.255.255",
    "outsideCidrIp": "192.0.2.1",
    "outsideCidrPrefix": 32,
    "outsideNetmask": "255.255.255.255",
}
DUAL_RULE: Final[Json] = {
    "srcInsideCidrIp": "10.1.0.0",
    "srcInsideCidrPrefix": 24,
    "srcInsideNetmask": "255.255.255.0",
    "srcOutsideCidrIp": "198.51.100.0",
    "srcOutsideCidrPrefix": 24,
    "srcOutsideNetmask": "255.255.255.0",
    "destInsideCidrIp": "10.2.0.0",
    "destInsideCidrPrefix": 24,
    "destInsideNetmask": "255.255.255.0",
    "destOutsideCidrIp": "203.0.113.0",
    "destOutsideCidrPrefix": 24,
    "destOutsideNetmask": "255.255.255.0",
}
NAT_PROFILE: Final[Json] = {
    "segments": [
        _seg(
            nat={
                "rules": [],
                "dualRules": [DUAL_RULE],
                "lanSideNat": {"lanToLanEnabled": True},
            }
        )
    ]
}
ONLY_RULES: Final[Json] = {
    "segments": [_seg(nat={"override": True, "rules": [NAT_RULE]})]
}
BOTH_LISTS: Final[Json] = {
    "segments": [_seg(nat={"override": True, "rules": [NAT_RULE], "dualRules": []})]
}
STATES_RULES: Final[Json] = {"segments": {"S0": {"nat": {"rules": [NAT_RULE]}}}}
NO_NAT_PROFILE: Final[Json] = {"segments": [_seg()]}


def _seg_at(*wires: str) -> Path:
    return Path((FieldStep("segments"), ItemStep("S0"), *(FieldStep(w) for w in wires)))


def _nat(saved: Json) -> Json | None:
    assert is_dict(saved)
    return cast("list[dict[str, Json]]", saved["segments"])[0].get("nat")


def _nat_doc(nat: Json) -> Json:
    return {"segments": {"S0": {"nat": nat}}}


def _owned_rules(place: object) -> "Owned[list[NatRule]]":
    return cast("Owned[list[NatRule]]", place)


def _owned_dual_rules(place: object) -> "Owned[list[NatDualRule]]":
    return cast("Owned[list[NatDualRule]]", place)


def test_segment_nat_fields_each_inherit_by_presence() -> None:
    assert layers.kind(schema_of(DeviceSegment).field("nat")) == "structural"
    nat = schema_of(SegmentNat)
    for attr in ("rules", "dual_rules", "lan_side_nat"):
        assert layers.kind(nat.field(attr)) == "inheritable"


def test_an_edge_nat_holding_only_rules_runs_the_profiles_dual_rules() -> None:
    field = schema_of(SegmentNat).field("dual_rules")
    assert layers.runs_with(field, ABSENT, [DUAL_RULE], EDGE) == [DUAL_RULE]
    settings = view(DeviceSettingsData, ONLY_RULES, layer="edge", profile=NAT_PROFILE)
    seg = settings.segments[0]
    assert seg.nat is not MISSING
    dual_rules = _owned_dual_rules(seg.nat.dual_rules)
    assert dual_rules.is_local is False
    assert len(effective_of(dual_rules)) == 1


def test_an_edge_document_stating_only_nat_rules_leaves_dual_rules_inherited() -> None:
    _, saved = _read(_ds(), STATES_RULES, NAT_PROFILE)
    assert _nat(saved) == {"rules": [NAT_RULE], "override": True}


def test_an_edge_asking_for_no_dual_rules_over_inherited_ones_writes_an_empty_list() -> (  # noqa: E501 (a test's name)
    None
):
    doc = _nat_doc({"rules": [NAT_RULE], "dual_rules": []})
    edits, _ = _read(ONLY_RULES, doc, NAT_PROFILE)
    assert _sets(edits) == {_seg_at("nat", "dualRules"): []}


def test_restating_the_dual_rules_an_edge_inherits_is_no_change() -> None:
    doc = _nat_doc({"rules": [NAT_RULE], "dual_rules": [DUAL_RULE]})
    edits, _ = _read(ONLY_RULES, doc, NAT_PROFILE)
    assert edits == ()


def test_null_hands_nat_dual_rules_back_to_the_profile() -> None:
    _, saved = _read(BOTH_LISTS, _nat_doc({"dual_rules": None}), NAT_PROFILE)
    assert _nat(saved) == {"override": True, "rules": [NAT_RULE]}


def test_removing_nat_hands_every_nat_list_back_to_the_profile() -> None:
    _, saved = _read(BOTH_LISTS, _nat_doc(None), NAT_PROFILE)
    assert is_dict(saved)
    assert "nat" not in cast("list[dict[str, Json]]", saved["segments"])[0]


def test_lan_side_nat_stated_at_any_value_is_the_edges_own() -> None:
    at = _seg_at("nat", "lanSideNat")
    for value in (False, True):
        stated = _nat_doc({"lan_side_nat": {"lan_to_lan_enabled": value}})
        edits, _ = _read(BOTH_LISTS, stated, NAT_PROFILE)
        assert _sets(edits) == {at: {"lanToLanEnabled": value}}


def test_three_way_of_nat_rules_sends_no_profile_dual_rules() -> None:
    change = three_way(
        DS, {}, STATES_RULES, _ds(), ctx=Context(EDGE, profile=NAT_PROFILE)
    )
    assert _nat(change.payload) == {"rules": [NAT_RULE], "override": True}


def test_an_edge_three_way_stating_only_nat_rules_without_the_profile_is_not_refused() -> (  # noqa: E501 (a test's name)
    None
):
    change = three_way(DS, {}, STATES_RULES, _ds(), ctx=Context(EDGE))
    assert _nat(change.payload) == {"rules": [NAT_RULE], "override": True}


def test_leaving_out_inherited_dual_rules_plans_the_same_nat_with_or_without_the_profile() -> (  # noqa: E501 (a test's name)
    None
):
    before = _nat_doc({"rules": [NAT_RULE], "dual_rules": [DUAL_RULE]})
    alone = three_way(DS, before, STATES_RULES, ONLY_RULES, ctx=Context(EDGE))
    assert _nat(alone.payload) == {"override": True, "rules": [NAT_RULE]}
    with_profile = three_way(
        DS, before, STATES_RULES, ONLY_RULES, ctx=Context(EDGE, profile=NAT_PROFILE)
    )
    assert alone.payload == with_profile.payload


def test_an_edge_nat_under_a_profile_segment_without_nat_is_read_as_the_edges() -> None:
    _, saved = _read(_ds(), STATES_RULES, NO_NAT_PROFILE)
    assert _nat(saved) == {"rules": [NAT_RULE], "override": True}


def test_an_edge_nat_under_a_profile_segment_without_nat_is_held_unhoisted() -> None:
    settings = view(
        DeviceSettingsData, ONLY_RULES, layer="edge", profile=NO_NAT_PROFILE
    )
    seg = settings.segments[0]
    assert seg.nat is not MISSING
    rules = _owned_rules(seg.nat.rules)
    assert rules.is_local is True
    assert len(effective_of(rules)) == 1
    assert len(effective_of(_owned_dual_rules(seg.nat.dual_rules))) == 0
    composed = effective(DS, ONLY_RULES, NO_NAT_PROFILE, None).value
    assert is_dict(composed)
    segments = cast("list[dict[str, Json]]", composed["segments"])
    assert segments[0]["nat"] == {"rules": [NAT_RULE]}
    assert "natRules" not in segments[0]


def _ge(**held: Json) -> dict[str, Json]:
    return {"name": "GE3", "segmentId": -1, **held}


def _addressing(cidr: str, prefix: int) -> dict[str, Json]:
    return {"type": "STATIC", "cidrIp": cidr, "cidrPrefix": prefix}


STORED_GE: Final = _ge(
    override=False,
    advertise=False,
    natDirect=False,
    addressing=_addressing("10.0.0.1", 24),
)
PROFILE_GE: Final = _ge(
    override=False,
    advertise=False,
    natDirect=True,
    addressing=_addressing("1.1.1.1", 30),
)
RUNS_GE: Final = _ge(
    override=False,
    advertise=False,
    natDirect=True,
    addressing=_addressing("10.0.0.1", 24),
)


def _parent(doc: Json) -> tuple[tuple[Edit, ...], dict[str, Json]]:
    edits, saved = _read(
        _ds(routedInterfaces=[STORED_GE]),
        {"routedInterfaces": doc},
        _ds(routedInterfaces=[PROFILE_GE]),
    )
    assert is_dict(saved)
    (item,) = cast("list[dict[str, Json]]", saved["routedInterfaces"])
    return edits, item


def test_an_inherited_routed_parent_runs_with_the_profiles_item_and_its_address() -> (
    None
):
    assert layers.item_runs_with(GE, STORED_GE, PROFILE_GE) == RUNS_GE


def test_a_routed_parent_without_a_profile_item_runs_with_its_own() -> None:
    assert layers.item_runs_with(GE, STORED_GE, None) == STORED_GE


DEFAULT_ADDRESSING: Final[Json] = {"type": "DHCP", "cidrIp": None, "cidrPrefix": None}
TAKEN_GE: Final = _ge(
    override=True, advertise=False, natDirect=True, addressing=DEFAULT_ADDRESSING
)


def test_a_change_takes_a_routed_parent_over_from_its_default() -> None:
    _, item = _parent({"GE3": {"advertise": True}})
    assert item == {**TAKEN_GE, "advertise": True}


def test_override_true_takes_a_routed_parent_over_from_its_default() -> None:
    _, item = _parent({"GE3": {"override": True}})
    assert item == TAKEN_GE


def test_a_kept_address_change_leaves_a_routed_parent_inherited() -> None:
    edits, _ = _parent({"GE3": {"addressing": {"cidrIp": "10.0.0.9"}}})
    assert _sets(edits) == {_routed_at("addressing", "cidrIp"): "10.0.0.9"}


def test_restating_what_a_routed_parent_runs_with_takes_it_over_from_its_default() -> (
    None
):
    _, item = _parent({"GE3": {"natDirect": True}})
    assert item == TAKEN_GE


def test_restating_what_a_routed_parent_stores_with_its_flag_off_is_no_change() -> None:
    edits, _ = _parent({"GE3": {"natDirect": False, "override": False}})
    assert edits == ()


STALE_STATIC: Final = _ge(
    override=False,
    addressing={
        "type": "STATIC",
        "cidrIp": "10.0.0.1",
        "cidrPrefix": 24,
        "username": "u",
        "password": "p",
    },
    dhcpServer={"enabled": True},
)


def _typed(kind: str, **more: Json) -> dict[str, Json]:
    return _ge(override=False, addressing={"type": kind, "cidrIp": None}, **more)


@pytest.mark.parametrize(
    ("kind", "kept"),
    [
        ("DHCP", {"type": "DHCP", "cidrIp": None}),
        ("PPPOE", {"type": "PPPOE", "cidrIp": None, "username": "u", "password": "p"}),
        ("STATIC", {"type": "STATIC", "cidrIp": "10.0.0.1", "cidrPrefix": 24}),
    ],
)
def test_an_inherited_routed_parent_keeps_what_its_profile_addressing_type_completes(
    kind: str, kept: Json
) -> None:
    runs = layers.item_runs_with(GE, STALE_STATIC, _typed(kind))
    assert is_dict(runs)
    assert runs["addressing"] == kept
    assert ("dhcpServer" in runs) is (kind == "STATIC")


def test_an_inherited_v6_static_routed_parent_keeps_its_v6_address_and_server() -> None:
    v6: Json = {
        "addressing": {"type": "STATIC", "cidrIp": "fd00::1", "cidrPrefix": 64},
        "dhcpServer": {"enabled": True},
    }
    stored = {**STALE_STATIC, "v6Detail": v6}
    static = _typed("DHCP", v6Detail={"addressing": {"type": "STATIC"}})
    dhcp = _typed("DHCP", v6Detail={"addressing": {"type": "DHCPv6"}})
    runs, other = (layers.item_runs_with(GE, stored, p) for p in (static, dhcp))
    assert is_dict(runs)
    assert is_dict(other)
    assert runs["v6Detail"] == v6
    assert other["v6Detail"] == {"addressing": {"type": "DHCPv6"}}


def test_a_take_over_of_a_dhcp_routed_parent_seeds_no_stale_address_or_server() -> None:
    _, saved = _read(
        _ds(routedInterfaces=[STALE_STATIC]),
        {"routedInterfaces": {"GE3": {"override": True}}},
        _ds(routedInterfaces=[_typed("DHCP")]),
    )
    assert is_dict(saved)
    (item,) = cast("list[dict[str, Json]]", saved["routedInterfaces"])
    assert item["addressing"] == DEFAULT_ADDRESSING
    assert cast("dict[str, Json]", item["dhcpServer"])["enabled"] is False


def test_a_dhcp_server_on_an_inherited_dhcp_routed_parent_takes_it_over() -> None:
    edits, _ = _read(
        _ds(routedInterfaces=[_typed("DHCP")]),
        {"routedInterfaces": {"GE3": {"dhcpServer": {"enabled": True}}}},
        _ds(routedInterfaces=[_typed("DHCP")]),
    )
    assert _sets(edits)[_routed_at("override")] is True


@pytest.mark.parametrize(
    ("kind", "follows"),
    [("DHCP", {_routed_at("override")}), ("STATIC", set[Path]())],
    ids=["dhcp", "static"],
)
def test_a_dhcp_server_change_states_the_flag_only_where_the_profiles_type_takes_over(
    kind: str, follows: set[Path]
) -> None:
    stored = _ds(routedInterfaces=[_typed(kind)])
    doc: Json = {"routedInterfaces": {"GE3": {"dhcpServer": {"enabled": True}}}}
    held = stated(DS, doc, stored, EDGE, profile=stored)
    assert held.consequences & {_routed_at("override")} == follows


def test_an_inherited_dhcp_routed_parent_exports_no_stale_address() -> None:
    profile = _ds(routedInterfaces=[_typed("DHCP")])
    stored = _ds(routedInterfaces=[STALE_STATIC])
    exported = named(DS, stored, EDGE, profile=profile)
    assert is_dict(exported)
    assert exported["routed_interfaces"] == [{"name": "GE3", "override": False}]


def _profile_without_ge3() -> dict[str, Json]:
    held = _ds()
    rows = cast("list[dict[str, Json]]", held["routedInterfaces"])
    held["routedInterfaces"] = [row for row in rows if row["name"] != "GE3"]
    return held


def test_an_export_whose_profile_lacks_the_row_keeps_by_its_own_addressing_type() -> (
    None
):
    dhcp: Json = {**STALE_STATIC, "addressing": {"type": "DHCP", "cidrIp": "10.0.0.1"}}
    stored = _ds(routedInterfaces=[dhcp])
    exported = named(DS, stored, EDGE, profile=_profile_without_ge3())
    assert is_dict(exported)
    assert exported["routed_interfaces"] == [{"name": "GE3", "override": False}]


def test_an_export_whose_profile_lacks_the_row_reads_back_what_its_type_omits() -> None:
    v6: Json = {"addressing": {"type": "DHCP_STATELESS", "netmask": ""}}
    stored = _ds(routedInterfaces=[{"name": "GE3", "v6Detail": v6}])
    profile = _profile_without_ge3()
    exported = named(DS, stored, EDGE, profile=profile)
    reading = read_document(DS, exported, stored, ctx=Context(EDGE, profile=profile))
    assert plan_edits(DS, stored, reading, EDGE) == ()


def test_an_export_whose_profile_lacks_the_untyped_row_states_every_kept_value() -> (
    None
):
    stored = _ds(
        routedInterfaces=[{"name": "GE3", "dhcpServer": {"staticReserved": 0}}]
    )
    profile = _profile_without_ge3()
    exported = named(DS, stored, EDGE, profile=profile)
    assert is_dict(exported)
    (row,) = cast("list[dict[str, Json]]", exported["routed_interfaces"])
    assert "dhcp_server" in row
    reading = read_document(DS, exported, stored, ctx=Context(EDGE, profile=profile))
    assert plan_edits(DS, stored, reading, EDGE) == ()


def test_the_effective_routed_parent_completes_by_the_profiles_addressing_type() -> (
    None
):
    profile = _ds(routedInterfaces=[_typed("PPPOE")])
    ran = effective(DS, _ds(routedInterfaces=[STALE_STATIC]), profile, None).value
    assert is_dict(ran)
    (item,) = cast("list[dict[str, Json]]", ran["routedInterfaces"])
    assert item["addressing"] == {
        "type": "PPPOE",
        "cidrIp": None,
        "cidrPrefix": None,
        "netmask": None,
        "gateway": None,
        "username": "u",
        "password": "p",
    }
    assert "dhcpServer" not in item


def _without_routed() -> dict[str, Json]:
    stored = _ds()
    _ = stored.pop("routedInterfaces", None)
    return stored


ROW_GE3: Final = _ge(addressing=_addressing("1.1.1.1", 30))
ROW_GE4: Final = {**_ge(addressing=_addressing("2.2.2.2", 30)), "name": "GE4"}
TWO_ROUTED: Final = _ds(routedInterfaces=[ROW_GE3, ROW_GE4])


def _routed_rows(doc: Json) -> Value:
    _, saved = _read(_without_routed(), {"routedInterfaces": doc}, TWO_ROUTED)
    assert is_dict(saved)
    return saved.get("routedInterfaces", ABSENT)


def test_an_edge_without_routed_interfaces_reads_them_as_the_profiles_inheriting() -> (
    None
):
    assert _routed_rows({"GE3": {"override": False}}) is ABSENT


def _taken_ge3(row: Json) -> None:
    assert is_dict(row)
    assert (row["name"], row["override"], row["advertise"]) == ("GE3", True, True)
    assert cast("dict[str, Json]", row["addressing"])["cidrIp"] is None


def test_a_take_over_without_an_edge_list_writes_every_profile_row() -> None:
    rows = _routed_rows({"GE3": {"advertise": True}})
    assert is_list(rows)
    by_name = {cast("dict[str, Json]", r)["name"]: r for r in rows}
    _taken_ge3(by_name.pop("GE3"))
    assert by_name == {"GE4": {**ROW_GE4, "override": False}}


def test_a_kept_change_without_an_edge_list_writes_every_row_inheriting() -> None:
    rows = _routed_rows({"GE3": {"addressing": {"cidrIp": "10.0.0.9"}}})
    assert is_list(rows)
    flags = {
        cast("dict[str, Json]", r)["name"]: cast("dict[str, Json]", r)["override"]
        for r in rows
    }
    assert flags == {"GE3": False, "GE4": False}


DELETE: Final[Json] = {"_op": "delete"}
EDGE_ONLY_ROW: Final = {**_ge(override=True), "name": "GE5"}


def test_removing_an_edge_routed_row_the_profile_holds_is_refused() -> None:
    stored = _ds(routedInterfaces=[{**ROW_GE3, "override": False}, ROW_GE4])
    with pytest.raises(DocumentError) as raised:
        _read(stored, {"routedInterfaces": {"GE4": DELETE}}, TWO_ROUTED)
    assert raised.value.rule == "profile_item_returns"


INHERITING_LISTS: Final = [_without_routed(), _ds(routedInterfaces=None)]
DROPPING_GE4: Final[list[Json]] = [
    [{**ROW_GE3, "override": True, "advertise": True}],
    {"GE4": DELETE},
]


@pytest.mark.parametrize("stored", INHERITING_LISTS, ids=["absent", "null"])
@pytest.mark.parametrize("doc", DROPPING_GE4, ids=["list", "delete"])
def test_dropping_a_profile_row_from_an_inheriting_edge_list_is_refused(
    stored: dict[str, Json], doc: Json
) -> None:
    with pytest.raises(DocumentError) as raised:
        _read(stored, {"routedInterfaces": doc}, TWO_ROUTED)
    assert raised.value.rule == "profile_item_returns"


@pytest.mark.parametrize("stored", INHERITING_LISTS, ids=["absent", "null"])
def test_a_take_over_of_an_inheriting_edge_list_writes_every_profile_row(
    stored: dict[str, Json],
) -> None:
    _, saved = _read(
        stored, {"routedInterfaces": {"GE3": {"advertise": True}}}, TWO_ROUTED
    )
    assert is_dict(saved)
    taken, other = cast("list[Json]", saved["routedInterfaces"])
    _taken_ge3(taken)
    assert other == {**ROW_GE4, "override": False}


def test_moving_a_profile_routed_port_to_the_edges_switched_ports_is_allowed() -> None:
    stored = _ds(routedInterfaces=[{**ROW_GE3, "override": False}, ROW_GE4])
    switched: Json = {"interfaces": [{"name": "GE4", "type": "wired"}]}
    doc: Json = {"routedInterfaces": {"GE4": DELETE}, "lan": switched}
    _, saved = _read(stored, doc, TWO_ROUTED)
    assert is_dict(saved)
    assert saved["routedInterfaces"] == [{**ROW_GE3, "override": False}]
    lan = saved["lan"]
    assert is_dict(lan)
    assert lan["interfaces"] == [{"name": "GE4", "type": "wired", "override": True}]


def test_dropping_a_profile_routed_port_already_switched_on_the_edge_is_refused() -> (
    None
):
    stored = _ds(routedInterfaces=[{**ROW_GE3, "override": False}, ROW_GE4])
    lan = stored["lan"]
    assert is_dict(lan)
    lan["interfaces"] = [{"name": "GE4", "type": "wired", "override": True}]
    with pytest.raises(DocumentError) as raised:
        _read(stored, {"routedInterfaces": {"GE4": DELETE}}, TWO_ROUTED)
    assert raised.value.rule == "profile_item_returns"


@pytest.mark.parametrize("form", ["patch", "complete"])
def test_emptying_an_edge_routed_list_while_the_profile_holds_rows_is_refused(
    form: str,
) -> None:
    stored = _ds(routedInterfaces=[EDGE_ONLY_ROW])
    doc: Json = {"routedInterfaces": []}
    if form == "complete":
        doc = {"_form": "complete", "routedInterfaces": [], "segments": []}
    with pytest.raises(DocumentError) as raised:
        _read(stored, doc, TWO_ROUTED)
    assert raised.value.rule == "profile_item_returns"
    assert "every routed interface its profile defines" in str(raised.value.data["why"])


def test_removing_the_last_edge_routed_row_under_a_profile_with_rows_is_refused() -> (
    None
):
    stored = _ds(routedInterfaces=[EDGE_ONLY_ROW])
    with pytest.raises(DocumentError) as raised:
        _read(stored, {"routedInterfaces": {"GE5": DELETE}}, TWO_ROUTED)
    assert raised.value.rule == "profile_item_returns"
    assert "every routed interface its profile defines" in str(raised.value.data["why"])


def test_removing_an_edge_only_routed_row_is_allowed() -> None:
    stored = _ds(routedInterfaces=[ROW_GE3, ROW_GE4, EDGE_ONLY_ROW])
    _, saved = _read(stored, {"routedInterfaces": {"GE5": DELETE}}, TWO_ROUTED)
    assert is_dict(saved)
    assert saved["routedInterfaces"] == [ROW_GE3, ROW_GE4]


def test_removing_the_last_routed_row_writes_the_list_absent() -> None:
    stored = _ds(routedInterfaces=[EDGE_ONLY_ROW])
    _, saved = _read(stored, {"routedInterfaces": {"GE5": DELETE}}, _without_routed())
    assert is_dict(saved)
    assert "routedInterfaces" not in saved


REPRODUCED: Final = [
    {k: v for k, v in RUNS_GE.items() if k != "override"},
    STORED_GE,
]


@pytest.mark.parametrize("body", REPRODUCED, ids=["runs with", "stores flag false"])
def test_a_replaced_inherited_routed_parent_reproduced_plans_nothing(
    body: dict[str, Json],
) -> None:
    edits, _ = _parent({"GE3": {"_op": "replace", **body}})
    assert edits == ()


def test_a_list_value_restating_a_stored_routed_parent_with_its_flag_off_is_no_change() -> (  # noqa: E501 (a long test name)
    None
):
    edits, _ = _parent([STORED_GE])
    assert edits == ()


def test_a_list_value_restating_what_a_routed_parent_runs_with_takes_it_over() -> None:
    body = {k: v for k, v in RUNS_GE.items() if k != "override"}
    _, item = _parent([body])
    assert item == {**TAKEN_GE, "addressing": RUNS_GE["addressing"]}


def test_restating_a_stale_stored_routed_parent_without_its_flag_takes_it_over() -> (
    None
):
    body = {k: v for k, v in STORED_GE.items() if k != "override"}
    _, item = _parent({"GE3": {"_op": "replace", **body}})
    assert item["override"] is True
    assert item["natDirect"] is False


def test_an_edge_mtu_equal_to_a_stale_stored_one_takes_a_routed_parent_over() -> None:
    edits, saved = _read(
        _ds(routedInterfaces=[{**STORED_GE, "l2": {"MTU": 1500}}]),
        {"routedInterfaces": {"GE3": {"l2": {"MTU": 1500}}}},
        _ds(routedInterfaces=[{**STORED_GE, "l2": {"MTU": 9000}}]),
    )
    assert is_dict(saved)
    (item,) = cast("list[dict[str, Json]]", saved["routedInterfaces"])
    assert item["override"] is True
    assert cast("dict[str, Json]", item["l2"])["MTU"] == 1500
    assert _routed_at("override") in _sets(edits)


def test_override_false_hands_a_local_routed_parent_back_writing_only_the_flag() -> (
    None
):
    stored = _ds(routedInterfaces=[{**STORED_GE, "override": True}])
    doc: Json = {"routedInterfaces": {"GE3": {"override": False}}}
    edits, _ = _read(stored, doc, _ds(routedInterfaces=[PROFILE_GE]))
    assert _sets(edits) == {_routed_at("override"): False}


def _sub(**held: Json) -> dict[str, Json]:
    return {
        "subinterfaceId": 1,
        "subinterfaceType": "SUB_INTERFACE",
        "segmentId": -1,
        **held,
    }


STORED_SUB: Final = _sub(override=False, trusted=False, advertise=False, disabled=False)
PROFILE_SUB: Final = _sub(override=False, trusted=True, advertise=False, disabled=True)
RUNS_SUB: Final = _sub(override=False, trusted=True, advertise=False, disabled=False)


def _subinterface(doc: Json) -> tuple[tuple[Edit, ...], dict[str, Json]]:
    edits, saved = _read(
        _ds(routedInterfaces=[_ge(override=False, subinterfaces=[STORED_SUB])]),
        {"routedInterfaces": {"GE3": {"subinterfaces": doc}}},
        _ds(routedInterfaces=[_ge(subinterfaces=[PROFILE_SUB])]),
    )
    assert is_dict(saved)
    (parent,) = cast("list[dict[str, Json]]", saved["routedInterfaces"])
    (item,) = cast("list[dict[str, Json]]", parent["subinterfaces"])
    return edits, item


def test_an_inherited_subinterface_takes_only_its_listed_fields_from_the_profile() -> (
    None
):
    assert layers.item_runs_with(SUB, STORED_SUB, PROFILE_SUB) == RUNS_SUB


def test_a_change_takes_a_subinterface_over_from_its_default() -> None:
    _, item = _subinterface({"1": {"advertise": True}})
    assert item == {**STORED_SUB, "advertise": True, "override": True}


def test_a_kept_subinterface_change_leaves_it_inherited() -> None:
    edits, item = _subinterface({"1": {"disabled": True}})
    assert item == {**STORED_SUB, "disabled": True}
    assert len(edits) == 1


def test_a_subinterface_under_a_taken_over_parent_reads_as_stored() -> None:
    edits, saved = _read(
        _ds(routedInterfaces=[_ge(override=True, subinterfaces=[STORED_SUB])]),
        {"routedInterfaces": {"GE3": {"subinterfaces": {"1": {"trusted": True}}}}},
        _ds(routedInterfaces=[_ge(subinterfaces=[PROFILE_SUB])]),
    )
    assert is_dict(saved)
    (parent,) = cast("list[dict[str, Json]]", saved["routedInterfaces"])
    (item,) = cast("list[dict[str, Json]]", parent["subinterfaces"])
    assert edits
    assert item["trusted"] is True
    assert item["disabled"] is False


def test_override_false_hands_a_local_subinterface_back_writing_only_the_flag() -> None:
    stored = _ds(
        routedInterfaces=[
            _ge(override=True, subinterfaces=[{**STORED_SUB, "override": True}])
        ]
    )
    doc: Json = {
        "routedInterfaces": {"GE3": {"subinterfaces": {"1": {"override": False}}}}
    }
    profile = _ds(routedInterfaces=[_ge(subinterfaces=[PROFILE_SUB])])
    edits, _ = _read(stored, doc, profile)
    assert [(e.path.steps[-1], cast("Set", e).after) for e in edits] == [
        (FieldStep("override"), False)
    ]


ZSCALER_PROFILE: Final = _ds(
    zscaler={"config": {"enabled": False, "cloud": "p", "override": False}}
)


def test_a_stored_zscaler_config_without_override_runs_local() -> None:
    config = schema_of(EdgeZscaler).field("config_")
    assert layers.is_local(config, {"enabled": True, "cloud": "a"})
    assert not layers.is_local(config, {"enabled": True, "override": False})


def test_an_edge_cloud_change_on_a_local_zscaler_config_changes_only_cloud() -> None:
    stored = _ds(zscaler={"config": {"enabled": True, "cloud": "a"}})
    doc: Json = {"zscaler": {"config": {"cloud": "b"}}}
    edits, _ = _read(stored, doc, ZSCALER_PROFILE)
    assert _sets(edits) == {
        _at("zscaler", "config", "cloud"): "b",
        _at("zscaler", "config", "override"): True,
    }


def test_an_edge_reads_its_profile_through_its_model_block() -> None:
    facts = Facts(segments={GLOBAL[0]: SegmentFact(GLOBAL[3], GLOBAL[1], GLOBAL[2])})
    facts = replace(facts, models={100: "edge510"})
    stored: Json = {"segments": [ds_entry(GLOBAL)], "routedInterfaces": [STORED_GE]}
    profile: dict[str, Json] = {
        "deviceSettings": {
            "segments": [ds_entry(GLOBAL)],
            "routedInterfaces": [_ge(override=False, natDirect=False)],
            "models": {"edge510": {"routedInterfaces": [PROFILE_GE]}},
        }
    }
    units = {"deviceSettings": Unit("deviceSettings", 10, 5, stored, {})}
    documents: dict[str, Json] = {
        "deviceSettings": {"routedInterfaces": {"GE3": {"advertise": True}}}
    }
    plan = plan_configuration(
        "edge", 100, units, documents, facts, Context(), profile=profile
    )
    assert [f.rule for f in plan.findings if f.severity == "refusal"] == []
    steps: list[Any] = [step for each in plan.rounds for step in each]
    (step,) = steps
    (item,) = step.data["routedInterfaces"]
    assert item == {**TAKEN_GE, "advertise": True}


VISIBILITY_PROFILE: Final = _ds(lan={"visibility": {"mode": "IP", "override": True}})


def test_a_change_takes_an_inherited_lan_visibility_over_at_its_default() -> None:
    doc: Json = {"lan": {"visibility": {"override": True}}}
    _, saved = _read(_ds(lan={}), doc, VISIBILITY_PROFILE)
    assert is_dict(saved)
    assert saved["lan"] == {"visibility": {"mode": "MAC", "override": True}}


@pytest.mark.parametrize("flag", [True, False])
def test_null_hands_lan_visibility_back_by_removing_it(
    flag: bool,  # noqa: FBT001 (a parametrized flag)
) -> None:
    held: Json = {"mode": "MAC", "override": flag}
    stored = _ds(lan={"visibility": held})
    edits, _ = _read(stored, {"lan": {"visibility": None}}, VISIBILITY_PROFILE)
    assert edits == (Set(_at("lan", "visibility"), held, ABSENT),)


def test_null_on_a_lan_visibility_that_already_inherits_is_no_change() -> None:
    edits, _ = _read(_ds(lan={}), {"lan": {"visibility": None}}, VISIBILITY_PROFILE)
    assert edits == ()


def test_a_restatement_after_a_flag_turned_off_takes_the_section_over_equal_to_the_profile() -> (  # noqa: E501 (a test's name)
    None
):
    stored = _ds(lan={"visibility": {"mode": "IP", "override": True}})
    _, off = _read(
        stored, {"lan": {"visibility": {"override": False}}}, VISIBILITY_PROFILE
    )
    _, saved = _read(off, {"lan": {"visibility": {"mode": "IP"}}}, VISIBILITY_PROFILE)
    assert is_dict(saved)
    assert saved["lan"] == {"visibility": {"mode": "IP", "override": True}}


@pytest.mark.parametrize("held", [{"mode": "IP", "override": False}, {}])
def test_a_value_equal_to_the_profiles_takes_an_inheriting_section_over(
    held: Json,
) -> None:
    stored = _ds(lan={"visibility": held})
    doc: Json = {"lan": {"visibility": {"mode": "IP"}}}
    edits, _ = _read(stored, doc, VISIBILITY_PROFILE)
    assert _sets(edits)[_at("lan", "visibility", "override")] is True


@pytest.mark.parametrize("form", [None, "complete"])
@pytest.mark.parametrize(
    "held", [{"mode": "MAC", "override": False}, {"mode": "MAC", "override": True}]
)
def test_values_stated_with_the_flag_off_are_refused(
    held: Json, form: str | None
) -> None:
    stored = _ds(lan={"visibility": held})
    doc: Json = {"lan": {"visibility": {"mode": "IP", "override": False}}}
    if form is not None:
        exported = named(DS, stored, EDGE, profile=VISIBILITY_PROFILE)
        doc = {"_form": form, **cast("dict[str, Json]", exported), **doc}
    with pytest.raises(DocumentError) as raised:
        _ = _read(stored, doc, VISIBILITY_PROFILE)
    assert (raised.value.rule, raised.value.path) == (
        "flag_contradicts",
        _at("lan", "visibility", "override"),
    )
    assert "state the field as null to inherit" in str(raised.value.data["why"])


@pytest.mark.parametrize("form", [None, "complete"])
def test_the_flag_off_alone_hands_a_local_lan_visibility_back_by_removing_it(
    form: str | None,
) -> None:
    held: Json = {"mode": "MAC", "override": True}
    stored = _ds(lan={"visibility": held})
    doc: Json = {"lan": {"visibility": {"override": False}}}
    if form is not None:
        exported = named(DS, stored, EDGE, profile=VISIBILITY_PROFILE)
        doc = {"_form": form, **cast("dict[str, Json]", exported), **doc}
    edits, _ = _read(stored, doc, VISIBILITY_PROFILE)
    assert edits == (Set(_at("lan", "visibility"), held, ABSENT),)


@pytest.mark.parametrize("form", [None, "complete"])
@pytest.mark.parametrize(
    "held", [{"visibility": {"mode": "MAC", "override": False}}, {}]
)
def test_the_flag_off_alone_over_an_inheriting_lan_visibility_is_no_change(
    held: Json, form: str | None
) -> None:
    stored = _ds(lan=held)
    doc: Json = {"lan": {"visibility": {"override": False}}}
    if form is not None:
        exported = named(DS, stored, EDGE, profile=VISIBILITY_PROFILE)
        doc = {"_form": form, **cast("dict[str, Json]", exported), **doc}
    edits, _ = _read(stored, doc, VISIBILITY_PROFILE)
    assert edits == ()


EDGE_DIRECT_STORED: Final = _ds(
    segments=[_seg(edgeDirect={"enabled": True, "override": False})]
)
EDGE_DIRECT_PROFILE: Final = _ds(
    segments=[_seg(edgeDirect={"enabled": False, "override": False})]
)


def test_a_stale_edge_direct_restated_with_its_flag_false_is_no_change() -> None:
    doc: Json = {
        "segments": {"S0": {"edgeDirect": {"enabled": True, "override": False}}}
    }
    edits, _ = _read(EDGE_DIRECT_STORED, doc, EDGE_DIRECT_PROFILE)
    assert edits == ()


def _segment(saved: Json) -> dict[str, Json]:
    assert is_dict(saved)
    return cast("list[dict[str, Json]]", saved["segments"])[0]


def test_an_edge_direct_change_equal_to_a_stale_stored_copy_takes_it_over() -> None:
    doc: Json = {"segments": {"S0": {"edgeDirect": {"enabled": True}}}}
    _, saved = _read(EDGE_DIRECT_STORED, doc, EDGE_DIRECT_PROFILE)
    edge_direct = cast("dict[str, Json]", _segment(saved)["edgeDirect"])
    assert edge_direct["enabled"] is True
    assert edge_direct["override"] is True


NSD_A: Final = "a0000000-0000-4000-8000-00000000000a"
NSD_B: Final = "b0000000-0000-4000-8000-00000000000b"
SITE_ID: Final = "c0000000-0000-4000-8000-00000000000c"
SITE: Final[Json] = {
    "logicalId": SITE_ID,
    "data": {
        "enabled": True,
        "linkInternalLogicalId": "d0000000-0000-4000-8000-00000000000d",
    },
}


def _nsd(logical_id: str, **more: Json) -> dict[str, Json]:
    return {
        "logicalId": logical_id,
        "config": {"enabled": True, "useAllPublicWanLinks": True},
        **more,
    }


def _inheriting_edge_direct(*providers: Json) -> dict[str, Json]:
    return _ds(
        segments=[
            _seg(
                edgeDirect={
                    "enabled": True,
                    "override": False,
                    "provider": {"ref": "deviceSettings:edgeDirectNvs:provider"},
                    "providers": list(providers),
                }
            )
        ]
    )


def test_override_true_takes_edge_direct_over_with_the_edges_own_sites() -> None:
    stored = _inheriting_edge_direct(_nsd(NSD_A, sites=[SITE]), _nsd(NSD_B))
    profile = _inheriting_edge_direct(_nsd(NSD_A), _nsd(NSD_B))
    doc: Json = {"segments": {"S0": {"edgeDirect": {"override": True}}}}
    _, saved = _read(stored, doc, profile)
    edge_direct = cast("dict[str, Json]", _segment(saved)["edgeDirect"])
    assert edge_direct["override"] is True
    assert edge_direct["providers"] == [_nsd(NSD_A, sites=[SITE]), _nsd(NSD_B)]


def test_a_take_over_drops_sites_under_an_nsd_the_profile_no_longer_has() -> None:
    stored = _inheriting_edge_direct(_nsd(NSD_B, sites=[SITE]))
    profile = _inheriting_edge_direct(_nsd(NSD_A))
    doc: Json = {"segments": {"S0": {"edgeDirect": {"override": True}}}}
    _, saved = _read(stored, doc, profile)
    edge_direct = cast("dict[str, Json]", _segment(saved)["edgeDirect"])
    assert edge_direct["providers"] == [_nsd(NSD_A)]


def test_a_site_without_a_logical_id_is_added_beside_the_stored_ones() -> None:
    stored = _inheriting_edge_direct(_nsd(NSD_A, sites=[SITE]))
    profile = _inheriting_edge_direct(_nsd(NSD_A))
    added: Json = {
        "data": {
            "enabled": True,
            "linkInternalLogicalId": "e0000000-0000-4000-8000-00000000000e",
        }
    }
    doc: Json = {
        "segments": {
            "S0": {
                "edgeDirect": {
                    "override": True,
                    "providers": {NSD_A: {"sites": [SITE, added]}},
                }
            }
        }
    }
    _, saved = _read(stored, doc, profile)
    edge_direct = cast("dict[str, Json]", _segment(saved)["edgeDirect"])
    assert edge_direct["providers"] == [_nsd(NSD_A, sites=[SITE, added])]


CSS_SITE: Final[Json] = {
    "logicalId": SITE_ID,
    "data": {"ikeId": "edge@example.com", "ikeIdType": "FQDN", "pskType": "alpha"},
}
CSS_PROVIDER: Final[Json] = {"logicalId": "", "ref": "deviceSettings:css:provider"}


def _css(*sites: Json, override: bool) -> dict[str, Json]:
    css: Json = {
        "enabled": False,
        "override": override,
        "provider": CSS_PROVIDER,
        "sites": list(sites),
    }
    return _ds(segments=[_seg(css=css)])


def _css_of(saved: Json) -> Value:
    return _segment(saved).get("css", ABSENT)


@pytest.mark.parametrize("stated", [None, {"override": False}], ids=["null", "flag"])
def test_inheriting_css_writes_its_flag_off_and_keeps_the_edges_sites(
    stated: Json,
) -> None:
    stored = _css(CSS_SITE, override=True)
    doc: Json = {"segments": {"S0": {"css": stated}}}
    _, saved = _read(stored, doc, _css(override=False))
    assert _css_of(saved) == {
        **cast("dict[str, Json]", _segment(stored)["css"]),
        "override": False,
    }


def test_a_css_stored_with_its_flag_off_reads_as_inheriting() -> None:
    stored = _css(CSS_SITE, override=False)
    field = schema_of(DeviceSegment).field("css")
    assert not layers.is_local(field, _segment(stored)["css"])
    edits, _ = _read(stored, {"segments": {"S0": {"css": None}}}, _css(override=False))
    assert edits == ()


def test_taking_css_over_writes_its_flag_on_and_keeps_the_edges_sites() -> None:
    stored = _css(CSS_SITE, override=False)
    doc: Json = {"segments": {"S0": {"css": {"override": True}}}}
    _, saved = _read(stored, doc, _css(override=False))
    assert _css_of(saved) == {
        **cast("dict[str, Json]", _segment(stored)["css"]),
        "override": True,
    }


def _site_write(
    stored: Json,
    doc: Json,
    profile: Json,
    *,
    owns: Owns = (),
    before: Json | None = None,
) -> dict[str, Json]:
    facts = Facts(segments={0: SegmentFact(GLOBAL[3], "S0", GLOBAL[2])})
    reads: dict[str, RowRead] = {}
    if owns:
        reading = read_document(
            DS, doc, stored, owns=owns, ctx=Context(EDGE, profile=profile)
        )
        edits = plan_edits(DS, stored, reading, EDGE)
        payload = apply(DS, edits, stored, EDGE)
        reads["deviceSettings"] = RowRead(
            reading, edits, payload, None, stored, doc, None
        )
    plan = plan_configuration(
        "edge",
        100,
        {"deviceSettings": Unit("deviceSettings", 10, 5, stored, {})},
        {"deviceSettings": doc},
        facts,
        Context(),
        profile={"deviceSettings": profile},
        before=None if before is None else {"deviceSettings": before},
        reads=reads,
    )
    assert [f.rule for f in plan.findings if f.severity == "refusal"] == []
    (step,) = (step for each in plan.rounds for step in each)
    assert isinstance(step, ModuleStep)
    found = _segment(step.data)["edgeDirect"]
    assert is_dict(found)
    return found


@pytest.mark.parametrize("has_flag", [True, False])
def test_a_site_edit_writes_the_sites_with_their_ids_and_keeps_inheriting(
    *,
    has_flag: bool,
) -> None:
    another: Json = {
        "logicalId": "e0000000-0000-4000-8000-00000000000e",
        "data": {
            "enabled": True,
            "linkInternalLogicalId": "f0000000-0000-4000-8000-00000000000f",
        },
    }
    stored = _inheriting_edge_direct(_nsd(NSD_A, sites=[SITE, another]), _nsd(NSD_B))
    if not has_flag:
        direct = _segment(stored)["edgeDirect"]
        assert is_dict(direct)
        del direct["override"]
    profile = _inheriting_edge_direct(_nsd(NSD_A), _nsd(NSD_B))
    patch: Json = {
        "override": False,
        "providers": {NSD_A: {"sites": {SITE_ID: {"data": {"enabled": False}}}}},
    }
    doc: Json = {"segments": {"S0": {"edgeDirect": patch}}}

    sent = _site_write(stored, doc, profile)
    data = cast("dict[str, Json]", cast("dict[str, Json]", SITE)["data"])
    edited: Json = {"logicalId": SITE_ID, "data": {**data, "enabled": False}}
    assert sent["override"] is False
    assert sent["providers"] == [_nsd(NSD_A, sites=[edited, another]), _nsd(NSD_B)]

    edits, saved = _read(stored, doc, profile)
    written = document(DS, edits, stored, EDGE)
    assert written == {"segments": {"S0": {"edgeDirect": patch}}}
    assert _read(stored, written, profile)[1] == saved


def _site_data_patch(data: Json, *, replace_site: bool = False) -> Json:
    site: dict[str, Json] = {"data": data}
    if replace_site:
        site["_op"] = "replace"
    return {
        "segments": {
            "S0": {"edgeDirect": {"providers": {NSD_A: {"sites": {SITE_ID: site}}}}}
        }
    }


def _site_with(**data: Json) -> dict[str, Json]:
    return {
        "logicalId": SITE_ID,
        "data": {
            "linkInternalLogicalId": "d0000000-0000-4000-8000-00000000000d",
            **data,
        },
    }


@pytest.mark.parametrize(
    ("field", "before", "reset"),
    [
        ("enabled", False, True),
        ("useCustomSourceIp", True, False),
        ("customSourceIp", "192.0.2.8", ""),
        ("maxTunnelsPerIkeIdentity", 3, 1),
    ],
)
def test_removing_site_data_writes_the_default_and_preserves_site_ids(
    field: str, before: Json, reset: Json
) -> None:
    other: Json = {
        "logicalId": "f0000000-0000-4000-8000-00000000000f",
        "data": {
            "linkInternalLogicalId": "e0000000-0000-4000-8000-00000000000e",
        },
    }
    stored = _inheriting_edge_direct(
        _nsd(NSD_A, sites=[_site_with(**{field: before}), other])
    )
    profile = _inheriting_edge_direct(_nsd(NSD_A))

    sent = _site_write(stored, _site_data_patch({field: None}), profile)

    assert sent["override"] is False
    assert sent["providers"] == [
        _nsd(NSD_A, sites=[_site_with(**{field: reset}), other])
    ]


@pytest.mark.parametrize("replace_site", [False, True])
def test_replacing_a_sites_data_resets_only_the_omitted_stored_fields(
    *, replace_site: bool
) -> None:
    stored = _inheriting_edge_direct(
        _nsd(
            NSD_A,
            sites=[_site_with(useCustomSourceIp=True, customSourceIp="192.0.2.8")],
        )
    )
    profile = _inheriting_edge_direct(_nsd(NSD_A))
    data: Json = {"linkInternalLogicalId": "d0000000-0000-4000-8000-00000000000d"}
    doc = _site_data_patch(
        data if replace_site else {"_exact": data}, replace_site=replace_site
    )

    sent = _site_write(stored, doc, profile)

    assert sent["override"] is False
    assert sent["providers"] == [
        _nsd(NSD_A, sites=[_site_with(useCustomSourceIp=False, customSourceIp="")])
    ]


def test_an_owned_site_data_field_left_out_of_the_document_is_reset() -> None:
    stored = _inheriting_edge_direct(
        _nsd(NSD_A, sites=[_site_with(maxTunnelsPerIkeIdentity=3)])
    )
    profile = _inheriting_edge_direct(_nsd(NSD_A))
    before = _site_data_patch({"maxTunnelsPerIkeIdentity": 3})

    sent = _site_write(stored, _site_data_patch({}), profile, before=before)

    assert sent["override"] is False
    assert sent["providers"] == [
        _nsd(NSD_A, sites=[_site_with(maxTunnelsPerIkeIdentity=1)])
    ]


def test_deleting_a_site_data_attribute_in_a_draft_resets_it() -> None:
    stored = _inheriting_edge_direct(
        _nsd(NSD_A, sites=[_site_with(useCustomSourceIp=True)])
    )
    profile = _inheriting_edge_direct(_nsd(NSD_A))
    with edit_one(DeviceSettingsData, stored, layer="edge", profile=profile) as (
        edge,
        draft,
    ):
        direct = cast("Any", segment_entry(edge, "S0")).edge_direct
        del direct.stored.providers[0].sites[0].data.use_custom_source_ip

    sent = _site_write(stored, draft.as_document(EDGE_DS), profile)

    assert sent["override"] is False
    assert sent["providers"] == [
        _nsd(NSD_A, sites=[_site_with(useCustomSourceIp=False)])
    ]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("linkInternalLogicalId", "d0000000-0000-4000-8000-00000000000d"),
        ("interfaceLogicalName", "GE1"),
        ("innerCidrIp", "192.0.2.0"),
        ("innerCidrPrefix", 30),
        ("primaryTunnel", {"nvsPublicIp": "192.0.2.8"}),
        ("backupTunnel", {"nvsPublicIp": "192.0.2.9"}),
    ],
)
@pytest.mark.parametrize("replace_site", [False, True])
def test_a_site_data_field_without_a_reset_value_requires_a_replacement(
    field: str, value: Json, *, replace_site: bool
) -> None:
    stored = _inheriting_edge_direct(_nsd(NSD_A, sites=[_site_with(**{field: value})]))
    profile = _inheriting_edge_direct(_nsd(NSD_A))
    data: dict[str, Json] = {field: None}
    if replace_site:
        data = (
            {}
            if field == "linkInternalLogicalId"
            else {"linkInternalLogicalId": "d0000000-0000-4000-8000-00000000000d"}
        )

    with pytest.raises(DocumentError) as raised:
        _read(stored, _site_data_patch(data, replace_site=replace_site), profile)

    assert raised.value.rule == "not_expressible"
    assert raised.value.path.steps[-1] == FieldStep(field)
    assert "state a replacement or delete the site" in str(raised.value.data["why"])


def test_exact_tunnel_edits_can_omit_nested_fields() -> None:
    stored = _inheriting_edge_direct(
        _nsd(
            NSD_A,
            sites=[
                _site_with(
                    primaryTunnel={
                        "nvsPublicIp": "192.0.2.8",
                        "connectPeerName": "link",
                    }
                )
            ],
        )
    )
    profile = _inheriting_edge_direct(_nsd(NSD_A))
    tunnel: dict[str, Json] = {"nvsPublicIp": "192.0.2.8"}

    sent = _site_write(
        stored, _site_data_patch({"primaryTunnel": {"_exact": tunnel}}), profile
    )

    assert sent["providers"] == [_nsd(NSD_A, sites=[_site_with(primaryTunnel=tunnel)])]


def test_a_new_site_keeps_inheriting_and_writes_the_other_providers_sites() -> None:
    stored = _inheriting_edge_direct(_nsd(NSD_A, sites=[SITE]), _nsd(NSD_B))
    profile = _inheriting_edge_direct(_nsd(NSD_A), _nsd(NSD_B))
    added: dict[str, Json] = {
        "data": {
            "enabled": True,
            "linkInternalLogicalId": "e0000000-0000-4000-8000-00000000000e",
        },
    }
    doc: Json = {
        "segments": {
            "S0": {
                "edgeDirect": {
                    "providers": {
                        NSD_B: {"sites": {"+site": {"_op": "add", **added}}},
                    },
                },
            },
        },
    }

    sent = _site_write(stored, doc, profile)
    assert sent["override"] is False
    assert sent["providers"] == [_nsd(NSD_A, sites=[SITE]), _nsd(NSD_B, sites=[added])]


@pytest.mark.parametrize(
    ("override", "remove"),
    [(False, False), (True, False), (False, True)],
    ids=["inheriting", "takeover", "explicit site removal"],
)
def test_an_owned_section_site_addition_preserves_a_site_unless_removed(
    *, override: bool, remove: bool
) -> None:
    stored = _inheriting_edge_direct(_nsd(NSD_A, sites=[SITE]))
    profile = _inheriting_edge_direct(_nsd(NSD_A))
    added: dict[str, Json] = {
        "data": {
            "enabled": True,
            "linkInternalLogicalId": "e0000000-0000-4000-8000-00000000000e",
        },
    }
    sites: dict[str, Json] = {"+site": {"_op": "add", **added}}
    if remove:
        sites[SITE_ID] = {"_op": "delete"}
    doc: Json = {
        "segments": {
            "S0": {
                "edgeDirect": {
                    "override": override,
                    "providers": {NSD_A: {"sites": sites}},
                },
            },
        },
    }

    sent = _site_write(
        stored, doc, profile, owns=(parse_owned("segments[*].edgeDirect", DS, "edge"),)
    )
    assert sent["override"] is override
    expected: list[Json] = [added] if remove else [SITE, added]
    assert sent["providers"] == [_nsd(NSD_A, sites=expected)]


@pytest.mark.parametrize(
    "providers",
    [
        {NSD_A: {"config": {"enabled": False}}},
        {NSD_B: {"_op": "delete"}},
    ],
)
def test_a_provider_configuration_or_membership_edit_takes_over(
    providers: Json,
) -> None:
    stored = _inheriting_edge_direct(_nsd(NSD_A, sites=[SITE]), _nsd(NSD_B))
    profile = _inheriting_edge_direct(_nsd(NSD_A), _nsd(NSD_B))
    doc: Json = {"segments": {"S0": {"edgeDirect": {"providers": providers}}}}

    sent = _site_write(stored, doc, profile)
    assert sent["override"] is True
    assert isinstance(rows := sent["providers"], list)
    assert is_dict(first := rows[0])
    assert first["sites"] == [SITE]


NSD_C: Final = "e0000000-0000-4000-8000-00000000000e"
EDGE_DS: Final = UnitKey("deviceSettings", "edge")


def test_the_typed_section_inherits_when_its_override_is_absent() -> None:
    absent = SegmentEdgeDirect.model_validate({})
    assert not absent.override
    assert absent.model_dump(exclude_unset=True) == {}
    assert SegmentEdgeDirect.model_validate({"override": True}).override


def _return_setup() -> tuple[dict[str, Json], dict[str, Json]]:
    another: Json = {
        "logicalId": "f0000000-0000-4000-8000-00000000000f",
        "data": {
            "enabled": True,
            "linkInternalLogicalId": "f0000000-0000-4000-8000-00000000000a",
        },
    }
    stored = _inheriting_edge_direct(
        _nsd(NSD_A, sites=[SITE]), _nsd(NSD_C, sites=[another])
    )
    direct = _segment(stored)["edgeDirect"]
    assert is_dict(direct)
    direct.update(override=True, routeMapsVersion="4")
    profile = _inheriting_edge_direct(_nsd(NSD_B), _nsd(NSD_A))
    return stored, profile


@pytest.mark.parametrize("toggle", [None, {"override": False}, {"_exact": {}}])
def test_override_off_writes_shared_sites_with_their_ids(toggle: Json) -> None:
    stored, profile = _return_setup()

    sent = _site_write(stored, {"segments": {"S0": {"edgeDirect": toggle}}}, profile)

    assert sent["override"] is False
    assert sent["providers"] == [_nsd(NSD_A, sites=[SITE])]
    assert sent["routeMapsVersion"] == "4"


@pytest.mark.parametrize("toggle", [None, {"override": False}])
@pytest.mark.parametrize(
    "profile_section", [ABSENT, None, {}, {"providers": None}, {"providers": []}]
)
def test_override_off_removes_the_section_when_the_profile_has_no_providers(
    toggle: Json, profile_section: Value
) -> None:
    stored, _ = _return_setup()
    profile = (
        _ds()
        if isinstance(profile_section, Absent)
        else _ds(segments=[_seg(edgeDirect=profile_section)])
    )
    doc: Json = {"segments": {"S0": {"edgeDirect": toggle}}}

    edits, sent = _read(stored, doc, profile)

    assert "edgeDirect" not in _segment(sent)
    returned = _ds(segments=[_seg(edgeDirect={"routeMapsVersion": "4"})])
    assert not diff(DS, sent, returned, EDGE)
    assert check(DS, edits, sent, returned, EDGE).ok
    assert not check(DS, edits, sent, stored, EDGE).ok


def test_override_off_can_edit_a_shared_site() -> None:
    stored, profile = _return_setup()
    patch: Json = {
        "override": False,
        "providers": {NSD_A: {"sites": {SITE_ID: {"data": {"enabled": False}}}}},
    }

    sent = _site_write(stored, {"segments": {"S0": {"edgeDirect": patch}}}, profile)

    data = cast("dict[str, Json]", cast("dict[str, Json]", SITE)["data"])
    assert sent["providers"] == [
        _nsd(NSD_A, sites=[{"logicalId": SITE_ID, "data": {**data, "enabled": False}}])
    ]
    assert sent["override"] is False


def test_override_off_can_add_a_site_under_a_shared_provider() -> None:
    stored, profile = _return_setup()
    added: dict[str, Json] = {
        "data": {
            "enabled": True,
            "linkInternalLogicalId": "f0000000-0000-4000-8000-00000000000b",
        },
    }
    patch: Json = {
        "override": False,
        "providers": {NSD_A: {"sites": {"+site": {"_op": "add", **added}}}},
    }

    sent = _site_write(stored, {"segments": {"S0": {"edgeDirect": patch}}}, profile)

    assert sent["override"] is False
    assert sent["providers"] == [_nsd(NSD_A, sites=[SITE, added])]


def test_handing_back_an_owned_section_keeps_sites_when_adding_one() -> None:
    stored, profile = _return_setup()
    added: dict[str, Json] = {
        "data": {"linkInternalLogicalId": "f0000000-0000-4000-8000-00000000000b"}
    }
    patch: Json = {
        "override": False,
        "providers": {NSD_A: {"sites": {"+site": {"_op": "add", **added}}}},
    }
    doc: Json = {"segments": {"S0": {"edgeDirect": patch}}}
    owns = (parse_owned("segments[*].edgeDirect", DS, "edge"),)

    read = read_document(DS, doc, stored, owns=owns, ctx=Context(EDGE, profile=profile))

    sent = _segment(read.value)["edgeDirect"]
    assert is_dict(sent)
    assert sent["override"] is False
    assert sent["providers"] == [_nsd(NSD_A, sites=[SITE, added])]


def test_override_off_refuses_a_site_edit_for_a_profile_only_provider() -> None:
    stored, profile = _return_setup()
    patch: Json = {
        "override": False,
        "providers": {NSD_B: {"sites": [SITE]}},
    }
    doc: Json = {"segments": {"S0": {"edgeDirect": patch}}}

    with pytest.raises(DocumentError) as raised:
        _ = read_document(DS, doc, stored, ctx=Context(EDGE, profile=profile))
    assert raised.value.rule == "flag_contradicts"
    assert "read the inherited configuration" in str(raised.value.data["why"])


def test_draft_can_return_to_the_profile_and_edit_a_shared_site() -> None:
    stored, profile = _return_setup()
    with edit_one(DeviceSettingsData, stored, layer="edge", profile=profile) as (
        edge,
        draft,
    ):
        direct = cast("Any", segment_entry(edge, "S0")).edge_direct
        direct.inherit()
        assert not direct.is_local
        assert len(direct.stored.providers) == 1
        direct.stored.providers[0].sites[0].data.enabled = False

    doc = draft.as_document(EDGE_DS)
    _, saved = _read(stored, doc, profile)
    assert saved == draft.working(EDGE_DS)
    assert _site_write(stored, doc, profile) == _segment(saved)["edgeDirect"]


def test_an_absent_or_version_only_section_has_no_effective_value() -> None:
    stored = _ds(segments=[_seg(edgeDirect={"routeMapsVersion": "4"})])
    for value in (stored, _ds()):
        with edit_one(DeviceSettingsData, value, layer="edge") as (edge, _):
            direct = cast("Any", segment_entry(edge, "S0")).edge_direct
            assert effective_of(direct) is None


def test_paired_site_data_is_kept_on_the_edge_provider() -> None:
    stored = _inheriting_edge_direct(_nsd(NSD_A, sites=[SITE]))
    profile = _inheriting_edge_direct(_nsd(NSD_B), _nsd(NSD_A))
    field = schema_of(DeviceSegment).field("edge_direct")

    runs = _inherited(
        field, _segment(stored)["edgeDirect"], _segment(profile)["edgeDirect"]
    )

    assert is_dict(runs)
    assert runs["providers"] == [_nsd(NSD_B), _nsd(NSD_A, sites=[SITE])]


def _drawn_site(number: int, *, enabled: bool) -> dict[str, Json]:
    return {
        "logicalId": str(UUID(int=100 + number)),
        "data": {
            "enabled": enabled,
            "linkInternalLogicalId": str(UUID(int=200 + number)),
        },
    }


@PROPERTY_SETTINGS
@given(
    st.lists(st.lists(st.booleans(), min_size=1, max_size=4), min_size=1, max_size=4),
    st.data(),
)
def test_k1_a_site_only_edit_writes_kept_sites_and_stays_inheriting(
    enabled: list[list[bool]], data: st.DataObject
) -> None:
    profile_rows = [_nsd(str(UUID(int=i + 1))) for i in range(len(enabled))]
    site_rows = [
        [_drawn_site(4 * i + j, enabled=active) for j, active in enumerate(sites)]
        for i, sites in enumerate(enabled)
    ]
    edge_rows = [
        {**row, "sites": cast("Json", sites)}
        for row, sites in zip(profile_rows, site_rows, strict=True)
    ]
    i = data.draw(st.integers(0, len(edge_rows) - 1))
    j = data.draw(st.integers(0, len(site_rows[i]) - 1))
    active = not enabled[i][j]
    site = site_rows[i][j]
    provider_id = cast("str", edge_rows[i]["logicalId"])
    site_id = cast("str", site["logicalId"])
    stored = _inheriting_edge_direct(*edge_rows)
    profile = _inheriting_edge_direct(*profile_rows)
    doc: Json = {
        "segments": {
            "S0": {
                "edgeDirect": {
                    "providers": {
                        provider_id: {"sites": {site_id: {"data": {"enabled": active}}}}
                    }
                }
            }
        }
    }

    sent = _site_write(stored, doc, profile)

    site_rows[i][j] = _drawn_site(4 * i + j, enabled=active)
    judged()
    assert sent["override"] is False
    assert sent["providers"] == edge_rows


@PROPERTY_SETTINGS
@given(
    st.lists(st.lists(st.booleans(), min_size=1, max_size=4), min_size=1, max_size=4),
    st.integers(0, 3),
    st.integers(0, 3),
)
def test_k2_inherit_then_take_over_retains_sites_for_shared_providers(
    shared: list[list[bool]], edge_only: int, profile_only: int
) -> None:
    profile_rows = [
        _nsd(
            str(UUID(int=i + 1)),
            config={"enabled": False, "useAllPublicWanLinks": False},
        )
        for i in range(len(shared) + profile_only)
    ]
    site_rows = [
        [_drawn_site(4 * i + j, enabled=active) for j, active in enumerate(sites)]
        for i, sites in enumerate([*shared, *([[True]] * edge_only)])
    ]
    edge_rows = [
        _nsd(str(UUID(int=key)), sites=cast("Json", sites))
        for key, sites in zip(
            [*range(1, len(shared) + 1), *range(10, 10 + edge_only)],
            site_rows,
            strict=True,
        )
    ]
    stored = _inheriting_edge_direct(*edge_rows)
    direct = _segment(stored)["edgeDirect"]
    assert is_dict(direct)
    direct["override"] = True
    profile = _inheriting_edge_direct(*profile_rows)

    _, inheriting = _read(stored, {"segments": {"S0": {"edgeDirect": None}}}, profile)
    _, localized = _read(
        inheriting, {"segments": {"S0": {"edgeDirect": {"override": True}}}}, profile
    )

    direct = _segment(localized)["edgeDirect"]
    assert is_dict(direct)
    judged()
    assert direct["override"] is True
    assert direct["providers"] == [
        {**provider, "sites": site_rows[i]} if i < len(shared) else provider
        for i, provider in enumerate(profile_rows)
    ]


def test_a_lan_visibility_equal_to_a_stored_flag_false_copy_takes_it_over() -> None:
    stored = _ds(lan={"visibility": {"mode": "MAC", "override": False}})
    doc: Json = {"lan": {"visibility": {"mode": "MAC"}}}
    edits, saved = _read(stored, doc, VISIBILITY_PROFILE)
    assert _sets(edits) == {_at("lan", "visibility", "override"): True}
    assert is_dict(saved)
    assert saved["lan"] == {"visibility": {"mode": "MAC", "override": True}}


ZSCALER_STALE: Final = _ds(
    zscaler={"config": {"enabled": False, "cloud": "a", "override": False}}
)


def test_a_zscaler_cloud_equal_to_a_stale_stored_copy_takes_it_over() -> None:
    doc: Json = {"zscaler": {"config": {"cloud": "a"}}}
    _, saved = _read(ZSCALER_STALE, doc, ZSCALER_PROFILE)
    assert is_dict(saved)
    config = cast("dict[str, dict[str, Json]]", saved["zscaler"])["config"]
    assert config["cloud"] == "a"
    assert config["override"] is True


def _read_back(stored: dict[str, Json], profile: dict[str, Json]) -> tuple[Edit, ...]:
    exported = named(DS, stored, EDGE, profile=profile)
    edits, _ = _read(stored, exported, profile)
    return edits


@pytest.mark.parametrize(
    ("stored", "profile"),
    [
        (EDGE_DIRECT_STORED, EDGE_DIRECT_PROFILE),
        (
            _ds(lan={"visibility": {"mode": "MAC", "override": False}}),
            VISIBILITY_PROFILE,
        ),
        (_ds(lan={"visibility": {"mode": "MAC"}}), VISIBILITY_PROFILE),
        (ZSCALER_STALE, ZSCALER_PROFILE),
        (
            _ds(routedInterfaces=[{**STORED_GE, "l2": {"MTU": 1500}}]),
            _ds(routedInterfaces=[{**STORED_GE, "l2": {"MTU": 9000}}]),
        ),
        (
            _ds(routedInterfaces=[{**STORED_GE, "override": False}]),
            _ds(routedInterfaces=[PROFILE_GE]),
        ),
        (
            _ds(
                routedInterfaces=[
                    {k: v for k, v in STORED_GE.items() if k != "override"}
                ]
            ),
            _ds(routedInterfaces=[PROFILE_GE]),
        ),
        (
            _ds(
                routedInterfaces=[
                    _ge(
                        override=True,
                        subinterfaces=[
                            {k: v for k, v in STORED_SUB.items() if k != "override"}
                        ],
                    )
                ]
            ),
            _ds(routedInterfaces=[_ge(subinterfaces=[PROFILE_SUB])]),
        ),
    ],
    ids=[
        "edge direct",
        "lan visibility",
        "lan visibility without flag",
        "zscaler config",
        "routed parent mtu",
        "routed parent",
        "routed parent without flag",
        "subinterface without flag",
    ],
)
def test_an_exported_stale_inheriting_section_read_back_plans_nothing(
    stored: dict[str, Json], profile: dict[str, Json]
) -> None:
    assert _read_back(stored, profile) == ()


def test_an_inheriting_field_section_exports_its_flag_false() -> None:
    exported = named(DS, EDGE_DIRECT_STORED, EDGE, profile=EDGE_DIRECT_PROFILE)
    assert is_dict(exported)
    (segment,) = cast("list[dict[str, Json]]", exported["segments"])
    assert segment["edge_direct"] == {"override": False}


@pytest.mark.parametrize("has_flag", [True, False])
def test_an_inheriting_edge_exports_sites_and_writes_their_stored_ids(
    *, has_flag: bool
) -> None:
    stored = _inheriting_edge_direct(_nsd(NSD_A, sites=[SITE]), _nsd(NSD_B, sites=[]))
    profile = _inheriting_edge_direct(_nsd(NSD_A), _nsd(NSD_B))
    direct = _segment(stored)["edgeDirect"]
    assert is_dict(direct)
    direct.update(routeMaps=[{"name": "map"}], routeMapsVersion="4")
    if not has_flag:
        del direct["override"]

    doc = named(DS, stored, EDGE, profile=profile)

    exported = _segment(doc)["edge_direct"]
    shown = {
        "logical_id": SITE_ID,
        "data": {
            "link_internal_logical_id": "d0000000-0000-4000-8000-00000000000d",
        },
    }
    assert exported == {
        "override": False,
        "providers": [
            {"logical_id": NSD_A, "sites": [shown]},
            {"logical_id": NSD_B},
        ],
    }
    assert _read(stored, doc, profile) == ((), stored)

    assert is_dict(exported)
    providers = exported["providers"]
    assert isinstance(providers, list)
    provider = providers[0]
    assert is_dict(provider)
    sites = provider["sites"]
    assert isinstance(sites, list)
    row = sites[0]
    assert is_dict(row)
    site_data = row["data"]
    assert is_dict(site_data)
    site_data["enabled"] = False

    sent = _site_write(stored, doc, profile)
    site = cast("dict[str, Json]", SITE)
    data = cast("dict[str, Json]", site["data"])
    assert sent["override"] is False
    assert sent["providers"] == [
        _nsd(NSD_A, sites=[{**site, "data": {**data, "enabled": False}}]),
        _nsd(NSD_B, sites=[]),
    ]


def test_a_local_edge_exports_its_site_and_provider_configuration() -> None:
    stored = _inheriting_edge_direct(_nsd(NSD_A, sites=[SITE]))
    direct = _segment(stored)["edgeDirect"]
    assert is_dict(direct)
    direct["override"] = True

    profile = _inheriting_edge_direct(_nsd(NSD_A))
    exported = _segment(named(DS, stored, EDGE, profile=profile))["edge_direct"]

    assert is_dict(exported)
    assert exported["enabled"] is True
    assert "provider" not in exported
    providers = exported["providers"]
    assert isinstance(providers, list)
    row = providers[0]
    assert is_dict(row)
    assert row["config"] == {"enabled": True}
    sites = row["sites"]
    assert isinstance(sites, list)
    site = sites[0]
    assert is_dict(site)
    assert site["logical_id"] == SITE_ID


def test_a_stored_field_section_without_its_flag_inherits() -> None:
    visibility = DS.field("lan").node
    field = cast("Any", visibility).field("visibility")
    assert not layers.is_local(field, {"mode": "MAC"})


HA_BUILT: Final[dict[str, Json]] = {
    "interface": "",
    "enabled": False,
    "vmacoverride": False,
    "wanmacoverride": False,
    "haGracefulSwitchover": False,
    "haFailoverCount": 7.0,
    "preEmptSwitchover": False,
}


def test_an_edge_ha_built_from_a_fragment_holds_the_defaults_its_layer_fills() -> None:
    stored: Json = {"lan": {}, "segments": []}
    reading = read_document(DS, {"ha": {"interface": ""}}, stored, ctx=Context(EDGE))
    assert is_dict(reading.value)
    assert reading.value["ha"] == HA_BUILT


def test_a_built_object_given_its_layer_defaults_is_held_by_its_fragment() -> None:
    stored: Json = {"lan": {}, "segments": []}
    held = stated(DS, {"ha": {"interface": ""}}, stored, EDGE)
    built = Set(_at("ha"), ABSENT, HA_BUILT)
    assert fills_its_layer_defaults(DS, held, built, EDGE)
    other = Set(_at("ha"), ABSENT, {**HA_BUILT, "haFailoverCount": 9.0})
    assert not fills_its_layer_defaults(DS, held, other, EDGE)


CELL_STORED: Final = _ds(
    routedInterfaces=[
        {
            "name": "CELL1",
            "segmentId": -1,
            "disabled": True,
            "description": "edge copy",
            "cellular": {"simPin": "1234", "apn": "a", "password": "secret"},
            "addressing": {"type": "PPPOE", "username": "u", "password": "pw"},
        }
    ]
)
CELL_PROFILE: Final = _ds(
    routedInterfaces=[
        {
            "name": "CELL1",
            "segmentId": -1,
            "override": False,
            "addressing": {"type": "PPPOE"},
        }
    ]
)


def test_an_inheriting_routed_parent_exports_only_what_the_edge_keeps() -> None:
    exported = named(DS, CELL_STORED, EDGE, profile=CELL_PROFILE)
    assert is_dict(exported)
    assert exported["routed_interfaces"] == [
        {
            "name": "CELL1",
            "override": False,
            "addressing": {"username": "u", "password": "***"},
        }
    ]
    assert _read_back(CELL_STORED, CELL_PROFILE) == ()


def test_an_inheriting_item_exports_its_identity_id() -> None:
    item_id = "00000000-0000-4000-8000-0000000000c1"
    stored: Json = {
        "items": [{"name": "a", "override": False, "id": item_id, "note": "x"}]
    }
    exported = named(
        schema_of(Holder), stored, Scope(layer="edge", module="deviceSettings")
    )
    assert is_dict(exported)
    items = exported["items"]
    assert isinstance(items, list)
    first = items[0]
    assert is_dict(first)
    assert first["id_"] == item_id


SUB_STORED: Final = _ds(
    routedInterfaces=[
        _ge(
            override=False,
            subinterfaces=[
                _sub(
                    trusted=False,
                    advertise=True,
                    disabled=True,
                    v6Detail={"trusted": True, "rpf": "SPECIFIC"},
                )
            ],
        )
    ]
)


def test_an_inheriting_subinterface_exports_all_but_what_it_inherits() -> None:
    profile = _ds(routedInterfaces=[_ge(subinterfaces=[PROFILE_SUB])])
    exported = named(DS, SUB_STORED, EDGE, profile=profile)
    assert is_dict(exported)
    (parent,) = cast("list[dict[str, Json]]", exported["routed_interfaces"])
    (sub,) = cast("list[dict[str, Json]]", parent["subinterfaces"])
    assert set(sub) == {
        "subinterface_id",
        "subinterface_type",
        "disabled",
        "override",
    }
    assert sub["override"] is False
    assert sub["disabled"] is True
    assert _read_back(SUB_STORED, profile) == ()


def test_a_subinterface_under_a_taken_over_parent_exports_as_stored() -> None:
    (parent,) = cast("list[dict[str, Json]]", SUB_STORED["routedInterfaces"])
    stored = _ds(routedInterfaces=[{**parent, "override": True}])
    profile = _ds(routedInterfaces=[_ge(subinterfaces=[PROFILE_SUB])])
    exported = named(DS, stored, EDGE, profile=profile)
    assert is_dict(exported)
    (shown,) = cast("list[dict[str, Json]]", exported["routed_interfaces"])
    (sub,) = cast("list[dict[str, Json]]", shown["subinterfaces"])
    assert sub["advertise"] is True
    assert sub["v6_detail"] == {"trusted": True}
    assert _read_back(stored, profile) == ()


KEPT_ABSENT_CASES: Final = [
    (
        _ds(routedInterfaces=[{"name": "CELL1", "segmentId": -1}]),
        _ds(
            routedInterfaces=[
                {
                    "name": "CELL1",
                    "v6Detail": {"addressing": {"netmask": "a38", "tag": "t"}},
                }
            ]
        ),
        "CELL1",
    ),
    (
        _ds(routedInterfaces=[{"name": "LAG1", "segmentId": -1}]),
        _ds(
            routedInterfaces=[
                {"name": "LAG1", "addressing": {"netmask": None, "gateway": "g"}}
            ]
        ),
        "LAG1",
    ),
]


@pytest.mark.parametrize(
    ("stored", "profile", "name"), KEPT_ABSENT_CASES, ids=["cell v6", "lag gateway"]
)
def test_a_kept_path_the_edge_lacks_is_not_taken_from_the_profile(
    stored: dict[str, Json], profile: dict[str, Json], name: str
) -> None:
    assert _read_back(stored, profile) == ()
    doc: Json = {"routedInterfaces": {name: {"override": False}}}
    edits, _ = _read(stored, doc, profile)
    assert edits == ()


def test_a_take_over_starts_from_the_default_not_the_profile_item() -> None:
    stored = _ds(
        routedInterfaces=[
            {"name": "LAG1", "segmentId": -1, "addressing": {"cidrIp": "10.0.0.1"}}
        ]
    )
    profile = _ds(
        routedInterfaces=[
            {
                "name": "LAG1",
                "segmentId": -1,
                "description": "from profile",
                "addressing": {"type": "STATIC", "gateway": "g", "cidrIp": "1.1.1.1"},
            }
        ]
    )
    doc: Json = {"routedInterfaces": {"LAG1": {"advertise": True}}}
    _, saved = _read(stored, doc, profile)
    assert is_dict(saved)
    (item,) = cast("list[dict[str, Json]]", saved["routedInterfaces"])
    assert item["override"] is True
    assert item["advertise"] is True
    assert "description" not in item
    assert item["addressing"] == {"cidrIp": None}


_SLAVES: Final[list[Json]] = [{"name": "GE1"}, {"name": "GE2"}]


def _lag(**fields: Json) -> dict[str, Json]:
    return {"name": "LAG1", "segmentId": -1, "l2": {}, "lacp": {}, **fields}


def test_restating_an_inheriting_lags_slave_interfaces_at_the_edge_plans_nothing() -> (
    None
):
    stored = _ds(routedInterfaces=[_lag(slaveInterfaces=_SLAVES)])
    profile = _ds(routedInterfaces=[_lag()])
    doc: Json = {
        "routedInterfaces": {"LAG1": {"slaveInterfaces": {'"GE2"': {"name": "GE2"}}}}
    }
    edits, _ = _read(stored, doc, profile)
    assert edits == ()


def test_an_inheriting_lags_new_slave_interface_leaves_its_flag_alone() -> None:
    stored = _ds(routedInterfaces=[_lag(slaveInterfaces=_SLAVES)])
    profile = _ds(routedInterfaces=[_lag()])
    doc: Json = {
        "routedInterfaces": {"LAG1": {"slaveInterfaces": {'"GE3"': {"name": "GE3"}}}}
    }
    _, after = _read(stored, doc, profile)
    assert after == _ds(
        routedInterfaces=[
            _lag(slaveInterfaces=[*_SLAVES, {"name": "GE3"}]),
        ]
    )


@pytest.mark.parametrize(
    "held", [{"mode": "IP"}, {"mode": "IP", "override": False}, {"override": False}]
)
def test_an_inheriting_lan_visibility_exports_its_flag_off_alone(held: Json) -> None:
    stored = _ds(lan={"visibility": held})
    exported = cast(
        "dict[str, Any]", named(DS, stored, EDGE, profile=VISIBILITY_PROFILE)
    )
    assert exported["lan"]["visibility"] == {"override": False}
    edits, _ = _read(stored, exported, VISIBILITY_PROFILE)
    assert edits == ()
