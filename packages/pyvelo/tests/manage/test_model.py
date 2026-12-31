import copy
import json
import re
from datetime import timedelta
from ipaddress import IPv4Network
from typing import Annotated, Any, Final, Literal, cast, get_args

import pytest
import yaml
from model_problems import problems
from pydantic import AfterValidator, BaseModel, TypeAdapter, ValidationError
from pydantic_core import PydanticCustomError
from pyvelo.core.json import Json, is_dict
from pyvelo.manage.flatten import flatten, render_path
from pyvelo.manage.load import validation_problems
from pyvelo.manage.model import (
    RESOURCES,
    AddressGroup,
    Edge,
    Profile,
    ResourceKey,
    Target,
    json_schemas,
)
from pyvelo.manage.model.common import (
    Duration,
    SortedSet,
    UserModel,
    lan_ports,
    refuse,
)
from pyvelo.manage.model.edge_overrides import AnyRoutedOverride
from pyvelo.manage.model.policy import (
    DEFAULT_RULES,
    PolicyAction,
    PolicyMatch,
    PolicyRoutes,
    Steering,
)
from pyvelo.manage.model.profile import Access, Interface, RoutedLan, RoutedWan, Trunk
from pyvelo.manage.model.target import LIST_FIELDS, NamedObjects
from pyvelo.manage.model.vlan import DhcpServer, PerEdge
from pyvelo.manage.ownership import Kind
from pyvelo.manage.problems import Problem
from schedule_helpers import HUB_AND_SPOKES

KINDS: dict[str, type[BaseModel]] = {
    "Target": Target,
    "AddressGroup": AddressGroup,
    "Profile": Profile,
    "Edge": Edge,
}


def load(name: str) -> dict[str, Any]:
    return cast("dict[str, Any]", yaml.safe_load((HUB_AND_SPOKES / name).read_text()))


def refused(model: type[BaseModel], data: dict[str, Any]) -> str:
    with pytest.raises(ValidationError) as caught:
        model.model_validate(data)
    return str(caught.value)


def spoke_with(**action: Any) -> dict[str, Any]:
    data = load("profiles/ut1-spoke.yaml")
    data["segments"]["Global Segment"]["business_policy"][0]["action"].update(action)
    return data


@pytest.mark.parametrize(
    "name",
    sorted(str(p.relative_to(HUB_AND_SPOKES)) for p in HUB_AND_SPOKES.rglob("*.yaml")),
)
def test_hub_and_spokes_file_validates(name: str) -> None:
    data = load(name)
    resource = KINDS[data["kind"]].model_validate(data)
    assert (
        resource.model_dump(mode="json", exclude_defaults=True)["name"]
        == (data["name"])
    )


def test_spoke_profile_reads_as_written() -> None:
    profile = Profile.model_validate(load("profiles/ut1-spoke.yaml"))
    assert profile.vlans[20].dhcp == DhcpServer(mode="server", lease=timedelta(hours=4))
    trunk = profile.models["edge6X0"].interfaces["GE2"]
    assert trunk.model_dump(mode="json") == {
        "mode": "trunk",
        "vlans": [10, 20, 30],
        "untagged": "drop",
    }
    assert flatten(profile).leaves[("vlans", "10", "dhcp")] == {
        "mode": "server",
        "lease": "24h",
        "options": [],
    }


def test_json_schemas_cover_each_kind_with_field_docs() -> None:
    schemas = json_schemas()
    assert set(schemas) == {"Target", "AddressGroup", "ServiceGroup", "Profile", "Edge"}
    texts = {kind: repr(schema) for kind, schema in schemas.items()}
    edge = cast("dict[str, Any]", schemas["Edge"])
    assert edge["properties"]["profile"]["description"]
    assert edge["properties"]["model"]["description"]
    assert all("description" in text for text in texts.values())


def schema_at(schema: Json, *keys: str) -> Json:
    for key in keys:
        assert is_dict(schema)
        schema = schema[key]
    return schema


def test_json_schemas_never_allow_or_suggest_null() -> None:
    schemas = json_schemas()
    assert "null" not in json.dumps(schemas)
    vpn = schema_at(schemas["Profile"], "$defs", "Segment", "properties", "vpn")
    assert vpn == {
        "$ref": "#/$defs/Vpn",
        "description": "Branch-to-branch and hub VPN; present turns VPN on.",
    }


def test_json_schemas_state_the_vlan_ids_a_map_may_have_as_keys() -> None:
    schemas = json_schemas()
    for kind, *at in (
        ("Profile", "properties", "vlans"),
        ("Edge", "properties", "vlans"),
        ("Edge", "properties", "local_vlans"),
        ("Edge", "$defs", "EdgeOverrides", "properties", "vlans"),
    ):
        vlans = schema_at(schemas[kind], *at)
        assert is_dict(vlans)
        assert "propertyNames" not in vlans
        assert vlans["additionalProperties"] is False
        patterns = vlans["patternProperties"]
        assert is_dict(patterns)
        [pattern] = patterns
        taken = [n for n in range(5001) if re.search(pattern, str(n))]
        assert taken == list(range(1, 4095))
        assert not re.search(pattern, "010")


NO_VLAN_ID: Final = "is not a VLAN ID; write a number from 1 to 4094"


@pytest.mark.parametrize(
    "value", [True, "corp", "010", "1_0", 10.0, 0, 4095, "5000", "10\n", "\u0661"]
)
def test_what_is_no_vlan_id_is_refused(value: object) -> None:
    with pytest.raises(ValidationError, match=NO_VLAN_ID):
        _ = Access.model_validate({"mode": "access", "vlan": value})


def vlan(name: str, segment: str = "Global Segment") -> dict[str, Json]:
    return {
        "name": name,
        "segment": segment,
        "addressing": {"mode": "per_edge"},
        "advertise": True,
    }


def with_vlans(**vlans: Json) -> dict[str, Json]:
    keyed = {key.removeprefix("v"): each for key, each in vlans.items()}
    return {"kind": "Profile", "name": "p", "vlans": keyed}


def test_vlans_are_keyed_by_their_id_as_a_number() -> None:
    profile = Profile.model_validate(with_vlans(v10=vlan("corp")))
    [vlan_id] = profile.vlans
    assert (vlan_id, type(vlan_id)) == (10, int)
    dumped = profile.model_dump(mode="json")
    assert list(dumped["vlans"]) == ["10"]
    assert Profile.model_validate(dumped) == profile


@pytest.mark.parametrize("key", ["corp", "010", "4095"])
def test_a_vlan_under_a_key_that_is_no_vlan_id_is_one_problem_at_its_path(
    key: str,
) -> None:
    data = with_vlans() | {"vlans": {key: vlan("corp")}}
    assert problems(Profile, data) == [
        f"{render_path(('vlans', key))}: {key} {NO_VLAN_ID}"
    ]


@pytest.mark.parametrize("name", [None, ""], ids=["left out", "empty"])
def test_a_vlan_needs_a_name(name: str | None) -> None:
    stated: Json = {
        k: v for k, v in (vlan("") | {"name": name}).items() if v is not None
    }
    [problem] = problems(Profile, with_vlans(v10=stated))
    assert problem.startswith("vlans.10.name: ")


@pytest.mark.parametrize(("first", "second"), [("corp", "CORP"), ("CORP", "corp")])
def test_one_vlan_name_twice_in_a_segment_is_refused(first: str, second: str) -> None:
    data = with_vlans(v20=vlan(second), v10=vlan(first))
    assert problems(Profile, data) == [
        (
            f"vlans.20.name: VLAN 10 and VLAN 20 are both named {first} in Global"
            " Segment; give each its own name"
        )
    ]


def test_one_vlan_name_in_two_segments_is_accepted() -> None:
    data = with_vlans(v10=vlan("corp"), v20=vlan("corp", "Guest"))
    data["segments"] = {"Guest": {}}
    assert [v.name for v in Profile.model_validate(data).vlans.values()] == [
        "corp",
        "corp",
    ]


def test_unknown_port_in_model_section_refused() -> None:
    data = load("profiles/ut1-hub.yaml")
    data["models"]["edge6X0"]["interfaces"]["GE9"] = {"mode": "disabled"}
    message = refused(Profile, data)
    assert "models.edge6X0.interfaces" in message
    assert "unknown GE9" in message


def test_missing_port_in_model_section_refused() -> None:
    data = load("profiles/ut1-hub.yaml")
    del data["models"]["edge6X0"]["interfaces"]["SFP2"]
    message = refused(Profile, data)
    assert "models.edge6X0.interfaces" in message
    assert "missing SFP2" in message


def test_usb_port_in_model_section_refused() -> None:
    data = load("profiles/ut1-hub.yaml")
    data["models"]["edge6X0"]["interfaces"]["USB1"] = {"mode": "disabled"}
    assert "unknown USB1" in refused(Profile, data)


def test_edge_missing_port_refused() -> None:
    data = load("edges/ut1-spoke-1.yaml")
    del data["interfaces"]["GE5"]
    message = refused(Edge, data)
    assert "interfaces" in message
    assert "missing GE5" in message


def test_routed_mode_on_a_switched_only_port_refused() -> None:
    data = load("profiles/ut1-spoke.yaml")
    ports = {port: {"mode": "disabled"} for port in lan_ports("edge500")}
    wan = {"mode": "wan", "addressing": "dhcp", "advertise": False}
    data["models"]["edge500"] = {"interfaces": {**ports, "LAN1": wan}}
    message = refused(Profile, data)
    assert "models.edge500.interfaces.LAN1" in message
    assert "LAN1 cannot be routed; use mode access, trunk or disabled" in message


def test_trunk_naming_unknown_vlan_refused() -> None:
    data = load("profiles/ut1-spoke.yaml")
    data["models"]["edge6X0"]["interfaces"]["GE2"]["vlans"] = [10, 40]
    message = refused(Profile, data)
    assert "models.edge6X0.interfaces.GE2.vlans" in message
    assert "unknown VLAN 40;" in message


def test_untagged_outside_trunk_vlans_refused() -> None:
    data = load("profiles/ut1-spoke.yaml")
    data["models"]["edge6X0"]["interfaces"]["GE2"] = {
        "mode": "trunk",
        "vlans": [10, 30],
        "untagged": 20,
    }
    message = refused(Profile, data)
    assert "models.edge6X0.interfaces.GE2.trunk\n  untagged: 20 is not" in message


@pytest.mark.parametrize(
    ("untagged", "problem"),
    [
        (
            "corp",
            "corp is not drop or a VLAN ID; write drop or a number from 1 to 4094",
        ),
        (40, "40 is not one of the trunk's vlans; write drop or one of 10, 20"),
    ],
)
def test_an_untagged_vlan_the_trunk_cannot_have_is_one_problem(
    untagged: Json, problem: str
) -> None:
    trunk: Json = {"mode": "trunk", "vlans": [10, 20], "untagged": untagged}
    assert problems(Trunk, trunk) == [f"untagged: {problem}"]


def test_a_trunk_lists_its_vlans_in_the_order_of_their_ids() -> None:
    trunk = Trunk.model_validate({"mode": "trunk", "vlans": [10, 2, "30"]})
    assert trunk.vlans == (2, 10, 30)


def test_a_vlan_listed_twice_on_a_trunk_is_refused() -> None:
    assert problems(Trunk, {"mode": "trunk", "vlans": [10, "10"]}) == [
        "vlans: listed more than once: 10; list each once"
    ]


def test_repeated_firewall_rule_name_within_a_segment_refused() -> None:
    data = load("profiles/ut1-spoke.yaml")
    rules = data["segments"]["Global Segment"]["firewall"]
    rules.append(copy.deepcopy(rules[0]))
    message = refused(Profile, data)
    assert 'segments["Global Segment"].firewall' in message
    assert "block-x" in message


def test_a_problem_under_a_quoted_key_is_located_by_its_path() -> None:
    data = load("profiles/ut1-spoke.yaml")
    rules = data["segments"]["Global Segment"]["firewall"]
    rules.append(dict(rules[0]))
    with pytest.raises(ValidationError) as caught:
        Profile.model_validate(data)
    [problem] = validation_problems(caught.value, None, Profile)
    assert problem.location == 'segments["Global Segment"].firewall'
    assert problem.message.endswith("is used more than once; give each its own")


def test_a_wan_port_stating_a_segment_refused() -> None:
    data = load("profiles/ut1-hub.yaml")
    data["models"]["edge6X0"]["interfaces"]["GE3"]["segment"] = "Global Segment"
    message = refused(Profile, data)
    assert "models.edge6X0.interfaces.GE3" in message
    assert "segment" in message


def test_a_lan_port_without_a_segment_is_in_the_global_segment() -> None:
    data = load("profiles/ut1-hub.yaml")
    del data["models"]["edge6X0"]["interfaces"]["GE4"]["segment"]
    port = Profile.model_validate(data).models["edge6X0"].interfaces["GE4"]
    assert port.model_dump(mode="json", exclude_defaults=True) == {
        "mode": "lan",
        "addressing": "static",
        "advertise": True,
    }
    assert isinstance(port, RoutedLan)
    assert port.segment == "Global Segment"


PORT: Final[TypeAdapter[Interface]] = TypeAdapter(Interface)
OVERRIDE: Final[TypeAdapter[AnyRoutedOverride]] = TypeAdapter(AnyRoutedOverride)
SIDE_SETTINGS: Final = ("nat_direct", "edge_to_edge_encryption", "underlay_accounting")
LAN_PORT: Final[dict[str, Json]] = {
    "mode": "lan",
    "addressing": "static",
    "advertise": True,
}
WAN_PORT: Final[dict[str, Json]] = {
    "mode": "wan",
    "addressing": "static",
    "advertise": True,
}
ADDRESSED: Final[dict[str, Json]] = {
    "address": "192.0.2.2/30",
    "gateway": "192.0.2.1",
}


@pytest.mark.parametrize(("port", "usual"), [(LAN_PORT, False), (WAN_PORT, True)])
def test_a_port_takes_the_usual_settings_of_its_side(
    port: dict[str, Json], *, usual: bool
) -> None:
    found = PORT.validate_python(port)
    assert isinstance(found, RoutedLan | RoutedWan)
    assert found.nat_direct is usual
    assert found.edge_to_edge_encryption is usual
    assert found.underlay_accounting is usual


@pytest.mark.parametrize(("model", "own"), [(PORT, {}), (OVERRIDE, ADDRESSED)])
@pytest.mark.parametrize(("port", "usual"), [(LAN_PORT, False), (WAN_PORT, True)])
@pytest.mark.parametrize("setting", SIDE_SETTINGS)
def test_a_dump_without_defaults_states_only_what_differs_from_its_side[Port](
    model: TypeAdapter[Port],
    own: dict[str, Json],
    port: dict[str, Json],
    setting: str,
    *,
    usual: bool,
) -> None:
    least = port | own
    for value, dumped in ((usual, least), (not usual, least | {setting: not usual})):
        found = model.validate_python(least | {setting: value})
        assert model.dump_python(found, mode="json", exclude_defaults=True) == dumped
        assert model.validate_python(dumped) == found
        assert model.dump_python(found, mode="json")[setting] is value


def test_a_port_states_its_source_check_in_one_field() -> None:
    assert RoutedWan.model_validate(WAN_PORT).rpf == "specific"
    assert RoutedWan.model_validate(WAN_PORT | {"rpf": "loose"}).rpf == "loose"
    assert problems(RoutedWan, WAN_PORT | {"rpf": "strict"}) == [
        "rpf: Input should be 'specific', 'loose' or 'disabled'"
    ]


def test_the_schema_tells_a_wan_from_a_lan_port_by_its_mode() -> None:
    for kind, name in (("Profile", "Routed{}"), ("Edge", "Routed{}Override")):
        defs = cast("dict[str, Any]", json_schemas()[kind])["$defs"]
        for mode, other, usual in (("wan", "segment", True), ("lan", "overlay", False)):
            port = defs[name.format(mode.title())]
            assert port["required"] == ["mode", "addressing", "advertise"]
            assert port["additionalProperties"] is False
            assert port["properties"]["mode"]["const"] == mode
            assert other not in port["properties"]
            for setting in SIDE_SETTINGS:
                assert port["properties"][setting]["default"] is usual


def test_neighbor_inbound_naming_no_filter_refused() -> None:
    data = load("edges/ut1-hub-1.yaml")
    bgp = data["segments"]["Global Segment"]["bgp"]
    bgp["neighbors"]["192.0.2.1"]["inbound"] = ["allow-lab"]
    message = refused(Edge, data)
    assert 'segments["Global Segment"].bgp.neighbors["192.0.2.1"].inbound' in message
    assert "allow-lab" in message


def test_gateway_outside_address_network_refused() -> None:
    data = load("edges/ut1-hub-1.yaml")
    data["interfaces"]["GE4"]["gateway"] = "198.51.100.1"
    assert "interfaces.GE4.gateway" in refused(Edge, data)


def test_per_edge_vlan_states_its_prefix_length() -> None:
    assert PerEdge(mode="per_edge").prefix_length == 24
    data = load("profiles/ut1-spoke.yaml")
    for length in (0, 33):
        data["vlans"][10]["addressing"]["prefix_length"] = length
        assert "prefix_length" in refused(Profile, data)


def test_zero_lease_refused() -> None:
    data = load("profiles/ut1-spoke.yaml")
    data["vlans"][10]["dhcp"]["lease"] = 0
    assert "lease" in refused(Profile, data)


@pytest.mark.parametrize("text", ["1:30", "0h", "-4h", "4w", True])
def test_duration_refuses_other_forms(text: object) -> None:
    with pytest.raises(ValidationError):
        TypeAdapter(Duration).validate_python(text)


@pytest.mark.parametrize(
    ("written", "seconds", "shown"),
    [("4h", 14400, "4h"), (14400, 14400, "4h"), ("90m", 5400, "90m"), (45, 45, "45s")],
)
def test_duration_round_trips(written: object, seconds: int, shown: str) -> None:
    adapter = TypeAdapter(Duration)
    value = adapter.validate_python(written)
    assert value == timedelta(seconds=seconds)
    assert adapter.dump_python(value, mode="json") == shown
    assert adapter.validate_python(shown) == value


def test_sorted_set_sorts_and_refuses_duplicates() -> None:
    adapter = TypeAdapter(SortedSet[IPv4Network])
    assert adapter.validate_python(["10.2.0.0/16", "10.1.0.0/16"]) == (
        IPv4Network("10.1.0.0/16"),
        IPv4Network("10.2.0.0/16"),
    )
    with pytest.raises(ValidationError, match=r"10\.1\.0\.0/16"):
        adapter.validate_python(["10.1.0.0/16", "10.1.0.0/16"])


def test_a_targets_lists_default_empty() -> None:
    target = Target.model_validate(load("target.yaml"))
    assert (target.retire, target.stop_managing) == (NamedObjects(), NamedObjects())
    assert target.lists() == {"retire": frozenset(), "stop_managing": frozenset()}


def test_retire_lists_are_sorted_sets() -> None:
    retire = NamedObjects.model_validate(
        {
            "profiles": ["b", "a"],
            "edges": ["e-1"],
            "address_groups": ["servers"],
            "service_groups": ["web"],
        }
    )
    assert retire.profiles == ("a", "b")
    assert retire.keys() == {
        ResourceKey("Profile", "a"),
        ResourceKey("Profile", "b"),
        ResourceKey("Edge", "e-1"),
        ResourceKey("AddressGroup", "servers"),
        ResourceKey("ServiceGroup", "web"),
    }
    with pytest.raises(ValidationError, match="a"):
        NamedObjects.model_validate({"profiles": ["a", "a"]})


def test_every_kind_can_be_listed() -> None:
    assert LIST_FIELDS.keys() == RESOURCES.keys()
    names = [field.name for field in LIST_FIELDS.values()]
    assert set(names) == NamedObjects.model_fields.keys()
    listed = NamedObjects.model_validate({name: [f"a-{name}"] for name in names})
    assert listed.keys() == {
        ResourceKey(kind, f"a-{field.name}") for kind, field in LIST_FIELDS.items()
    }


def test_markers_reach_flatten() -> None:
    edge = flatten(Edge.model_validate(load("edges/ut1-hub-1.yaml")))
    assert edge.fixed == frozenset({("model",)})
    group = flatten(
        AddressGroup.model_validate(load("objects/address-groups/ut1-dc-servers.yaml"))
    )
    assert group.leaves[("prefixes", "10.99.0.0/16")] is True
    hub = flatten(Profile.model_validate(load("profiles/ut1-hub.yaml")))
    assert hub.left == frozenset({("segments", "Global Segment", "default_rules")})


def test_interface_modes_are_required_in_the_schema() -> None:
    defs = cast("dict[str, Any]", json_schemas()["Profile"])["$defs"]
    for name in ("Access", "Trunk", "RoutedWan", "RoutedLan", "Disabled"):
        assert "mode" in defs[name]["required"]


def test_a_policy_action_states_its_defaults() -> None:
    action = PolicyAction(priority="high")
    assert action.model_dump(mode="json") == {
        "priority": "high",
        "service_class": "transactional",
        "routes": {"internet": "multi-path", "edges": "multi-path", "nsds": "direct"},
        "backhaul_hubs": [],
        "steering": {
            "mode": "auto",
            "transport_group": None,
            "port": None,
            "subinterface": None,
            "loss_pct": None,
            "jitter_ms": None,
        },
        "scope": "any",
    }
    assert PolicyMatch(category="Web").ip_version == "both"


def test_application_and_category_together_refused() -> None:
    assert problems(PolicyMatch, {"application": "Salesforce", "category": "Web"}) == [
        "give an application or a category, not both"
    ]


def test_a_prefix_destination_on_both_ip_versions_refused() -> None:
    assert problems(PolicyMatch, {"destination": "10.98.0.0/16"}) == [
        "an IPv4 prefix destination needs ip_version ipv4"
    ]


def test_a_prefix_destination_on_ipv4_and_a_group_on_both_allowed() -> None:
    PolicyMatch.model_validate({"destination": "10.98.0.0/16", "ip_version": "ipv4"})
    PolicyMatch.model_validate({"destination": {"address_group": "dc"}})


def test_a_match_of_nothing_is_any_traffic() -> None:
    found = PolicyMatch.model_validate({"ip_version": "ipv4"})
    assert (found.application, found.category, found.destination) == (None,) * 3


def test_transport_group_and_port_together_refused() -> None:
    assert problems(
        Steering,
        {"mode": "preferred", "transport_group": "public-wired", "port": "GE3"},
    ) == ["port: give a transport group or a port, not both"]


def test_a_threshold_without_error_correction_refused() -> None:
    assert problems(
        Steering, {"mode": "preferred", "port": "GE3", "loss_pct": "4.00"}
    ) == ["loss_pct: only error-correction has thresholds; drop loss_pct"]


def test_error_correction_without_loss_refused() -> None:
    assert problems(Steering, {"mode": "error-correction", "port": "GE3"}) == [
        "loss_pct: error-correction needs the loss that turns it on"
    ]


def test_realtime_error_correction_without_jitter_refused() -> None:
    steering = {"mode": "error-correction", "port": "GE3", "loss_pct": "2.00"}
    data = {"priority": "high", "service_class": "realtime", "steering": steering}
    assert problems(PolicyAction, data) == [
        (
            "steering.jitter_ms: error-correction of realtime traffic needs the jitter"
            " that turns it on"
        )
    ]


def test_jitter_on_transactional_traffic_refused() -> None:
    steering = {
        "mode": "error-correction",
        "port": "GE3",
        "loss_pct": "4.00",
        "jitter_ms": 15,
    }
    assert problems(PolicyAction, {"priority": "high", "steering": steering}) == [
        (
            "steering.jitter_ms: only realtime traffic has a jitter threshold, not"
            " transactional; drop jitter_ms"
        )
    ]


def test_error_correction_on_bulk_traffic_refused() -> None:
    steering = {"mode": "error-correction", "port": "GE3", "loss_pct": "4.00"}
    data = {"priority": "high", "service_class": "bulk", "steering": steering}
    assert problems(PolicyAction, data) == [
        "steering.mode: bulk traffic cannot use error-correction"
    ]


def test_backhaul_outside_the_internet_scope_refused() -> None:
    data = {
        "priority": "high",
        "routes": {"internet": "backhaul"},
        "backhaul_hubs": ["ut1-hub-1"],
    }
    assert problems(PolicyAction, data) == [
        "routes.internet: backhaul needs scope internet, not any"
    ]


def test_backhaul_without_a_hub_refused() -> None:
    data = {"priority": "high", "scope": "internet", "routes": {"internet": "backhaul"}}
    assert problems(PolicyAction, data) == [
        "backhaul_hubs: internet backhaul needs at least one hub"
    ]


def test_hubs_without_backhaul_refused() -> None:
    assert problems(
        PolicyAction, {"priority": "high", "backhaul_hubs": ["ut1-hub-1"]}
    ) == ["backhaul_hubs: only internet backhaul has hubs; drop backhaul_hubs"]


def test_edge_scope_letting_the_vco_choose_refused() -> None:
    data = {"priority": "high", "scope": "edge", "routes": {"edges": "auto"}}
    assert problems(PolicyAction, data) == ["routes.edges: scope edge needs multi-path"]


def test_backhaul_through_an_edge_that_is_no_vpn_hub_refused() -> None:
    data = spoke_with(
        scope="internet",
        routes={"internet": "backhaul"},
        backhaul_hubs=["ut1-spoke-1"],
    )
    assert problems(Profile, data) == [
        (
            'segments["Global Segment"].business_policy.critical-app.action'
            ".backhaul_hubs: ut1-spoke-1 is not a VPN hub of the segment; name one"
            " of: ut1-hub-1"
        )
    ]


def test_a_rule_steers_to_a_lag_that_no_file_names_as_a_port() -> None:
    steered = spoke_with(steering={"mode": "available", "port": "LAG1"})
    assert Profile.model_validate(steered)


def test_a_lag_among_a_profiles_ports_refused() -> None:
    data = load("profiles/ut1-spoke.yaml")
    data["models"]["edge6X0"]["interfaces"]["LAG1"] = {"mode": "disabled"}
    assert "unknown LAG1" in refused(Profile, data)


@pytest.mark.parametrize("ports", ["interfaces", "overrides"])
def test_a_lag_among_an_edges_ports_refused(ports: str) -> None:
    data = load("edges/ut1-spoke-1.yaml")
    lag = {"interfaces": {"LAG1": {"mode": "disabled"}}}
    data |= {"overrides": lag} if ports == "overrides" else {}
    data["interfaces"] |= {"LAG1": {}} if ports == "interfaces" else {}
    assert "unknown LAG1" in refused(Edge, data)


def test_steering_to_a_port_the_profile_lacks_refused() -> None:
    assert problems(
        Profile, spoke_with(steering={"mode": "available", "port": "GE9"})
    ) == [
        (
            'segments["Global Segment"].business_policy.critical-app.action'
            ".steering.port: GE9 is not a port of the profile; name one of: GE1, GE2,"
            " GE3, GE4, GE5, GE6, LAG1, LAG2, SFP1, SFP2"
        )
    ]


def test_some_default_rules_refused() -> None:
    data = load("profiles/ut1-spoke.yaml")
    data["segments"]["Global Segment"]["default_rules"] = {
        "Default-Any-UDP": {"priority": "high"}
    }
    assert problems(Profile, data) == [
        (
            'segments["Global Segment"].default_rules: missing Default-Internet-UDP,'
            " Default-Internet-Other, Default-Any-Other; give all of"
            " Default-Internet-UDP, Default-Internet-Other, Default-Any-UDP,"
            " Default-Any-Other or none"
        )
    ]


def test_backhaul_on_a_default_rule_for_any_destination_refused() -> None:
    data = load("profiles/ut1-spoke.yaml")
    backhaul = {
        "priority": "high",
        "routes": {"internet": "backhaul"},
        "backhaul_hubs": ["ut1-hub-1"],
    }
    defaults = {name: {"priority": "normal"} for name in DEFAULT_RULES}
    data["segments"]["Global Segment"]["default_rules"] = {
        **defaults,
        "Default-Any-UDP": backhaul,
    }
    assert problems(Profile, data) == [
        (
            'segments["Global Segment"].default_rules.Default-Any-UDP.routes.internet:'
            " backhaul needs scope internet, not any"
        )
    ]


def test_the_profile_schema_lists_the_policy_fields() -> None:
    defs = cast("dict[str, Any]", json_schemas()["Profile"])["$defs"]
    assert set(defs["PolicyMatch"]["properties"]) == {
        "application",
        "category",
        "source",
        "destination",
        "protocol",
        "source_ports",
        "destination_ports",
        "ip_version",
    }
    assert set(defs["PolicyAction"]["properties"]) == {
        "priority",
        "service_class",
        "scope",
        "routes",
        "backhaul_hubs",
        "steering",
    }
    assert "scope" not in defs["DefaultRuleAction"]["properties"]
    assert set(defs["Steering"]["properties"]) == {
        "mode",
        "transport_group",
        "port",
        "subinterface",
        "loss_pct",
        "jitter_ms",
    }
    assert set(defs["PolicyRoutes"]["properties"]) == set(PolicyRoutes.model_fields)
    assert "default_rules" in defs["Segment"]["properties"]
    assert all(
        "description" in field
        for name in ("PolicyRoutes", "Steering", "DefaultRuleAction")
        for field in defs[name]["properties"].values()
    )


@pytest.mark.parametrize(
    ("threshold", "message"),
    [
        ({"loss_pct": "100.01"}, "loss_pct: Input should be less than or equal to 100"),
        ({"loss_pct": "-1"}, "loss_pct: Input should be greater than or equal to 0"),
        (
            {"loss_pct": "4.00", "jitter_ms": -1},
            "jitter_ms: Input should be greater than or equal to 0",
        ),
    ],
)
def test_thresholds_out_of_range_refused(
    threshold: dict[str, object], message: str
) -> None:
    assert problems(
        Steering, {"mode": "error-correction", "port": "GE3", **threshold}
    ) == [message]


def test_an_ipv6_only_match_refused() -> None:
    assert problems(PolicyMatch, {"category": "Web", "ip_version": "ipv6"}) == [
        "ip_version: Input should be 'both' or 'ipv4'"
    ]


@pytest.mark.parametrize(
    "target",
    [{"transport_group": "public-wired"}, {"port": "GE3"}, {"subinterface": 9}],
)
def test_a_target_under_auto_steering_refused(target: dict[str, object]) -> None:
    (name,) = target
    assert problems(Steering, target) == [
        f"{name}: mode auto steers to no target; drop {name}"
    ]


@pytest.mark.parametrize(
    "steering",
    [
        {"mode": "preferred"},
        {"mode": "error-correction", "loss_pct": "4.00"},
        {"mode": "mandatory"},
        {"mode": "available"},
    ],
)
def test_steering_without_a_target_refused(steering: dict[str, str]) -> None:
    assert problems(Steering, steering) == [
        f"mode: {steering['mode']} steers to a target; give a transport_group or a port"
    ]


TO_SUBINTERFACE: Final[dict[str, Any]] = {
    "mode": "mandatory",
    "port": "GE3",
    "subinterface": 100,
}


@pytest.mark.parametrize(
    ("steering", "told"),
    [
        (
            {"mode": "mandatory", "transport_group": "public-wired"},
            "subinterface: only a port has subinterfaces; give its port",
        ),
        (
            {"mode": "error-correction", "port": "GE3", "loss_pct": "4.00"},
            "subinterface: error-correction cannot steer to a subinterface",
        ),
    ],
)
def test_a_subinterface_that_steering_cannot_use_refused(
    steering: dict[str, str], told: str
) -> None:
    assert problems(Steering, {**steering, "subinterface": 100}) == [told]


@pytest.mark.parametrize("number", [0, 4095])
def test_a_subinterface_outside_the_vlan_range_refused(number: int) -> None:
    (told,) = problems(Steering, TO_SUBINTERFACE | {"subinterface": number})
    assert told.startswith("subinterface: ")


@pytest.mark.parametrize("scope", ["any", "internet"])
def test_direct_traffic_steers_to_a_subinterface(scope: str) -> None:
    data = {"priority": "high", "scope": scope, "routes": {"internet": "direct"}}
    action = PolicyAction.model_validate({**data, "steering": TO_SUBINTERFACE})
    assert (action.steering.port, action.steering.subinterface) == ("GE3", 100)


@pytest.mark.parametrize(
    ("scope", "internet"), [("any", "multi-path"), ("edge", "direct")]
)
def test_traffic_that_is_not_direct_steering_to_a_subinterface_refused(
    scope: str, internet: str
) -> None:
    data = {"priority": "high", "scope": scope, "routes": {"internet": internet}}
    assert problems(PolicyAction, {**data, "steering": TO_SUBINTERFACE}) == [
        "steering.subinterface: only direct internet traffic steers to a subinterface"
    ]


def test_a_backhaul_hub_listed_twice_refused() -> None:
    data = {
        "priority": "high",
        "scope": "internet",
        "routes": {"internet": "backhaul"},
        "backhaul_hubs": ["ut1-hub-1", "ut1-hub-1"],
    }
    assert problems(PolicyAction, data) == [
        "backhaul_hubs: name 'ut1-hub-1' is used more than once; give each its own"
    ]


def test_error_correction_on_a_default_rule_refused() -> None:
    data = load("profiles/ut1-spoke.yaml")
    defaults: dict[str, Any] = {name: {"priority": "normal"} for name in DEFAULT_RULES}
    steering = {"mode": "error-correction", "port": "GE3", "loss_pct": "4.00"}
    defaults["Default-Any-Other"] = {"priority": "normal", "steering": steering}
    data["segments"]["Global Segment"]["default_rules"] = defaults
    assert problems(Profile, data) == [
        (
            'segments["Global Segment"].default_rules.Default-Any-Other.steering.mode:'
            " a default rule cannot use error-correction"
        )
    ]


def test_a_loss_threshold_with_three_decimal_places_refused() -> None:
    steering = {"mode": "error-correction", "port": "GE3", "loss_pct": "4.567"}
    assert problems(Steering, steering) == [
        "loss_pct: Decimal input should have no more than 2 decimal places"
    ]


def test_refuse_carries_each_problem_with_its_path() -> None:
    pairs = ((("steering", "port"), "give one"), (("x y",), "second"))
    with pytest.raises(PydanticCustomError) as caught:
        refuse(pairs)
    assert caught.value.context == {
        "text": 'steering.port: give one\n["x y"]: second',
        "problems": pairs,
    }


def _path_like(_value: int) -> int:
    raise ValueError("vlans.10: not a path")


class _Probe(UserModel):
    a: Annotated[int, AfterValidator(_path_like)]


def test_a_message_that_reads_like_a_path_stays_in_the_message() -> None:
    with pytest.raises(ValidationError) as caught:
        _Probe(a=1)
    assert validation_problems(caught.value, None, _Probe) == [
        Problem(None, "a", "vlans.10: not a path")
    ]


def test_the_kind_table_lists_every_kind_in_plan_order() -> None:
    assert tuple(RESOURCES) == get_args(Kind.__value__)
    assert set(json_schemas()) == {"Target", *RESOURCES}
    assert all(
        model.model_fields["kind"].annotation == Literal[kind]
        for kind, model in RESOURCES.items()
    )
