import copy
import os
from ipaddress import IPv4Interface, IPv4Network
from pathlib import Path
from typing import Any, Final

import pytest
from lab_stages import STAGES, snapshot
from pyvelo.manage import bindings
from pyvelo.manage.bindings.base import (
    Binding,
    KeyedBinding,
    Names,
    PerKey,
    Unrepresentable,
)
from pyvelo.manage.bindings.edge_lan import EDGE_INTERFACES
from pyvelo.manage.bindings.resources_get import EDGE_LICENCE
from pyvelo.manage.model import AddressGroup, Edge, Profile, ResourceKey
from pyvelo.manage.model.high_availability import NoHighAvailability
from pyvelo.manage.model.profile import Segment
from pyvelo.manage.model.vlan import PerEdge, Shared, Vlan
from pyvelo.manage.read import (
    Observation,
    observed_flat,
    read_edge,
    read_profile,
    read_resource,
    read_snapshot,
    render_observations,
)
from pyvelo.manage.snapshot import EdgeWire, ProfileWire, edge_wire

GOLDENS: Final = Path(__file__).parent / "lab_reads"
LICENCE: Final = (
    "VMware SD-WAN by VeloCloud POC edition, applicable to Any region,"
    " has a bandwidth up to 10 Gbps and is valid for 60 Months"
)


def fixed(field: str, value: object) -> Binding[ProfileWire | EdgeWire, object]:
    return Binding(field, lambda _wire, _names: value, "deviceSettings")


def fixed_per_key(
    field: str, value: PerKey[object]
) -> KeyedBinding[ProfileWire | EdgeWire, object]:
    return KeyedBinding(field, lambda _wire, _names: value, "deviceSettings")


def read_hub_edge() -> Observation:
    stage = snapshot("04-hub-edge-provisioned")
    return read_edge(stage.edges["ut1-hub-1"], Names.of(stage))


def read_hub_profile() -> Observation:
    stage = snapshot("02-hub-profile-created")
    return read_profile(stage.profiles["ut1-hub"], Names.of(stage))


def test_profile_reads_with_no_bindings_but_existence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(bindings, "PROFILE", ())
    monkeypatch.setattr(bindings, "PROFILE_SEGMENT", ())
    stage = snapshot("02-hub-profile-created")
    observation = read_profile(stage.profiles["ut1-hub"], Names.of(stage))
    assert observation.value == Profile(kind="Profile", name="ut1-hub")
    assert observation.held == {}


def test_edge_without_an_interfaces_read_holds_interfaces(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        bindings, "EDGE", tuple(b for b in bindings.EDGE if b is not EDGE_INTERFACES)
    )
    stage = snapshot("04-hub-edge-provisioned")
    observation = read_edge(stage.edges["ut1-hub-1"], Names.of(stage))
    assert observation.held == {("interfaces",): "not read yet"}
    assert observation.value == Edge.model_construct(
        kind="Edge",
        name="ut1-hub-1",
        profile="ut1-hub",
        model="edge6X0",
        interfaces={},
        licence=LICENCE,
        high_availability=NoHighAvailability(mode="none"),
    )
    assert observed_flat(observation).leaves == {
        ("kind",): "Edge",
        ("version",): 1,
        ("name",): "ut1-hub-1",
        ("profile",): "ut1-hub",
        ("model",): "edge6X0",
        ("licence",): LICENCE,
        ("high_availability", "mode"): "none",
    }


def test_held_paths_leave_the_flat_leaves() -> None:
    profile = Profile(
        kind="Profile",
        name="ut1-hub",
        vlans={
            "corp": Vlan(
                vlan_id=10, addressing=PerEdge(mode="per_edge"), advertise=True
            )
        },
    )
    flat = observed_flat(Observation(profile, {("vlans",): "x"}))
    assert flat.leaves == {
        ("kind",): "Profile",
        ("version",): 1,
        ("name",): "ut1-hub",
    }


def test_held_root_leaves_no_leaf() -> None:
    profile = Profile(kind="Profile", name="ut1-hub")
    assert observed_flat(Observation(profile, {(): "x"})).leaves == {}


def test_render_observations() -> None:
    group = AddressGroup(
        kind="AddressGroup",
        name="ut1-dc-servers",
        prefixes=(IPv4Network("10.99.0.0/16"),),
    )
    profile = Profile(
        kind="Profile",
        name="ut1-spoke",
        vlans={
            "voice": Vlan(
                vlan_id=30,
                addressing=Shared(
                    mode="shared", address=IPv4Interface("172.16.30.1/24")
                ),
                advertise=True,
            )
        },
    )
    observations = {
        ResourceKey("Profile", "ut1-spoke"): Observation(
            profile, {("vlans", "voice", "dhcp"): "vlan 'voice': relay mode"}
        ),
        ResourceKey("AddressGroup", "ut1-dc-servers"): Observation(group, {}),
    }
    assert render_observations(observations) == (
        "AddressGroup ut1-dc-servers\n"
        '  kind = "AddressGroup"\n'
        '  name = "ut1-dc-servers"\n'
        '  prefixes["10.99.0.0/16"] = true\n'
        "  version = 1\n"
        "Profile ut1-spoke\n"
        '  kind = "Profile"\n'
        '  name = "ut1-spoke"\n'
        "  version = 1\n"
        '  vlans.voice.addressing = {"address":"172.16.30.1/24","mode":"shared"}\n'
        "  vlans.voice.advertise = true\n"
        "  vlans.voice.dns_proxy = true\n"
        "  vlans.voice.ping_response = true\n"
        '  vlans.voice.segment = "Global Segment"\n'
        "  vlans.voice.vlan_id = 30\n"
        "  ? vlans.voice.dhcp: vlan 'voice': relay mode\n"
    )


def test_render_observations_shows_a_held_resource() -> None:
    profile = Profile(kind="Profile", name="ut1-hub")
    text = render_observations(
        {ResourceKey("Profile", "ut1-hub"): Observation(profile, {(): "bad"})}
    )
    assert text == "Profile ut1-hub\n  ? (all): bad\n"


@pytest.mark.parametrize("stage", STAGES)
def test_every_stage_reads_every_resource(stage: str) -> None:
    found = snapshot(stage)
    observed = read_snapshot(found)
    assert set(observed) == {
        *(ResourceKey("AddressGroup", n) for n in found.address_groups),
        *(ResourceKey("Profile", n) for n in found.profiles),
        *(ResourceKey("Edge", n) for n in found.edges),
    }
    for key, observation in observed.items():
        assert () not in observation.held, key


@pytest.mark.parametrize("stage", STAGES)
def test_lab_reads_match_the_goldens(stage: str) -> None:
    text = render_observations(read_snapshot(snapshot(stage)))
    golden = GOLDENS / f"{stage}.txt"
    if os.environ.get("PYVELO_UPDATE_GOLDENS") == "1":
        _ = golden.write_text(text)
    assert golden.read_text() == text


def test_a_binding_for_an_unknown_field_is_refused() -> None:
    registry = (*bindings.EDGE, fixed("licnce", "x"))
    with pytest.raises(ValueError, match=r"^Edge bindings: no field 'licnce' to read"):
        bindings.checked(registry, Edge, bindings.FIXED)


def test_a_binding_for_a_name_field_is_refused() -> None:
    registry = (fixed("name", "x"),)
    with pytest.raises(ValueError, match=r"^Profile bindings: no field 'name' to read"):
        bindings.checked(registry, Profile, bindings.FIXED)


def test_a_segment_binding_for_an_unknown_field_is_refused() -> None:
    registry = (fixed_per_key("vlans", {}),)
    with pytest.raises(
        ValueError, match=r"^Segment bindings: no field 'vlans' to read"
    ):
        bindings.checked(registry, Segment)


def test_two_bindings_for_one_field_are_refused() -> None:
    registry = (*bindings.EDGE, EDGE_LICENCE)
    with pytest.raises(
        ValueError, match=r"^Edge bindings: 'licence' is read by more than one binding$"
    ):
        bindings.checked(registry, Edge, bindings.FIXED)


def test_a_wrongly_typed_value_holds_its_field(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(bindings, "PROFILE", (fixed("vlans", [1, 2]),))
    monkeypatch.setattr(bindings, "PROFILE_SEGMENT", ())
    observation = read_hub_profile()
    assert observation.held == {("vlans",): "Input should be a valid dictionary"}
    assert observed_flat(observation).leaves == {
        ("kind",): "Profile",
        ("version",): 1,
        ("name",): "ut1-hub",
    }


def test_a_wrongly_typed_segment_value_holds_its_segment_field(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(bindings, "PROFILE", ())
    monkeypatch.setattr(
        bindings,
        "PROFILE_SEGMENT",
        (
            fixed_per_key("vpn", {"Global Segment": "on"}),
            fixed_per_key("firewall", {"Global Segment": ()}),
        ),
    )
    observation = read_hub_profile()
    assert observation.held == {
        ("segments", "Global Segment", "vpn"): (
            "Input should be a valid dictionary or instance of Vpn"
        )
    }
    assert observed_flat(observation).leaves == {
        ("kind",): "Profile",
        ("version",): 1,
        ("name",): "ut1-hub",
        ("segments", "Global Segment"): {},
    }


def test_a_rule_name_the_model_refuses_holds_the_segment_firewall() -> None:
    found = snapshot("20-spoke1-css-automation")
    data: Any = found.profiles["ut1-spoke"].modules["firewall"]["data"]
    rules = data["segments"][0]["outbound"]
    next(r for r in rules if r["name"] == "block-x")["name"] = "block <x>"
    held = read_snapshot(found)[ResourceKey("Profile", "ut1-spoke")].held
    assert held == {
        ("segments", "Global Segment", "firewall"): (
            "firewall rule 'block <x>': name: String should match pattern"
            r" '^[^<>\x00-\x1f\x7f-\x9f]+$'"
        )
    }


def test_a_neighbor_as_of_0_holds_the_segment_bgp() -> None:
    found = snapshot("05-hub-edge-ge4-bgp")
    data: Any = found.edges["ut1-hub-1"].modules["deviceSettings"]["data"]
    data["segments"][0]["bgp"]["neighbors"][0]["neighborAS"] = "0"
    held = read_snapshot(found)[ResourceKey("Edge", "ut1-hub-1")].held
    assert list(held) == [("segments", "Global Segment", "bgp")]
    assert held["segments", "Global Segment", "bgp"] == (
        "neighbor 192.0.2.1: remote_as: Input should be greater than or equal to 1"
    )


EDGE_FW_HELD: Final = "edge overrides firewall; edge overrides are not supported yet"


def test_an_edge_overriding_the_firewall_is_held_whole() -> None:
    found = snapshot("20-spoke1-css-automation")
    module: Any = found.edges["ut1-spoke-1"].modules["firewall"]
    module["metadata"]["override"] = True
    held = read_snapshot(found)[ResourceKey("Edge", "ut1-spoke-1")].held
    assert held == {(): EDGE_FW_HELD}


def test_an_edge_with_business_policy_rules_is_held_whole() -> None:
    found = snapshot("20-spoke1-css-automation")
    wire = found.edges["ut1-spoke-1"]
    assert wire.profile is not None
    qos = wire.profile.modules["QOS"]
    edge = edge_wire(wire.record, {**wire.modules, "QOS": qos}, wire.profile)
    assert edge.modules["QOS"] is qos
    assert read_edge(edge, Names.of(found)).held == {
        (): "edge overrides business policy; edge overrides are not supported yet"
    }


def test_an_edge_overriding_business_policy_without_rules_is_held_whole() -> None:
    found = snapshot("20-spoke1-css-automation")
    wire = found.edges["ut1-spoke-1"]
    assert wire.profile is not None
    qos: Any = copy.deepcopy(wire.profile.modules["QOS"])
    for segment in qos["data"]["segments"]:
        segment["rules"] = []
    qos["metadata"]["override"] = True
    edge = edge_wire(wire.record, {**wire.modules, "QOS": qos}, wire.profile)
    assert read_edge(edge, Names.of(found)).held == {
        (): "edge overrides business policy; edge overrides are not supported yet"
    }


def test_read_resource_reads_one_object_as_the_snapshot_read_does() -> None:
    found = snapshot("17-spoke-edges")
    names = Names.of(found)
    for key, observation in read_snapshot(found).items():
        assert read_resource(found, key, names) == observation
    assert read_resource(found, ResourceKey("Edge", "nowhere"), names) is None


CORP: Final = Vlan(vlan_id=10, addressing=PerEdge(mode="per_edge"), advertise=True)
RELAY: Final = Unrepresentable("vlan 'voice': relay mode")


def test_a_keyed_field_holds_only_the_key_it_cannot_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    by_key = {"corp": CORP, "voice": RELAY}
    monkeypatch.setattr(bindings, "PROFILE", (fixed_per_key("vlans", by_key),))
    monkeypatch.setattr(bindings, "PROFILE_SEGMENT", ())
    observation = read_hub_profile()
    assert observation.held == {("vlans", "voice"): RELAY.reason}
    leaves = observed_flat(observation).leaves
    assert leaves[("vlans", "corp", "vlan_id")] == 10
    assert not [p for p in leaves if p[:2] == ("vlans", "voice")]


def test_a_keyed_field_read_as_a_whole_unrepresentable_holds_the_field(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(bindings, "PROFILE", (fixed_per_key("vlans", RELAY),))
    monkeypatch.setattr(bindings, "PROFILE_SEGMENT", ())
    assert read_hub_profile().held == {("vlans",): RELAY.reason}


def test_a_segment_field_unread_in_one_segment_holds_that_segment_field(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(bindings, "PROFILE", ())
    monkeypatch.setattr(
        bindings,
        "PROFILE_SEGMENT",
        (fixed_per_key("firewall", {"Global Segment": RELAY}),),
    )
    observation = read_hub_profile()
    assert observation.held == {
        ("segments", "Global Segment", "firewall"): RELAY.reason
    }
    assert observed_flat(observation).leaves[("segments", "Global Segment")] == {}


def test_render_observations_sorts_digits_as_numbers() -> None:
    key = ResourceKey("Profile", "ut1-hub")
    profile = Profile(
        kind="Profile", name="ut1-hub", segments={"10": Segment(), "2": Segment()}
    )
    held = {("vlans", name): "unread" for name in ("10", "2")}
    text = render_observations({key: Observation(profile, held)})
    assert text.index("  segments.2") < text.index("  segments.10")
    assert text.endswith("  ? vlans.2: unread\n  ? vlans.10: unread\n")
