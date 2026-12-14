from ipaddress import IPv4Interface, IPv4Network

import pytest
from lab_stages import STAGES, snapshot
from pyvelo.config.bindings.base import Names
from pyvelo.config.model import AddressGroup, Edge, Profile, ResourceKey
from pyvelo.config.model.profile import PerEdge, Shared, Vlan
from pyvelo.config.read import (
    Observation,
    observed_flat,
    read_edge,
    read_profile,
    read_snapshot,
    render_observations,
)


def test_profile_reads_with_no_bindings_but_existence() -> None:
    stage = snapshot("02-hub-profile-created")
    observation = read_profile(stage.profiles["ut1-hub"], Names.of(stage))
    assert observation.value == Profile(kind="Profile", name="ut1-hub")
    assert observation.held == {}


def test_edge_without_an_interfaces_read_holds_interfaces() -> None:
    stage = snapshot("04-hub-edge-provisioned")
    observation = read_edge("ut1-hub-1", stage.edges["ut1-hub-1"], Names.of(stage))
    assert observation.held == {("interfaces",): "not read yet"}
    assert isinstance(observation.value, Edge)
    assert observation.value.vlans == {}
    assert observation.value.segments == {}
    assert ("interfaces",) not in observed_flat(observation).leaves


def test_held_paths_leave_the_flat_leaves() -> None:
    profile = Profile(
        kind="Profile",
        name="ut1-hub",
        vlans={"corp": Vlan(vlan_id=10, addressing=PerEdge(mode="per_edge"))},
    )
    flat = observed_flat(Observation(profile, {("vlans",): "x"}))
    assert not [path for path in flat.leaves if path[0] == "vlans"]
    assert ("name",) in flat.leaves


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
