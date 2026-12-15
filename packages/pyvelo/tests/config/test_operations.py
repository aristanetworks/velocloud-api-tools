from ipaddress import IPv4Network
from pathlib import Path

import pytest
from pyvelo.config.bindings.resources_ops import (
    CREATION_CALLS,
    CREATION_WRITES,
    FieldOperations,
    assign_operations,
    create_operation,
    delete_operation,
    licence_operations,
    prefix_operations,
)
from pyvelo.config.bindings.vpn_ops import vpn_operations
from pyvelo.config.defaults import with_defaults
from pyvelo.config.load import load_documents
from pyvelo.config.model import Edge, Profile, ResourceKey
from pyvelo.config.model.profile import Vpn
from pyvelo.config.operations import (
    AssignProfile,
    CreateAddressGroup,
    CreateProfile,
    DeleteAddressGroup,
    DeleteEdge,
    DeleteProfile,
    DisableBackhaul,
    DisableHub,
    EnableBackhaul,
    EnableHub,
    Operation,
    ProvisionEdge,
    Refused,
    SetDeviceSecretsOff,
    UpdateAddressGroup,
    needs,
    phase_of,
)

DATA = Path(__file__).parent / "hub_and_spokes"
SEGMENT = "Global Segment"
AG = ResourceKey("AddressGroup", "ut1-dc-servers")
HUB = ResourceKey("Profile", "ut1-hub")
SPOKE = ResourceKey("Profile", "ut1-spoke")
HUB_1 = ResourceKey("Edge", "ut1-hub-1")
SPOKE_1 = ResourceKey("Edge", "ut1-spoke-1")
E = SPOKE_1
NET_99 = IPv4Network("10.99.0.0/16")
NET_98 = IPv4Network("10.98.0.0/16")


def test_needs_names_every_other_resource() -> None:
    assert needs(EnableHub(SPOKE, HUB_1, SEGMENT)) == {HUB_1}
    assert needs(ProvisionEdge(E, SPOKE, "edge6X0", "lab-licence")) == {SPOKE}
    assert needs(CreateProfile(SPOKE)) == frozenset()
    assert needs(SetDeviceSecretsOff(E)) == frozenset()


def test_phases() -> None:
    build: list[Operation] = [
        CreateProfile(SPOKE),
        ProvisionEdge(E, SPOKE, "edge6X0", "lab-licence"),
        SetDeviceSecretsOff(E),
        AssignProfile(E, SPOKE),
        CreateAddressGroup(AG, (NET_99,)),
        UpdateAddressGroup(AG, (NET_99,)),
        EnableHub(SPOKE, HUB_1, SEGMENT),
        EnableBackhaul(SPOKE, HUB_1, SEGMENT),
    ]
    remove: list[Operation] = [
        DisableBackhaul(SPOKE, HUB_1, SEGMENT),
        DisableHub(SPOKE, HUB_1, SEGMENT),
        DeleteEdge(E),
        DeleteProfile(SPOKE),
        DeleteAddressGroup(AG),
    ]
    assert {phase_of(op) for op in build} == {"build"}
    assert {phase_of(op) for op in remove} == {"remove"}


def test_create_operations_of_the_hub_and_spoke_files() -> None:
    docs = with_defaults(load_documents(DATA), {})
    assert create_operation(AG, docs.address_groups[AG.name]) == CreateAddressGroup(
        AG, (NET_99,)
    )
    assert create_operation(HUB, docs.profiles[HUB.name]) == CreateProfile(HUB)
    assert create_operation(SPOKE, docs.profiles[SPOKE.name]) == CreateProfile(SPOKE)
    assert create_operation(HUB_1, docs.edges[HUB_1.name]) == ProvisionEdge(
        HUB_1, HUB, "edge6X0", "lab-licence"
    )
    assert create_operation(SPOKE_1, docs.edges[SPOKE_1.name]) == ProvisionEdge(
        SPOKE_1, SPOKE, "edge6X0", "lab-licence"
    )


def test_create_without_a_licence_is_an_error() -> None:
    docs = load_documents(DATA)
    edge: Edge = docs.edges[HUB_1.name].model_copy(update={"licence": None})
    with pytest.raises(ValueError, match="licence"):
        create_operation(HUB_1, edge)


def test_creation_steps() -> None:
    assert CREATION_WRITES == {"Profile": ("firewall",)}
    assert [make(E) for make in CREATION_CALLS["Edge"]] == [SetDeviceSecretsOff(E)]
    assert set(CREATION_CALLS) == {"Edge"}


def test_delete_operations() -> None:
    assert [delete_operation(k) for k in (AG, SPOKE, E)] == [
        DeleteAddressGroup(AG),
        DeleteProfile(SPOKE),
        DeleteEdge(E),
    ]


def spoke_vpn() -> Vpn:
    docs = load_documents(DATA)
    profile: Profile = docs.profiles[SPOKE.name]
    vpn = profile.segments[SEGMENT].vpn
    assert vpn is not None
    return vpn


def test_vpn_operations_on_create() -> None:
    assert vpn_operations(SPOKE, SEGMENT, None, spoke_vpn()) == [
        EnableHub(SPOKE, HUB_1, SEGMENT),
        EnableBackhaul(SPOKE, HUB_1, SEGMENT),
    ]


def test_vpn_operations_swapping_a_hub() -> None:
    before = Vpn(hubs=("h1",), backhaul=("h1",))
    after = Vpn(hubs=("h2",), backhaul=("h2",))
    assert vpn_operations(SPOKE, SEGMENT, before, after) == [
        EnableHub(SPOKE, ResourceKey("Edge", "h2"), SEGMENT),
        EnableBackhaul(SPOKE, ResourceKey("Edge", "h2"), SEGMENT),
        DisableBackhaul(SPOKE, ResourceKey("Edge", "h1"), SEGMENT),
        DisableHub(SPOKE, ResourceKey("Edge", "h1"), SEGMENT),
    ]


def test_vpn_unchanged_gives_nothing() -> None:
    assert vpn_operations(SPOKE, SEGMENT, spoke_vpn(), spoke_vpn()) == []


def test_vpn_turned_off_leaves_the_write_to_clear_the_listing() -> None:
    assert vpn_operations(SPOKE, SEGMENT, spoke_vpn(), None) == []


@pytest.mark.skip(reason="waits on the VPN-off write check")
def test_vpn_turned_off_disables_every_role() -> None:
    assert vpn_operations(SPOKE, SEGMENT, spoke_vpn(), None) == [
        DisableBackhaul(SPOKE, HUB_1, SEGMENT),
        DisableHub(SPOKE, HUB_1, SEGMENT),
    ]


def test_assign_profile_only_when_it_changes() -> None:
    assert assign_operations(E, None, "ut1-spoke", "ut1-spoke-b") == [
        AssignProfile(E, ResourceKey("Profile", "ut1-spoke-b"))
    ]
    assert assign_operations(E, None, "ut1-spoke", "ut1-spoke") == []
    assert assign_operations(E, None, None, "ut1-spoke") == []


def test_changing_a_stated_licence_is_refused() -> None:
    refused = [Refused(E, "changing an Edge's licence is not supported yet")]
    assert licence_operations(E, None, "lab-licence", "pro") == refused
    assert licence_operations(E, None, "pro", "pro") == []
    assert licence_operations(E, None, None, "pro") == []


def test_updating_an_address_group() -> None:
    assert prefix_operations(AG, None, (NET_99,), (NET_98,)) == [
        UpdateAddressGroup(AG, (NET_98,))
    ]
    assert prefix_operations(AG, None, None, (NET_98,)) == []


FIELD_FUNCTIONS: dict[str, FieldOperations] = {
    "profile": assign_operations,
    "licence": licence_operations,
    "prefixes": prefix_operations,
    "vpn": vpn_operations,
}


def test_vpn_operations_is_a_field_function() -> None:
    assert FIELD_FUNCTIONS["vpn"](SPOKE, SEGMENT, None, spoke_vpn()) == [
        EnableHub(SPOKE, HUB_1, SEGMENT),
        EnableBackhaul(SPOKE, HUB_1, SEGMENT),
    ]


def test_vpn_operations_need_a_segment() -> None:
    with pytest.raises(ValueError, match="segment"):
        vpn_operations(SPOKE, None, None, spoke_vpn())
