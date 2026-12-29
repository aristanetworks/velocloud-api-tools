from ipaddress import IPv4Network

import pytest
from pyvelo.manage.bindings.field_ops import FieldOperations
from pyvelo.manage.bindings.resources_ops import (
    CREATION_CALLS,
    CREATION_WRITES,
    assign_operations,
    create_operation,
    delete_operation,
    licence_operations,
    prefix_operations,
)
from pyvelo.manage.bindings.vpn_ops import vpn_operations
from pyvelo.manage.model import Profile, ResourceKey
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.profile import Vpn
from pyvelo.manage.operations import (
    Operation,
    Refused,
    describe,
    needs,
    phase_of,
)
from pyvelo.manage.operations.change import (
    AssignProfile,
    SetDeviceSecretsOff,
    UpdateAddressGroupPrefixes,
)
from pyvelo.manage.operations.create import (
    CreateAddressGroup,
    CreateProfile,
    ProvisionEdge,
)
from pyvelo.manage.operations.delete import (
    DeleteAddressGroup,
    DeleteEdge,
    DeleteProfile,
)
from pyvelo.manage.operations.rename import (
    RenameAddressGroup,
    RenameEdge,
    RenameProfile,
)
from pyvelo.manage.operations.roles import DisableBackhaul, EnableBackhaul, EnableHub
from schedule_documents import DEFAULTED, DOCS
from schedule_helpers import GROUP, HUB, HUB_1, SPOKE, SPOKE_1, SPOKE_2

NET_99 = IPv4Network("10.99.0.0/16")
NET_98 = IPv4Network("10.98.0.0/16")


def test_needs_names_every_other_resource() -> None:
    assert needs(EnableHub(SPOKE, HUB_1, GLOBAL_SEGMENT)) == {HUB_1}
    assert needs(ProvisionEdge(SPOKE_1, SPOKE, "edge6X0", "lab-licence")) == {SPOKE}
    assert needs(CreateProfile(SPOKE)) == frozenset()
    assert needs(SetDeviceSecretsOff(SPOKE_1)) == frozenset()


def test_phases() -> None:
    build: list[Operation] = [
        CreateProfile(SPOKE),
        ProvisionEdge(SPOKE_1, SPOKE, "edge6X0", "lab-licence"),
        SetDeviceSecretsOff(SPOKE_1),
        AssignProfile(SPOKE_1, SPOKE),
        CreateAddressGroup(GROUP, (NET_99,), ()),
        UpdateAddressGroupPrefixes(GROUP, (NET_99,)),
        EnableHub(SPOKE, HUB_1, GLOBAL_SEGMENT),
        EnableBackhaul(SPOKE, HUB_1, GLOBAL_SEGMENT),
    ]
    remove: list[Operation] = [
        DisableBackhaul(SPOKE, HUB_1, GLOBAL_SEGMENT),
        DeleteEdge(SPOKE_1),
        DeleteProfile(SPOKE),
        DeleteAddressGroup(GROUP),
    ]
    assert {phase_of(op) for op in build} == {"build"}
    assert {phase_of(op) for op in remove} == {"remove"}


def test_create_operations_of_the_hub_and_spoke_files() -> None:
    assert create_operation(
        GROUP, DEFAULTED.address_groups[GROUP.name]
    ) == CreateAddressGroup(GROUP, (NET_99,), ())
    assert create_operation(HUB, DEFAULTED.profiles[HUB.name]) == CreateProfile(HUB)
    assert create_operation(SPOKE, DEFAULTED.profiles[SPOKE.name]) == CreateProfile(
        SPOKE
    )
    assert create_operation(HUB_1, DEFAULTED.edges[HUB_1.name]) == ProvisionEdge(
        HUB_1, HUB, "edge6X0", "lab-licence"
    )
    for spoke in (SPOKE_1, SPOKE_2):
        assert create_operation(spoke, DEFAULTED.edges[spoke.name]) == ProvisionEdge(
            spoke, SPOKE, "edge6X0", "lab-licence"
        )


def test_an_edge_without_a_licence_is_provisioned_without_one() -> None:
    edge = DOCS.edges[HUB_1.name].model_copy(update={"licence": None})
    made = create_operation(HUB_1, edge)
    assert made == ProvisionEdge(HUB_1, HUB, "edge6X0", None)
    assert made.describe() == (
        "provision Edge ut1-hub-1 on ut1-hub (edge6X0, no licence)"
    )


def test_creation_steps() -> None:
    assert CREATION_WRITES == {"Profile": ("firewall",)}
    assert [make(SPOKE_1) for make in CREATION_CALLS["Edge"]] == [
        SetDeviceSecretsOff(SPOKE_1)
    ]
    assert set(CREATION_CALLS) == {"Edge"}


def test_delete_operations() -> None:
    assert [delete_operation(k) for k in (GROUP, SPOKE, SPOKE_1)] == [
        DeleteAddressGroup(GROUP),
        DeleteProfile(SPOKE),
        DeleteEdge(SPOKE_1),
    ]


def spoke_vpn() -> Vpn:
    profile: Profile = DOCS.profiles[SPOKE.name]
    vpn = profile.segments[GLOBAL_SEGMENT].vpn
    assert vpn is not None
    return vpn


def test_vpn_operations_on_create() -> None:
    assert vpn_operations(SPOKE, GLOBAL_SEGMENT, None, spoke_vpn()) == [
        EnableHub(SPOKE, HUB_1, GLOBAL_SEGMENT),
        EnableBackhaul(SPOKE, HUB_1, GLOBAL_SEGMENT),
    ]


def test_vpn_operations_swapping_a_hub() -> None:
    before = Vpn(hubs=("h1",), backhaul=("h1",))
    after = Vpn(hubs=("h2",), backhaul=("h2",))
    assert vpn_operations(SPOKE, GLOBAL_SEGMENT, before, after) == [
        EnableHub(SPOKE, ResourceKey("Edge", "h2"), GLOBAL_SEGMENT),
        EnableBackhaul(SPOKE, ResourceKey("Edge", "h2"), GLOBAL_SEGMENT),
        DisableBackhaul(SPOKE, ResourceKey("Edge", "h1"), GLOBAL_SEGMENT),
    ]


def test_vpn_operations_taking_only_the_backhaul_role() -> None:
    before = Vpn(hubs=("h1",), backhaul=("h1",))
    after = Vpn(hubs=("h1",))
    assert vpn_operations(SPOKE, GLOBAL_SEGMENT, before, after) == [
        DisableBackhaul(SPOKE, ResourceKey("Edge", "h1"), GLOBAL_SEGMENT),
    ]


def test_vpn_unchanged_gives_nothing() -> None:
    assert vpn_operations(SPOKE, GLOBAL_SEGMENT, spoke_vpn(), spoke_vpn()) == []


def test_vpn_turned_off_takes_the_backhaul_role() -> None:
    assert vpn_operations(SPOKE, GLOBAL_SEGMENT, spoke_vpn(), None) == [
        DisableBackhaul(SPOKE, HUB_1, GLOBAL_SEGMENT)
    ]


def test_assign_profile_only_when_it_changes() -> None:
    assert assign_operations(SPOKE_1, None, "ut1-spoke", "ut1-spoke-b") == [
        AssignProfile(SPOKE_1, ResourceKey("Profile", "ut1-spoke-b"))
    ]
    assert assign_operations(SPOKE_1, None, "ut1-spoke", "ut1-spoke") == []
    assert assign_operations(SPOKE_1, None, None, "ut1-spoke") == []


def test_changing_a_stated_licence_is_refused() -> None:
    refused = [Refused(SPOKE_1, "changing an Edge's licence is not supported yet")]
    assert licence_operations(SPOKE_1, None, "lab-licence", "pro") == refused
    assert licence_operations(SPOKE_1, None, "pro", "pro") == []
    assert licence_operations(SPOKE_1, None, None, "pro") == refused


def test_updating_an_address_group() -> None:
    assert prefix_operations(GROUP, None, (NET_99,), (NET_98,)) == [
        UpdateAddressGroupPrefixes(GROUP, (NET_98,))
    ]
    assert prefix_operations(GROUP, None, None, (NET_98,)) == []


FIELD_FUNCTIONS: dict[str, FieldOperations] = {
    "profile": assign_operations,
    "licence": licence_operations,
    "prefixes": prefix_operations,
    "vpn": vpn_operations,
}


def test_vpn_operations_is_a_field_function() -> None:
    assert FIELD_FUNCTIONS["vpn"](SPOKE, GLOBAL_SEGMENT, None, spoke_vpn()) == [
        EnableHub(SPOKE, HUB_1, GLOBAL_SEGMENT),
        EnableBackhaul(SPOKE, HUB_1, GLOBAL_SEGMENT),
    ]


def test_vpn_operations_need_a_segment() -> None:
    with pytest.raises(ValueError, match="segment"):
        vpn_operations(SPOKE, None, None, spoke_vpn())


def test_a_rename_builds_needs_nothing_and_names_both_names() -> None:
    renames: list[Operation] = [
        RenameProfile(ResourceKey("Profile", "ut1-spoke-x"), "ut1-spoke"),
        RenameEdge(ResourceKey("Edge", "ut1-core-1"), "ut1-hub-1"),
        RenameAddressGroup(ResourceKey("AddressGroup", "ut1-dc"), "ut1-dc-servers"),
    ]
    assert {phase_of(op) for op in renames} == {"build"}
    assert {needs(op) for op in renames} == {frozenset()}
    assert [describe(op) for op in renames] == [
        "rename Profile ut1-spoke to ut1-spoke-x",
        "rename Edge ut1-hub-1 to ut1-core-1",
        "rename AddressGroup ut1-dc-servers to ut1-dc",
    ]
