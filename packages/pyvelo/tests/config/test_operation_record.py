import ast
from ipaddress import IPv4Network
from pathlib import Path
from typing import Final, Literal, NamedTuple, TypeAliasType, get_args

import pytest
from lab_stages import snapshot
from pyvelo.config import bindings
from pyvelo.config.bindings.resources_ops import (
    CREATION_CALLS,
    create_operation,
    delete_operation,
)
from pyvelo.config.bindings.vpn_get import shown_roles
from pyvelo.config.bindings.vpn_ops import vpn_operations
from pyvelo.config.compare import Action, FieldChange, FieldOutcome, ResourceComparison
from pyvelo.config.flatten import FieldPath
from pyvelo.config.life import Life
from pyvelo.config.model import Profile, ResourceKey, ServiceGroup
from pyvelo.config.model.common import GLOBAL_SEGMENT, NAME
from pyvelo.config.model.profile import Vpn
from pyvelo.config.model.service_group import IcmpMatch
from pyvelo.config.operations import (
    Change,
    Operation,
    Outcomes,
    Refused,
    describe,
    is_create,
    is_delete,
    is_rename,
)
from pyvelo.config.operations.change import (
    AssignProfile,
    SetDeviceSecretsOff,
    UpdateAddressGroupDomains,
    UpdateAddressGroupPrefixes,
    UpdateServiceGroupIcmp,
    UpdateServiceGroupIcmpv6,
    UpdateServiceGroupTcp,
    UpdateServiceGroupUdp,
)
from pyvelo.config.operations.create import (
    CREATES,
    Create,
    CreateAddressGroup,
    CreateProfile,
    CreateServiceGroup,
    ProvisionEdge,
)
from pyvelo.config.operations.delete import (
    DELETES,
    Delete,
    DeleteAddressGroup,
    DeleteEdge,
    DeleteProfile,
    DeleteServiceGroup,
)
from pyvelo.config.operations.record import Created, Phase, VerifiedBy
from pyvelo.config.operations.rename import (
    RENAMES,
    Rename,
    RenameAddressGroup,
    RenameEdge,
    RenameProfile,
    RenameServiceGroup,
)
from pyvelo.config.operations.roles import DisableBackhaul, EnableBackhaul, EnableHub
from pyvelo.config.ownership import Kind
from pyvelo.config.read import read_snapshot
from pyvelo.config.steps import Call, source_of, steps_for
from pyvelo.config.steps_calls import FIELD_OPERATIONS
from schedule_documents import DEFAULTED
from schedule_helpers import GROUP, HUB, HUB_1, SPOKE, SPOKE_1

NET: Final = (IPv4Network("10.9.0.0/24"),)
NET_OLD: Final = (IPv4Network("10.8.0.0/24"),)
DOMAINS: Final = ("login.example.com",)
HUB_2: Final = ResourceKey("Edge", "ut1-hub-2")
WEB: Final = ServiceGroup(kind="ServiceGroup", name="web", tcp=(443,))
SERVICES: Final = ResourceKey("ServiceGroup", WEB.name)
ECHO: Final = (IcmpMatch(type=8),)
SEG: Final = GLOBAL_SEGMENT


class Row(NamedTuple):
    phase: Phase
    family: Literal["create", "change", "rename", "delete"]
    writes: FieldPath | None
    created: Created | None
    done: Literal["compare", "identity", "shown", "none"]
    verified_by: VerifiedBy


SAMPLES: Final[dict[type[Operation], Operation]] = {
    CreateProfile: CreateProfile(SPOKE),
    ProvisionEdge: ProvisionEdge(SPOKE_1, SPOKE, "edge6X0", "lab-licence"),
    SetDeviceSecretsOff: SetDeviceSecretsOff(SPOKE_1),
    AssignProfile: AssignProfile(SPOKE_1, HUB),
    CreateAddressGroup: CreateAddressGroup(GROUP, NET, ()),
    UpdateAddressGroupPrefixes: UpdateAddressGroupPrefixes(GROUP, NET),
    UpdateAddressGroupDomains: UpdateAddressGroupDomains(GROUP, DOMAINS),
    EnableHub: EnableHub(SPOKE, HUB_1, SEG),
    EnableBackhaul: EnableBackhaul(SPOKE, HUB_1, SEG),
    DisableBackhaul: DisableBackhaul(SPOKE, HUB_1, SEG),
    DeleteEdge: DeleteEdge(SPOKE_1),
    DeleteProfile: DeleteProfile(SPOKE),
    DeleteAddressGroup: DeleteAddressGroup(GROUP),
    RenameProfile: RenameProfile(SPOKE, "ut1-spoke-0"),
    RenameEdge: RenameEdge(SPOKE_1, "ut1-spoke-0"),
    RenameAddressGroup: RenameAddressGroup(GROUP, "ut1-dc-0"),
    CreateServiceGroup: CreateServiceGroup(SERVICES, WEB.entries()),
    UpdateServiceGroupTcp: UpdateServiceGroupTcp(SERVICES, (443,)),
    UpdateServiceGroupUdp: UpdateServiceGroupUdp(SERVICES, (53,)),
    UpdateServiceGroupIcmp: UpdateServiceGroupIcmp(SERVICES, ECHO),
    UpdateServiceGroupIcmpv6: UpdateServiceGroupIcmpv6(SERVICES, ECHO),
    DeleteServiceGroup: DeleteServiceGroup(SERVICES),
    RenameServiceGroup: RenameServiceGroup(SERVICES, "web-0"),
}

PROFILE: Final = ("profile",)
PREFIXES: Final = ("prefixes",)
ROWS: Final[dict[type[Operation], Row]] = {
    CreateProfile: Row("build", "create", None, "empty", "identity", "created"),
    ProvisionEdge: Row("build", "create", None, "record", "identity", "created"),
    SetDeviceSecretsOff: Row("build", "change", None, None, "none", "unread"),
    AssignProfile: Row("build", "change", PROFILE, None, "compare", "written"),
    CreateAddressGroup: Row("build", "create", None, "whole", "identity", "created"),
    UpdateAddressGroupPrefixes: Row(
        "build", "change", PREFIXES, None, "compare", "written"
    ),
    UpdateAddressGroupDomains: Row(
        "build", "change", ("domains",), None, "compare", "written"
    ),
    EnableHub: Row("build", "change", None, None, "shown", "shown"),
    EnableBackhaul: Row("build", "change", None, None, "shown", "shown"),
    DisableBackhaul: Row("remove", "change", None, None, "shown", "shown"),
    DeleteEdge: Row("remove", "delete", None, None, "identity", "deleted"),
    DeleteProfile: Row("remove", "delete", None, None, "identity", "deleted"),
    DeleteAddressGroup: Row("remove", "delete", None, None, "identity", "deleted"),
    RenameProfile: Row("build", "rename", NAME, None, "identity", "renamed"),
    RenameEdge: Row("build", "rename", NAME, None, "identity", "renamed"),
    RenameAddressGroup: Row("build", "rename", NAME, None, "identity", "renamed"),
    CreateServiceGroup: Row("build", "create", None, "whole", "identity", "created"),
    UpdateServiceGroupTcp: Row("build", "change", ("tcp",), None, "compare", "written"),
    UpdateServiceGroupUdp: Row("build", "change", ("udp",), None, "compare", "written"),
    UpdateServiceGroupIcmp: Row(
        "build", "change", ("icmp",), None, "compare", "written"
    ),
    UpdateServiceGroupIcmpv6: Row(
        "build", "change", ("icmpv6",), None, "compare", "written"
    ),
    DeleteServiceGroup: Row("remove", "delete", None, None, "identity", "deleted"),
    RenameServiceGroup: Row("build", "rename", NAME, None, "identity", "renamed"),
}
TEXT: Final[dict[type[Operation], str]] = {
    CreateProfile: "create Profile ut1-spoke",
    ProvisionEdge: (
        "provision Edge ut1-spoke-1 on ut1-spoke (edge6X0, licence lab-licence)"
    ),
    SetDeviceSecretsOff: "turn device secrets off on Edge ut1-spoke-1",
    AssignProfile: "assign Edge ut1-spoke-1 to ut1-hub",
    CreateAddressGroup: "create AddressGroup ut1-dc-servers",
    UpdateAddressGroupPrefixes: "update AddressGroup ut1-dc-servers prefixes",
    UpdateAddressGroupDomains: "update AddressGroup ut1-dc-servers domains",
    EnableHub: "enable hub ut1-hub-1 on Profile ut1-spoke (Global Segment)",
    EnableBackhaul: "enable backhaul ut1-hub-1 on Profile ut1-spoke (Global Segment)",
    DisableBackhaul: "disable backhaul ut1-hub-1 on Profile ut1-spoke (Global Segment)",
    DeleteEdge: "delete Edge ut1-spoke-1",
    DeleteProfile: "delete Profile ut1-spoke",
    DeleteAddressGroup: "delete AddressGroup ut1-dc-servers",
    RenameProfile: "rename Profile ut1-spoke-0 to ut1-spoke",
    RenameEdge: "rename Edge ut1-spoke-0 to ut1-spoke-1",
    RenameAddressGroup: "rename AddressGroup ut1-dc-0 to ut1-dc-servers",
    CreateServiceGroup: "create ServiceGroup web",
    UpdateServiceGroupTcp: "update ServiceGroup web tcp",
    UpdateServiceGroupUdp: "update ServiceGroup web udp",
    UpdateServiceGroupIcmp: "update ServiceGroup web icmp",
    UpdateServiceGroupIcmpv6: "update ServiceGroup web icmpv6",
    DeleteServiceGroup: "delete ServiceGroup web",
    RenameServiceGroup: "rename ServiceGroup web-0 to web",
}

UNREAD: Final = {SetDeviceSecretsOff}
FIELD_PAIRS: Final[dict[tuple[Kind, str], tuple[object, object]]] = {
    ("Edge", "profile"): ("ut1-spoke", "ut1-hub"),
    ("Edge", "licence"): ("lab-licence", "other-licence"),
    ("AddressGroup", "prefixes"): (NET_OLD, NET),
    ("AddressGroup", "domains"): ((), DOMAINS),
    ("ServiceGroup", "tcp"): ((80,), (443,)),
    ("ServiceGroup", "udp"): ((), (53,)),
    ("ServiceGroup", "icmp"): ((), ECHO),
    ("ServiceGroup", "icmpv6"): (ECHO, ()),
    ("Profile", "vpn"): (
        Vpn(hubs=("ut1-hub-1",), backhaul=("ut1-hub-1",)),
        Vpn(hubs=("ut1-hub-1", "ut1-hub-2"), backhaul=("ut1-hub-2",)),
    ),
}
CALLS_TESTS: Final = Path(__file__).with_name("test_operation_calls.py")


def members(alias: TypeAliasType) -> set[type[Operation]]:
    found: set[type[Operation]] = set()
    for arg in get_args(alias.__value__):
        found |= members(arg) if isinstance(arg, TypeAliasType) else {arg}
    return found


OPERATIONS: Final = members(Operation)
ORDERED: Final = sorted(OPERATIONS, key=lambda c: c.__name__)


def test_every_operation_has_a_sample_and_a_row() -> None:
    assert set(SAMPLES) == OPERATIONS
    assert set(ROWS) == OPERATIONS
    assert set(TEXT) == OPERATIONS
    assert all(type(op) is cls for cls, op in SAMPLES.items())


@pytest.mark.parametrize("cls", ORDERED)
def test_the_record_states_the_row(cls: type[Operation]) -> None:
    op, row = SAMPLES[cls], ROWS[cls]
    assert (op.phase, op.writes, op.created, op.verified_by) == (
        row.phase,
        row.writes,
        row.created,
        row.verified_by,
    )
    assert describe(op) == TEXT[cls]
    if row.family != "change":
        assert row.done == "identity"
    elif op.writes is not None:
        assert row.done == "compare"
    elif op.verified_by == "shown":
        assert row.done == "shown"
    else:
        assert row.done == "none"


def test_families_partition_the_operations() -> None:
    families = {
        "create": members(Create),
        "change": members(Change),
        "rename": members(Rename),
        "delete": members(Delete),
    }
    assert set(CREATES) == families["create"]
    assert set(DELETES) == families["delete"]
    assert set(RENAMES.values()) == families["rename"]
    assert sum(len(f) for f in families.values()) == len(OPERATIONS)
    assert set().union(*families.values()) == OPERATIONS
    for cls, row in ROWS.items():
        assert cls in families[row.family]
        assert is_create(SAMPLES[cls]) is (row.family == "create")
        assert is_delete(SAMPLES[cls]) is (row.family == "delete")
        assert is_rename(SAMPLES[cls]) is (row.family == "rename")
        assert (row.created is not None) is (row.family == "create")


def test_only_role_calls_are_done_by_what_a_reading_shows() -> None:
    everything = frozenset(SAMPLES.values())
    for cls, op in SAMPLES.items():
        if ROWS[cls].done != "shown":
            assert not op.done(frozenset())
            assert not op.done(everything)
    roles = (SAMPLES[EnableHub], SAMPLES[EnableBackhaul], SAMPLES[DisableBackhaul])
    for objects, done in [
        ({}, [False, False, True]),
        ({(SEG, HUB_1.name): False}, [True, False, True]),
        ({(SEG, HUB_1.name): True}, [True, True, False]),
    ]:
        assert [r.done(shown_roles(SPOKE, objects)) for r in roles] == done


def test_every_written_field_is_bound() -> None:
    for op in SAMPLES.values():
        if op.writes is not None:
            kind = op.resource.kind
            assert (
                source_of(kind, op.writes) is not None
                or op.writes[0] in bindings.RECORD_FIELDS
                or op.writes == NAME
            )


def produced() -> dict[type[Operation], set[str]]:
    found: dict[type[Operation], set[str]] = {}

    def add(producer: str, outcomes: Operation | Outcomes) -> None:
        for op in outcomes if isinstance(outcomes, list) else [outcomes]:
            if not isinstance(op, Refused):
                found.setdefault(type(op), set()).add(producer)

    for key, resource in (*DEFAULTED.resources(), (SERVICES, WEB)):
        add("create_operation", create_operation(key, resource))
    for kind in get_args(Kind.__value__):
        add("delete_operation", delete_operation(ResourceKey(kind, "x")))
        for make in CREATION_CALLS.get(kind, ()):
            add("CREATION_CALLS", make(ResourceKey(kind, "x")))
    assert set(FIELD_PAIRS) == set(FIELD_OPERATIONS)
    for (kind, field), (before, after) in FIELD_PAIRS.items():
        made = FIELD_OPERATIONS[kind, field](ResourceKey(kind, "x"), SEG, before, after)
        add(f"FIELD_OPERATIONS {field}", made)
    for kind in get_args(Kind.__value__):
        renamed = FieldChange(NAME, FieldOutcome.APPLY, "x-0", "x", "x-0")
        comparison = ResourceComparison(
            ResourceKey(kind, "x"), Action.UPDATE, (renamed,), Life.RECORDED
        )
        steps = steps_for(comparison, None, None).build
        add("steps_for name", [s.operation for s in steps if isinstance(s, Call)])
    return found


def test_every_operation_has_exactly_one_producer() -> None:
    found = produced()
    assert set(found) == OPERATIONS
    assert {cls: len(p) for cls, p in found.items()} == dict.fromkeys(OPERATIONS, 1)


def test_unread_calls_are_listed() -> None:
    assert {cls for cls, row in ROWS.items() if row.verified_by == "unread"} == UNREAD


def test_every_operation_has_a_request_test() -> None:
    tree = ast.parse(CALLS_TESTS.read_text())
    called = {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert {cls.__name__ for cls in OPERATIONS} <= called


def test_a_reading_shows_the_role_calls_the_planner_makes_for_it() -> None:
    seen = read_snapshot(snapshot("17-spoke-edges"))[SPOKE]
    assert isinstance(seen.value, Profile)
    made = vpn_operations(SPOKE, SEG, None, seen.value.segments[SEG].vpn)
    assert made
    assert set(made) <= seen.shown
