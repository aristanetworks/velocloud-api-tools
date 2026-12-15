import ast
from ipaddress import IPv4Network
from pathlib import Path
from typing import Final, NamedTuple, TypeAliasType, get_args

import pytest
from pyvelo.config import bindings
from pyvelo.config.bindings.resources_ops import (
    CREATION_CALLS,
    create_operation,
    delete_operation,
)
from pyvelo.config.flatten import FieldPath
from pyvelo.config.model import ResourceKey
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.model.profile import Vpn
from pyvelo.config.operation_terms import Created, Phase, VerifiedBy
from pyvelo.config.operations import (
    CREATES,
    DELETES,
    AssignProfile,
    Change,
    Create,
    CreateAddressGroup,
    CreateProfile,
    Delete,
    DeleteAddressGroup,
    DeleteEdge,
    DeleteProfile,
    Operation,
    ProvisionEdge,
    SetDeviceSecretsOff,
    UpdateAddressGroup,
    describe,
    is_create,
    is_delete,
)
from pyvelo.config.operations_roles import DisableBackhaul, EnableBackhaul, EnableHub
from pyvelo.config.ownership import Kind
from pyvelo.config.steps import FIELD_OPERATIONS, source_of
from schedule_documents import DEFAULTED, GROUP, HUB, HUB_1, SPOKE, SPOKE_1

NET: Final = (IPv4Network("10.9.0.0/24"),)
NET_OLD: Final = (IPv4Network("10.8.0.0/24"),)
HUB_2: Final = ResourceKey("Edge", "ut1-hub-2")
SEG: Final = GLOBAL_SEGMENT


class Row(NamedTuple):
    phase: Phase
    family: str
    writes: FieldPath | None
    created: Created | None
    done: str
    verified_by: VerifiedBy
    text: str


SAMPLES: Final[dict[type, Operation]] = {
    CreateProfile: CreateProfile(SPOKE),
    ProvisionEdge: ProvisionEdge(SPOKE_1, SPOKE, "edge6X0", "lab-licence"),
    SetDeviceSecretsOff: SetDeviceSecretsOff(SPOKE_1),
    AssignProfile: AssignProfile(SPOKE_1, HUB),
    CreateAddressGroup: CreateAddressGroup(GROUP, NET),
    UpdateAddressGroup: UpdateAddressGroup(GROUP, NET),
    EnableHub: EnableHub(SPOKE, HUB_1, SEG),
    EnableBackhaul: EnableBackhaul(SPOKE, HUB_1, SEG),
    DisableBackhaul: DisableBackhaul(SPOKE, HUB_1, SEG),
    DeleteEdge: DeleteEdge(SPOKE_1),
    DeleteProfile: DeleteProfile(SPOKE),
    DeleteAddressGroup: DeleteAddressGroup(GROUP),
}

# fmt: off
ROWS: Final[dict[type, Row]] = {
    CreateProfile: Row("build", "create", None, "empty", "identity", "created",
        "create Profile ut1-spoke"),
    ProvisionEdge: Row("build", "create", None, "record", "identity", "created",
        "provision Edge ut1-spoke-1 on ut1-spoke (edge6X0, licence lab-licence)"),
    SetDeviceSecretsOff: Row("build", "change", None, None, "none", "unread",
        "turn device secrets off on Edge ut1-spoke-1"),
    AssignProfile: Row("build", "change", ("profile",), None, "compare", "written",
        "assign Edge ut1-spoke-1 to ut1-hub"),
    CreateAddressGroup: Row("build", "create", None, "whole", "identity", "created",
        "create AddressGroup ut1-dc-servers"),
    UpdateAddressGroup: Row(
        "build", "change", ("prefixes",), None, "compare", "written",
        "update AddressGroup ut1-dc-servers"),
    EnableHub: Row("build", "change", None, None, "shown", "shown",
        "enable hub ut1-hub-1 on Profile ut1-spoke (Global Segment)"),
    EnableBackhaul: Row("build", "change", None, None, "shown", "shown",
        "enable backhaul ut1-hub-1 on Profile ut1-spoke (Global Segment)"),
    DisableBackhaul: Row("remove", "change", None, None, "shown", "shown",
        "disable backhaul ut1-hub-1 on Profile ut1-spoke (Global Segment)"),
    DeleteEdge: Row("remove", "delete", None, None, "identity", "deleted",
        "delete Edge ut1-spoke-1"),
    DeleteProfile: Row("remove", "delete", None, None, "identity", "deleted",
        "delete Profile ut1-spoke"),
    DeleteAddressGroup: Row("remove", "delete", None, None, "identity", "deleted",
        "delete AddressGroup ut1-dc-servers"),
}
# fmt: on

UNREAD: Final = {SetDeviceSecretsOff}
FIELD_PAIRS: Final[dict[tuple[Kind, str], tuple[object, object]]] = {
    ("Edge", "profile"): ("ut1-spoke", "ut1-hub"),
    ("Edge", "licence"): ("lab-licence", "other-licence"),
    ("AddressGroup", "prefixes"): (NET_OLD, NET),
    ("Profile", "vpn"): (
        Vpn(hubs=("ut1-hub-1",), backhaul=("ut1-hub-1",)),
        Vpn(hubs=("ut1-hub-1", "ut1-hub-2"), backhaul=("ut1-hub-2",)),
    ),
}
CALLS_TESTS: Final = Path(__file__).with_name("test_operation_calls.py")


def members(alias: TypeAliasType) -> set[type]:
    found: set[type] = set()
    for arg in get_args(alias.__value__):
        found |= members(arg) if isinstance(arg, TypeAliasType) else {arg}
    return found


OPERATIONS: Final = members(Operation)
ORDERED: Final = sorted(OPERATIONS, key=lambda c: c.__name__)


def test_every_operation_has_a_sample_and_a_row() -> None:
    assert set(SAMPLES) == OPERATIONS
    assert set(ROWS) == OPERATIONS
    assert all(type(op) is cls for cls, op in SAMPLES.items())


@pytest.mark.parametrize("cls", ORDERED)
def test_the_record_states_the_row(cls: type) -> None:
    op, row = SAMPLES[cls], ROWS[cls]
    assert (op.phase, op.writes, op.created, op.verified_by) == (
        row.phase,
        row.writes,
        row.created,
        row.verified_by,
    )
    assert describe(op) == row.text


def test_families_partition_the_operations() -> None:
    creates, changes, deletes = members(Create), members(Change), members(Delete)
    assert set(CREATES) == creates
    assert set(DELETES) == deletes
    assert creates | changes | deletes == OPERATIONS
    assert not creates & changes
    assert not creates & deletes
    assert not changes & deletes
    for cls, row in ROWS.items():
        family = {cls in creates: "create", cls in deletes: "delete"}.get(True)
        assert (family or "change") == row.family
        assert is_create(SAMPLES[cls]) is (row.family == "create")
        assert is_delete(SAMPLES[cls]) is (row.family == "delete")
        assert (row.created is not None) is (row.family == "create")


def test_only_role_calls_are_done_by_what_a_reading_shows() -> None:
    listed = EnableHub(SPOKE, HUB_1, SEG)
    backhaul = EnableBackhaul(SPOKE, HUB_1, SEG)
    everything = frozenset({*SAMPLES.values(), listed, backhaul})
    for cls, op in SAMPLES.items():
        if ROWS[cls].done != "shown":
            assert not op.done(frozenset())
            assert not op.done(everything)
    roles = (SAMPLES[EnableHub], SAMPLES[EnableBackhaul], SAMPLES[DisableBackhaul])
    assert [r.done(frozenset()) for r in roles] == [False, False, True]
    assert [r.done(frozenset({listed})) for r in roles] == [True, False, True]
    assert [r.done(frozenset({listed, backhaul})) for r in roles] == [
        True,
        True,
        False,
    ]


def test_every_written_field_is_bound() -> None:
    for op in SAMPLES.values():
        if op.writes is not None:
            kind = op.resource.kind
            assert (
                source_of(kind, op.writes) is not None
                or op.writes[0] in bindings.RECORD_FIELDS
            )


def produced() -> dict[type, set[str]]:
    found: dict[type, set[str]] = {}

    def add(producer: str, outcomes: object) -> None:
        for op in outcomes if isinstance(outcomes, list) else [outcomes]:
            if type(op) in OPERATIONS:
                found.setdefault(type(op), set()).add(producer)

    for key, resource in DEFAULTED.resources():
        add("create_operation", create_operation(key, resource))
    for kind in get_args(Kind.__value__):
        add("delete_operation", delete_operation(ResourceKey(kind, "x")))
        for make in CREATION_CALLS.get(kind, ()):
            add("CREATION_CALLS", make(ResourceKey(kind, "x")))
    assert set(FIELD_PAIRS) == set(FIELD_OPERATIONS)
    for (kind, field), (before, after) in FIELD_PAIRS.items():
        made = FIELD_OPERATIONS[kind, field](ResourceKey(kind, "x"), SEG, before, after)
        add(f"FIELD_OPERATIONS {field}", made)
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
