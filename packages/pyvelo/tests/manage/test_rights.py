from collections.abc import Mapping
from typing import Final

import httpx2
import pytest
from pyvelo.client import VcoClient
from pyvelo.client.schemas.role import SessionPrivileges
from pyvelo.manage.needed_rights import EVERY_RIGHT, READ_RIGHTS, rights_of
from pyvelo.manage.operations import Operation, classes_of
from pyvelo.manage.operations.change import (
    AssignProfile,
    SetDeviceSecretsOff,
    UpdateAddressGroupDomains,
    UpdateAddressGroupPrefixes,
    UpdateServiceGroupIcmp,
    UpdateServiceGroupIcmpv6,
    UpdateServiceGroupTcp,
    UpdateServiceGroupUdp,
)
from pyvelo.manage.operations.create import (
    CreateAddressGroup,
    CreateProfile,
    CreateServiceGroup,
    ProvisionEdge,
)
from pyvelo.manage.operations.delete import (
    DeleteAddressGroup,
    DeleteEdge,
    DeleteProfile,
    DeleteServiceGroup,
)
from pyvelo.manage.operations.rename import (
    RenameAddressGroup,
    RenameEdge,
    RenameProfile,
    RenameServiceGroup,
)
from pyvelo.manage.operations.roles import DisableBackhaul, EnableBackhaul, EnableHub
from pyvelo.manage.rights import Right, held_rights, lacking
from pyvelo.manage.steps import Call, Write
from pyvelo.testing import make_jsonrpc_response, make_transport
from schedule_helpers import SPOKE, SPOKE_1

READ_EDGE: Final = Right("READ", "EDGE")
UPDATE_EDGE: Final = Right("UPDATE", "EDGE")
DELETE_EDGE: Final = Right("DELETE", "EDGE")
MANAGE_EDGE: Final = Right("MANAGE", "EDGE")
UPDATE_PROFILE: Final = Right("UPDATE", "ENTERPRISE_PROFILE")
READS: Final = {
    "READ:ENTERPRISE",
    "READ:ENTERPRISE_PROFILE",
    "READ:EDGE",
    "READ:OBJECT_GROUP",
    "READ:NETWORK_SERVICE",
}
ORDERED: Final = sorted(classes_of(Operation), key=lambda c: c.__name__)

NEEDED: Final[Mapping[type[Operation], set[str]]] = {
    CreateProfile: {"CREATE:ENTERPRISE_PROFILE"},
    RenameProfile: {"UPDATE:ENTERPRISE_PROFILE"},
    DeleteProfile: {"DELETE:ENTERPRISE_PROFILE"},
    ProvisionEdge: {"CREATE:EDGE", "READ:LICENSE"},
    SetDeviceSecretsOff: {"UPDATE:EDGE", "UPDATE:ENTERPRISE_KEYS"},
    AssignProfile: {"UPDATE:EDGE", "UPDATE:ENTERPRISE_PROFILE"},
    RenameEdge: {"UPDATE:EDGE"},
    DeleteEdge: {"DELETE:EDGE"},
    EnableHub: {"UPDATE:EDGE"},
    EnableBackhaul: {"UPDATE:EDGE"},
    DisableBackhaul: {"UPDATE:EDGE"},
    CreateAddressGroup: {"CREATE:OBJECT_GROUP"},
    UpdateAddressGroupPrefixes: {"UPDATE:OBJECT_GROUP"},
    UpdateAddressGroupDomains: {"UPDATE:OBJECT_GROUP"},
    RenameAddressGroup: {"UPDATE:OBJECT_GROUP"},
    DeleteAddressGroup: {"DELETE:OBJECT_GROUP"},
    CreateServiceGroup: {"CREATE:OBJECT_GROUP"},
    UpdateServiceGroupTcp: {"UPDATE:OBJECT_GROUP"},
    UpdateServiceGroupUdp: {"UPDATE:OBJECT_GROUP"},
    UpdateServiceGroupIcmp: {"UPDATE:OBJECT_GROUP"},
    UpdateServiceGroupIcmpv6: {"UPDATE:OBJECT_GROUP"},
    RenameServiceGroup: {"UPDATE:OBJECT_GROUP"},
    DeleteServiceGroup: {"DELETE:OBJECT_GROUP"},
}


def row(right: str, *, denied: bool = False) -> dict[str, str | int | None]:
    action, name = right.split(":")
    return {
        "id": 25,
        "privilege": None,
        "action": action,
        "object": name,
        "isDeny": int(denied),
    }


def held(**rows: list[dict[str, str | int | None]]) -> frozenset[Right]:
    return held_rights(SessionPrivileges.model_validate(rows))


def test_only_the_rights_the_vco_compares_count() -> None:
    assert held(
        SDWAN=[row("READ:EDGE"), row("NONE:EDGE"), row("FLY:EDGE")],
        ADMIN=[row("UPDATE:EDGE")],
        REPORTING=[row("DELETE:EDGE")],
    ) == {READ_EDGE, UPDATE_EDGE}


def test_manage_stands_for_every_action() -> None:
    assert lacking({MANAGE_EDGE}, {READ_EDGE, DELETE_EDGE}) == ()


def test_what_is_lacking_is_named_in_order() -> None:
    needed = [UPDATE_PROFILE, READ_EDGE, Right("CREATE", "EDGE"), UPDATE_PROFILE]
    assert [str(right) for right in lacking({READ_EDGE}, needed)] == [
        "CREATE:EDGE",
        "UPDATE:ENTERPRISE_PROFILE",
    ]


@pytest.mark.parametrize("application", ["SDWAN", "ADMIN"])
def test_a_denied_right_is_not_held_beside_manage(application: str) -> None:
    rows = {"SDWAN": [row("MANAGE:EDGE")], "ADMIN": [row("MANAGE:LICENSE")]}
    rows[application].append(row("UPDATE:EDGE", denied=True))
    found = held(**rows)
    assert lacking(found, {READ_EDGE, UPDATE_EDGE, DELETE_EDGE}) == (UPDATE_EDGE,)
    assert Right("MANAGE", "LICENSE") in found


def test_a_denied_right_is_not_held_though_another_row_gives_it() -> None:
    rows = [row("UPDATE:EDGE", denied=True), row("UPDATE:EDGE"), row("READ:EDGE")]
    assert held(SDWAN=rows) == {READ_EDGE}


def test_a_denied_manage_denies_every_action() -> None:
    assert held(
        SDWAN=[row("READ:EDGE"), row("MANAGE:EDGE"), row("READ:LICENSE")],
        ADMIN=[row("MANAGE:EDGE", denied=True)],
    ) == {Right("READ", "LICENSE")}


@pytest.mark.parametrize("operation", ORDERED)
def test_each_operation_states_the_right_the_vco_asks_for(
    operation: type[Operation],
) -> None:
    assert {str(right) for right in operation.rights} == NEEDED[operation]


def test_steps_need_the_rights_of_their_calls_and_writes() -> None:
    delete = Call(DeleteEdge(SPOKE_1))
    assert rights_of([]) == frozenset()
    assert rights_of([delete]) == {DELETE_EDGE}
    for resource in (SPOKE, SPOKE_1):
        write = Write(resource, "QOS", (), "build")
        assert rights_of([delete, write]) == {DELETE_EDGE, UPDATE_PROFILE}


def test_every_right_is_that_of_the_reads_the_operations_and_the_writes() -> None:
    assert {str(right) for right in READ_RIGHTS} == READS
    assert {str(right) for right in EVERY_RIGHT} == READS.union(*NEEDED.values())


async def test_a_session_tells_its_rights() -> None:
    def answer(request: httpx2.Request) -> httpx2.Response:
        assert b"role/getSessionPrivileges" in request.content
        answered = make_jsonrpc_response({"SDWAN": [row("READ:EDGE")]})
        return httpx2.Response(200, json=answered)

    async with VcoClient(
        "test.velocloud.net", "test-token", transport=make_transport(answer)
    ) as client:
        assert held_rights(await client.role.get_session_privileges()) == {READ_EDGE}
