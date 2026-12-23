from typing import Any, Final

import pytest
from manage_testing import MockVcoClient
from pyvelo.client.enums.enterprise import ObjectGroupType
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.schemas.enterprise import (
    DeleteObjectGroup,
    InsertObjectGroup,
    UpdateObjectGroup,
)
from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.bindings.desired import Desired
from pyvelo.manage.bindings.puts import SERVICE_GROUP_PUTS
from pyvelo.manage.flatten import flatten
from pyvelo.manage.model import ServiceGroup
from pyvelo.manage.model.service_group import PROTOCOLS, EntryField
from pyvelo.manage.read import read_object_group
from pyvelo.manage.snapshot import NOTHING_READ

NAMES: Final = Names.of(NOTHING_READ)
TCP: Final = 6
UDP: Final = 17
ICMP: Final = 1
ICMPV6: Final = 58


def port(proto: int, low: int, high: int | None = None) -> dict[str, Json]:
    return {"proto": proto, "port_low": low, "port_high": low if high is None else high}


def icmp(
    proto: int, type_: int | None, low: int | None, high: int | None
) -> dict[str, Json]:
    return {"proto": proto, "type": type_, "code_low": low, "code_high": high}


def row(*data: Json) -> dict[str, Json]:
    return {
        "id": 7,
        "logicalId": "l",
        "name": "web",
        "type": "port_group",
        "data": list(data),
    }


READS: Final[list[tuple[list[Json], dict[str, Any]]]] = [
    (
        [
            port(TCP, 443),
            port(TCP, 8000, 8100),
            port(UDP, 53),
            icmp(ICMP, 8, None, None),
        ],
        {
            "tcp": (443, {"low": 8000, "high": 8100}),
            "udp": (53,),
            "icmp": ({"type": 8},),
        },
    ),
    (
        [icmp(ICMP, 3, 0, 5), icmp(ICMP, 3, 4, 4)],
        {"icmp": ({"type": 3, "code": 4}, {"type": 3, "code": {"low": 0, "high": 5}})},
    ),
    ([icmp(ICMPV6, 128, None, None)], {"icmpv6": ({"type": 128},)}),
    ([port(TCP, 0), port(UDP, 65535)], {"tcp": (0,), "udp": (65535,)}),
    ([port(UDP, 53), port(TCP, 443)], {"tcp": (443,), "udp": (53,)}),
]
HELD: Final[list[tuple[list[Json], str]]] = [
    ([], "the group is empty"),
    ([port(TCP, 80), port(TCP, 80)], "80"),
    ([port(TCP, -1)], "greater than or equal to 0"),
    ([port(TCP, 65536)], "less than or equal to 65535"),
    (
        [{**port(TCP, 80), "type": 8, "code_low": 0, "code_high": 0}],
        "a port row with ICMP keys",
    ),
    ([icmp(ICMP, None, None, None)], "type"),
    ([{"proto": 47, "port_low": -1, "port_high": -1}], "protocol 47 is not TCP"),
    ([port(TCP, 80), {"proto": 6, "port_low": 1}], "port_high"),
]


@pytest.mark.parametrize(("data", "fields"), READS)
def test_a_stored_service_group_reads_as_its_entries(
    data: list[Json], fields: dict[str, Any]
) -> None:
    observation = read_object_group("ServiceGroup", row(*data), NAMES)
    expected = ServiceGroup.model_validate(
        {"kind": "ServiceGroup", "name": "web", **fields}
    )
    assert observation.held == {}
    assert observation.value == expected


@pytest.mark.parametrize(("data", "reason"), HELD)
def test_a_stored_service_group_the_files_cannot_state_is_held_whole(
    data: list[Json], reason: str
) -> None:
    held = read_object_group("ServiceGroup", row(*data), NAMES).held
    assert list(held) == [()]
    assert reason in held[()]


def test_rows_in_another_order_read_as_the_same_group() -> None:
    rows = [port(TCP, 443), port(TCP, 22), port(UDP, 53), icmp(ICMP, 8, None, None)]
    first = read_object_group("ServiceGroup", row(*rows), NAMES).value
    again = read_object_group("ServiceGroup", row(*reversed(rows)), NAMES).value
    assert flatten(first) == flatten(again)


def read_group(stored: dict[str, Json]) -> ServiceGroup:
    group = read_object_group("ServiceGroup", stored, NAMES).value
    assert isinstance(group, ServiceGroup)
    return group


PUTS: Final = {put.binding.field: put.put for put in SERVICE_GROUP_PUTS}


@pytest.mark.parametrize("field", PROTOCOLS)
@pytest.mark.parametrize("data", [data for data, _ in READS])
def test_each_put_reads_back_and_keeps_the_other_fields(
    field: EntryField, data: list[Json]
) -> None:
    stored = row(port(UDP, 53), port(TCP, 443), icmp(ICMPV6, 1, None, None))
    before = read_group(stored)
    wanted = dict(read_group(row(*data)))[field]
    written = PUTS[field](
        stored, wanted, Desired.of(NOTHING_READ, "v", comment_stamp=None)
    )
    assert read_group(written) == before.model_copy(update={field: wanted})
    if wanted != dict(before)[field]:
        rows = written["data"]
        assert isinstance(rows, list)
        protocols = [r["proto"] for r in rows if isinstance(r, dict)]
        assert protocols == [p for p in PROTOCOLS.values() for q in protocols if q == p]
    else:
        assert written == stored


async def insert(
    client: MockVcoClient, data: list[dict[str, Json]], name: str = "web"
) -> int:
    made = await client.enterprise.insert_object_group.send(
        InsertObjectGroup(name=name, type_=ObjectGroupType.PORT_GROUP, data=data)
    )
    return made.id_


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ([{"proto": 47}], "Protocol must be either set to 6"),
        ([{"proto": 6, "port_low": 1}], "does not specify port_high"),
        ([port(TCP, 900, 800)], "port_low is greater than port_high"),
        ([{"proto": 1, "type": 8}], "dont have type/ code_low/ code_high"),
        ([port(TCP, n) for n in range(257)], "Number of rules greater than 256"),
    ],
)
async def test_the_fake_refuses_rows_the_vco_refuses(
    data: list[dict[str, Json]], message: str
) -> None:
    client = MockVcoClient()
    with pytest.raises(VcoOperationError, match=message):
        _ = await insert(client, data)
    number = await insert(client, [port(TCP, 80)])
    with pytest.raises(VcoOperationError, match=message):
        _ = await client.enterprise.update_object_group.send(
            UpdateObjectGroup(id_=number, data=data)
        )


async def test_the_fake_refuses_a_name_that_differs_only_in_case() -> None:
    client = MockVcoClient()
    _ = await insert(client, [port(TCP, 80)])
    with pytest.raises(VcoOperationError, match="Internal error"):
        _ = await insert(client, [port(TCP, 80)], name="WEB")


async def test_the_fake_refuses_deleting_a_group_a_rule_names() -> None:
    client = MockVcoClient()
    number = await insert(client, [port(TCP, 80)])
    client.store.object_store.store.rows[1] = {
        "refs": {"objectGroup:portGroup": [{"enterpriseObjectId": number}]}
    }
    with pytest.raises(VcoOperationError, match=f"Object with id:{number} is in use"):
        await client.enterprise.delete_object_group.send(DeleteObjectGroup(id_=number))
