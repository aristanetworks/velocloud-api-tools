from collections.abc import Sequence
from typing import assert_type

from enterprise_helpers import add_security_object
from pyvelo.client.models.enterprise import SecurityServiceGroupRef
from pyvelo.client.schemas.enterprise import (
    AddressObjectGroup,
    GetAddressObjectGroups,
    GetObjectGroups,
    GetSecurityServiceGroupObjectGroups,
    SecurityServiceGroupObjectGroup,
)
from pyvelo.engine.json import Json
from pyvelo.testing import MockVcoClient

ADDRESSES: list[Json] = [
    {"ip": "10.0.0.1", "rule_type": "exact", "mask": "255.255.255.255"}
]


def _seeded() -> tuple[MockVcoClient, int]:
    client = MockVcoClient()
    _ = add_security_object(client, "address_group", "Servers", ADDRESSES)
    idps, _ = add_security_object(
        client,
        "idps",
        "Strict",
        {"idsEnabled": True, "ipsEnabled": True, "logEnabled": False},
    )
    _ = add_security_object(
        client, "securityServiceGroup", "Group", {"idps": {"id": idps}}
    )
    return client, idps


async def test_a_typed_listing_returns_only_its_type_as_its_row_class() -> None:
    client, idps = _seeded()
    rows = await client.get_object_groups(GetSecurityServiceGroupObjectGroups())
    assert [type(r) for r in rows] == [SecurityServiceGroupObjectGroup]
    held = rows[0].data.idps
    assert isinstance(held, SecurityServiceGroupRef)
    assert held.id == idps


async def test_an_untyped_listing_returns_every_type() -> None:
    client, _ = _seeded()
    rows = await client.get_object_groups(GetObjectGroups())
    assert sorted(type(r).__name__ for r in rows) == [
        "AddressObjectGroup",
        "IdpsObjectGroup",
        "SecurityServiceGroupObjectGroup",
    ]


async def test_an_address_listing_is_typed_as_address_rows() -> None:
    client, _ = _seeded()
    rows = assert_type(
        await client.get_object_groups(GetAddressObjectGroups()),
        Sequence[AddressObjectGroup],
    )
    assert [r.name for r in rows] == ["Servers"]
