import inspect
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Final
from unittest.mock import patch

import httpx2
import pytest
from pyvelo import resolvers
from pyvelo.client import (
    EnterpriseClient,
    NotForOneEnterpriseError,
    VcoClient,
    VcoClientNotInitializedError,
    VcoClientProtocol,
    VcoReadOnlyError,
)
from pyvelo.client.enums import UserType
from pyvelo.client.protocol import group_types
from pyvelo.client.schemas.generic import GenericRequest, GenericResult
from pyvelo.client.schemas.network import GetNetworkEnterprises
from pyvelo.core.identity import EnterpriseIdentity
from pyvelo.resolvers import BaseResolver, ResolverContext
from pyvelo.testing import MockVcoClientFactory

from ._client_support import make_client
from ._type_support import JsonObject, JsonValue, json_object, recorder

NO_ROWS: Final[JsonObject] = {"data": [], "metaData": {"more": False}}
NO_APPLICATIONS: Final[JsonObject] = {
    "applications": [],
    "applicationClasses": [],
    "applicationClassToApplication": {},
    "applicationToApplicationClass": {},
}
LOGICAL_ID: Final = uuid.UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
OF_THE_WHOLE_CLIENT: Final = {"read_only", "vco_fingerprint", "determine_user_type"}
REFUSED: Final[dict[str, Callable[[EnterpriseClient, Path], object]]] = {
    "portal": lambda c, _: c.portal("a/b", GenericRequest(), GenericResult),
    "portal_list": lambda c, _: c.portal_list("a/b", GenericRequest(), GenericResult),
    "portal_paginated": lambda c, _: c.portal_paginated(
        "a/b", GetNetworkEnterprises(), GenericResult
    ),
    "paged": lambda c, _: c.paged("a/b", GetNetworkEnterprises(), GenericResult),
    "search": lambda c, _: c.search("firewall", LOGICAL_ID, {}),
    "execute_vco_api": lambda c, _: c.execute_vco_api("/edge/getEdge", {}),
    "websocket": lambda c, _: c.websocket(),
    "close_websocket": lambda c, _: c.close_websocket(),
    "on_exchange": lambda c, _: c.on_exchange(None),
    "enable_dump": lambda c, path: c.enable_dump(path),
}


@pytest.mark.parametrize(
    "enterprise", [7, EnterpriseIdentity(7, LOGICAL_ID, "Acme")], ids=["id", "identity"]
)
async def test_a_customer_s_client_sends_its_enterprise(
    sent: list[JsonObject], enterprise: int | EnterpriseIdentity
) -> None:
    whole = make_client(recorder(sent, {"id": 1, "rows": 1}))
    acme = whole.for_enterprise(enterprise)
    _ = await acme.edge.delete_edge(id_=1)
    assert sent == [{"id": 1, "enterpriseId": 7}]
    assert acme.own_enterprise == 7
    assert acme.whole is whole
    assert whole.own_enterprise is None


async def test_customers_and_the_client_share_one_window(
    sent: list[JsonObject], mock_vco_client: MockVcoClientFactory
) -> None:
    waits: list[float] = []

    async def sleep(seconds: float) -> None:
        waits.append(seconds)

    client = await mock_vco_client(recorder(sent, NO_ROWS), max_requests_per_window=3)
    acme, other = client.for_enterprise(7), client.for_enterprise(8)
    with patch("pyvelo.client.vco_client.sleep", side_effect=sleep):
        for one in (acme, other, client):
            _ = await one.enterprise.get_enterprise_edges()
        assert waits == []
        _ = await acme.enterprise.get_enterprise_edges()
    assert [params.get("enterpriseId") for params in sent] == [7, 8, None, 7]
    assert len(waits) == 1


async def test_a_read_only_client_gives_read_only_ones(sent: list[JsonObject]) -> None:
    client = make_client(recorder(sent, {}), read_only=True)
    acme = client.for_enterprise(7)
    assert acme.read_only
    assert not make_client(recorder(sent, {})).for_enterprise(7).read_only
    with pytest.raises(VcoReadOnlyError):
        _ = await acme.edge.delete_edge(id_=1)
    assert sent == []


async def test_one_made_before_the_block_works_in_it(sent: list[JsonObject]) -> None:
    client = VcoClient("test.velocloud.net", "test-token")
    acme = client.for_enterprise(7)
    with pytest.raises(VcoClientNotInitializedError):
        _ = await acme.enterprise.get_enterprise_edges()
    http = httpx2.AsyncClient(
        base_url="https://test.velocloud.net",
        transport=httpx2.MockTransport(recorder(sent, NO_ROWS)),
    )
    with patch.object(client, "_new_http_client", return_value=http):
        async with client:
            assert await acme.enterprise.get_enterprise_edges() == []
    with pytest.raises(VcoClientNotInitializedError):
        _ = await acme.enterprise.get_enterprise_edges()
    assert len(sent) == 1


async def test_it_cannot_be_opened(sent: list[JsonObject]) -> None:
    acme = make_client(recorder(sent, {})).for_enterprise(7)
    with pytest.raises(TypeError, match="VcoClient"):
        _ = await acme.__aenter__()


def test_it_opens_no_connection_of_its_own(sent: list[JsonObject]) -> None:
    acme = make_client(recorder(sent, {})).for_enterprise(7)
    with pytest.raises(TypeError, match="VcoClient"):
        _ = acme._new_http_client()  # pyright: ignore[reportPrivateUsage]  # the one place a connection is made


@pytest.mark.parametrize("enterprise", [None, True, "7"])
def test_a_client_for_no_enterprise_is_refused(
    sent: list[JsonObject], enterprise: object
) -> None:
    client = make_client(recorder(sent, {}))
    with pytest.raises(TypeError, match="enterprise"):
        _ = client.for_enterprise(enterprise)  # pyright: ignore[reportArgumentType]  # what the types refuse


@pytest.mark.parametrize("operation", REFUSED)
def test_what_is_not_for_one_enterprise_is_refused(
    sent: list[JsonObject], tmp_path: Path, operation: str
) -> None:
    acme = make_client(recorder(sent, {})).for_enterprise(7)
    dump = tmp_path / "dump"
    with pytest.raises(NotForOneEnterpriseError, match="for_enterprise") as caught:
        _ = REFUSED[operation](acme, dump)
    assert caught.value.operation == operation
    assert sent == []
    assert not dump.exists()


def test_it_makes_no_client_for_another() -> None:
    assert not hasattr(EnterpriseClient, "for_enterprise")


def test_each_public_method_is_decided() -> None:
    public = {
        name
        for name in {
            *dir(VcoClientProtocol),
            *inspect.get_annotations(VcoClientProtocol),
        }
        if not name.startswith("_")
    }
    handled = {*REFUSED, *OF_THE_WHOLE_CLIENT, "own_enterprise"}
    assert public - {name for name, _ in group_types()} == handled
    assert handled <= vars(EnterpriseClient).keys()


async def test_the_whole_client_answers_about_the_vco_and_the_token(
    sent: list[JsonObject],
) -> None:
    methods: list[str] = []
    client = make_client(recorder(sent, [], methods=methods))
    acme = client.for_enterprise(7)
    assert acme.vco_fingerprint == client.vco_fingerprint
    assert await acme.determine_user_type() is UserType.OPERATOR
    assert methods == ["network/getNetworkEnterprises"]
    assert "enterpriseId" not in sent[0]


def test_the_age_of_events_is_not_shared(sent: list[JsonObject]) -> None:
    client = make_client(recorder(sent, {}))
    a, b = client.for_enterprise(7), client.for_enterprise(8)
    assert a.event._event_age is not b.event._event_age  # pyright: ignore[reportPrivateUsage]  # the state that must not be shared


def _resolver_types() -> list[type[BaseResolver[object]]]:
    exported: list[object] = [getattr(resolvers, name) for name in resolvers.__all__]
    return [
        found
        for found in exported
        if isinstance(found, type)
        and issubclass(found, BaseResolver)
        and found is not BaseResolver
    ]


_ANSWERS: Final[dict[str, JsonValue]] = {
    "enterprise/getEnterpriseEdges": NO_ROWS,
    "enterprise/getEnterpriseEdgeList": NO_ROWS,
    "enterprise/getEnterprise": {
        "id": 7,
        "created": "2026-01-01T00:00:00.000Z",
        "name": "Acme",
        "logicalId": str(LOGICAL_ID),
    },
    "configuration/getApplications": {
        "all": NO_APPLICATIONS,
        "routable": NO_APPLICATIONS,
    },
}


@pytest.mark.parametrize("resolver_type", _resolver_types())
async def test_every_resolver_loads_through_a_customer_s_client(
    sent: list[JsonObject], resolver_type: type[BaseResolver[object]]
) -> None:
    methods: list[str] = []
    client = make_client(
        recorder(sent, lambda _: _ANSWERS.get(methods[-1], []), methods=methods)
    )
    resolver = resolver_type(client.for_enterprise(7))
    await resolver.load(ResolverContext())
    assert resolver.loaded
    assert sent
    assert all(json_object(params)["enterpriseId"] == 7 for params in sent)
