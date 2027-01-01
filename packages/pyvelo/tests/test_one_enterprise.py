from collections.abc import Awaitable, Callable, Iterator, Mapping
from datetime import UTC, datetime, timedelta
from inspect import iscoroutinefunction
from typing import Final, Protocol, runtime_checkable
from uuid import UUID

import pytest
from pyvelo.client import (
    NotForOneEnterpriseError,
    OtherEnterpriseNamedError,
    VcoClientProtocol,
)
from pyvelo.client.endpoints import Declared, Group, ListCall
from pyvelo.client.enums import DegradationViewBy
from pyvelo.client.enums.metrics import FirewallIdpsViewBy
from pyvelo.client.paged import Paged
from pyvelo.client.protocol import group_types
from pyvelo.client.schemas.edge import GetEdge
from pyvelo.client.schemas.monitoring import LinkInsightsInterval
from pyvelo.client.schemas.network import GetNetworkEnterprises
from pyvelo.core import ApiInterval, VcoModel

from ._client_support import make_client
from ._type_support import JsonObject, recorder

type AnyOperation = Declared[..., VcoModel, object]
type Send = Callable[[VcoClientProtocol, int], Awaitable[object]]

OWN: Final = 7
OTHER: Final = 9
LOGICAL_ID: Final = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
START: Final = datetime(2026, 1, 1, tzinfo=UTC)
HOUR: Final = ApiInterval(start=START, end=START + timedelta(hours=1))
ABOUT_THE_VCO: Final = {
    "system.get_version_info",
    "software_update.get_software_updates_list",
    "software_update.get_firmware_updates_list",
    "firewall.get_malicious_ip_categories",
}
IGNORES_ENTERPRISE: Final[Mapping[str, Send]] = {
    "monitoring.get_aggregate_enterprise_events": lambda c, n: (
        c.monitoring.get_aggregate_enterprise_events(interval=HOUR, enterprise_id=n)
    ),
    "monitoring.get_aggregates": lambda c, n: c.monitoring.get_aggregates(
        enterprise_id=n
    ),
    "gateway.get_gateway_edge_assignments": lambda c, n: (
        c.gateway.get_gateway_edge_assignments(gateway_id=1, enterprise_id=n)
    ),
    "monitoring.get_network_gateway_status": lambda c, n: (
        c.monitoring.get_network_gateway_status(time=START, enterprise_id=n)
    ),
    "metrics.get_gateway_status_series": lambda c, n: (
        c.metrics.get_gateway_status_series(
            gateway_id=1, interval=HOUR, enterprise_id=n
        )
    ),
    "enterprise_proxy.get_enterprise_proxy_property": lambda c, n: (
        c.enterprise_proxy.get_enterprise_proxy_property(name="x", enterprise_id=n)
    ),
    "disaster_recovery.get_replication_status": lambda c, n: (
        c.disaster_recovery.get_replication_status(enterprise_id=n)
    ),
    "disaster_recovery.get_replication_blob": lambda c, n: (
        c.disaster_recovery.get_replication_blob(enterprise_id=n)
    ),
    "migration.get_migration_gateways": lambda c, n: c.migration.get_migration_gateways(
        enterprise_id=n
    ),
}
OTHER_NAMES_OF_AN_ENTERPRISE: Final = {
    "enterprise_logical_id",
    "enterprises",
    "enterprise_ids",
}


def declared() -> Iterator[tuple[str, AnyOperation]]:
    for group_name, group in group_types():
        for name, member in vars(group).items():
            if isinstance(member, Declared):
                yield f"{group_name}.{name}", member


OPERATIONS: Final = dict(declared())
NAMING_FIELDS: Final = [
    (name, field)
    for name, operation in OPERATIONS.items()
    if name not in IGNORES_ENTERPRISE
    for field in (
        "enterprise_id",
        operation.enterprise_list,
        *sorted(operation.enterprise_selectors),
    )
    if field is not None and field in operation.model.model_fields
]
NAMING: Final[Mapping[str, Send]] = {
    "Call": lambda c, n: c.edge.get_edge(id_=1, enterprise_id=n),
    "HandledCall": lambda c, n: c.pki.renew_edge_certificate(
        edge_id=1, enterprise_id=n
    ),
    "WriteCall": lambda c, n: c.edge.delete_edge(id_=1, enterprise_id=n),
    "FilteredCall": lambda c, n: c.monitoring.get_link_flap_summary(
        interval=LinkInsightsInterval(start=START, end=START + timedelta(days=1)),
        view_by=DegradationViewBy.LINK,
        enterprise_id=n,
    ),
    "RootCall": lambda c, n: c.configuration.get_configuration(id_=1, enterprise_id=n),
    "ListCall": lambda c, n: c.enterprise.get_enterprise_users(enterprise_id=n),
    "FilteredList": lambda c, n: c.metrics.get_edge_app_metrics(
        edge_id=1, interval=HOUR, enterprise_id=n
    ),
    "SortedList": lambda c, n: c.metrics.get_edge_firewall_idps_metrics(
        edge_id=1,
        view_by=FirewallIdpsViewBy.SIGNATURE_NAME,
        interval=HOUR,
        enterprise_id=n,
    ),
    "PagedRead": lambda c, n: c.enterprise.get_enterprise_edges(enterprise_id=n),
    "CountedRead": lambda c, n: c.enterprise.get_enterprise_edge_list(enterprise_id=n),
    "ExpandedRead": lambda c, n: c.enterprise.get_enterprise_edge_links(
        enterprise_id=n
    ),
}


@runtime_checkable
class Sender(Protocol):
    def send(self, request: VcoModel, /) -> object: ...


def sender(operation: AnyOperation, whole: VcoClientProtocol) -> Sender:
    bound = operation.on(operation.owner(whole, enterprise_id=OWN))
    assert isinstance(bound, Sender)
    return bound


LAZY_NAMING_FIELDS: Final = [
    (name, field)
    for name, field in NAMING_FIELDS
    if not iscoroutinefunction(
        sender(OPERATIONS[name], make_client(recorder([], {}))).send
    )
]


def naming_own(operation: AnyOperation, field: str) -> VcoModel:
    own = [OWN] if field == operation.enterprise_list else OWN
    return operation.model.model_construct().model_copy(update={field: own})


def name_other(request: VcoModel, field: str) -> None:
    named: object = vars(request)[field]
    if isinstance(named, list):
        named.append(OTHER)
    else:
        setattr(request, field, OTHER)


async def assert_refused(
    sent: list[JsonObject],
    call: Callable[[VcoClientProtocol], Awaitable[object]],
    named: object,
) -> None:
    client = make_client(recorder(sent, {})).for_enterprise(OWN)
    with pytest.raises(OtherEnterpriseNamedError) as refused:
        _ = await call(client)
    assert (refused.value.own, refused.value.named) == (OWN, named)
    assert sent == []


@pytest.mark.parametrize("name", OPERATIONS)
def test_each_operation_sends_the_enterprise_or_is_refused(
    sent: list[JsonObject], name: str
) -> None:
    operation = OPERATIONS[name]
    request = operation.model.model_construct()
    group = operation.owner(make_client(recorder(sent, {})), enterprise_id=OWN)
    if name in ABOUT_THE_VCO:
        assert operation.prepared(group, request) == request
    elif (
        "enterprise_id" in operation.model.model_fields
        and name not in IGNORES_ENTERPRISE
    ):
        assert vars(operation.prepared(group, request))["enterprise_id"] == OWN
    elif operation.enterprise_list is not None:
        prepared = operation.prepared(group, request)
        assert vars(prepared)[operation.enterprise_list] == [OWN]
    else:
        with pytest.raises(NotForOneEnterpriseError) as refused:
            _ = operation.prepared(group, request)
        assert refused.value.operation == operation.method


@pytest.mark.parametrize(("name", "field"), NAMING_FIELDS)
def test_a_checked_request_is_out_of_the_caller_s_reach(
    sent: list[JsonObject], name: str, field: str
) -> None:
    operation = OPERATIONS[name]
    whole = make_client(recorder(sent, {}))
    request = naming_own(operation, field)
    checked = operation.prepared(operation.owner(whole, enterprise_id=OWN), request)
    before = checked.model_copy(deep=True)
    name_other(request, field)
    assert vars(checked)[field] == vars(before)[field] != vars(request)[field]


@pytest.mark.filterwarnings("ignore:Pydantic serializer warnings:UserWarning")
@pytest.mark.parametrize(("name", "field"), LAZY_NAMING_FIELDS)
async def test_a_lazy_read_sends_the_enterprise_that_was_checked(
    sent: list[JsonObject], name: str, field: str
) -> None:
    operation = OPERATIONS[name]
    request = naming_own(operation, field)
    page: JsonObject = {"data": [], "metaData": {"more": False}}
    async with make_client(recorder(sent, page)) as whole:
        read = sender(operation, whole).send(request)
        assert isinstance(read, Paged)
        name_other(request, field)
        _ = await read.collect(5)
    alias = operation.model.model_fields[field].serialization_alias
    assert alias is not None
    assert [params[alias] for params in sent] == [OWN]


@pytest.mark.parametrize("name", IGNORES_ENTERPRISE)
async def test_a_read_that_ignores_the_enterprise_is_refused_even_for_the_own_one(
    sent: list[JsonObject], name: str
) -> None:
    whole = make_client(
        recorder(sent, [] if isinstance(OPERATIONS[name], ListCall) else {})
    )
    with pytest.raises(NotForOneEnterpriseError) as refused:
        _ = await IGNORES_ENTERPRISE[name](whole.for_enterprise(OWN), OWN)
    assert refused.value.operation == OPERATIONS[name].method
    assert sent == []
    _ = await IGNORES_ENTERPRISE[name](whole, OWN)
    assert [params["enterpriseId"] for params in sent] == [OWN]


def test_a_field_that_names_an_enterprise_is_declared() -> None:
    undeclared = {
        (name, field)
        for name, operation in OPERATIONS.items()
        for field, info in operation.model.model_fields.items()
        if (
            field in OTHER_NAMES_OF_AN_ENTERPRISE
            or "alias of enterpriseId" in (info.description or "")
        )
        and field not in operation.enterprise_selectors
        and field != operation.enterprise_list
        and "enterprise_id" in operation.model.model_fields
    }
    assert undeclared == set()


def test_each_class_of_declaration_is_tried_with_another_enterprise() -> None:
    assert {type(one).__name__ for one in OPERATIONS.values()} == set(NAMING)


@pytest.mark.parametrize("kind", NAMING)
async def test_another_enterprise_is_refused(sent: list[JsonObject], kind: str) -> None:
    await assert_refused(sent, lambda c: NAMING[kind](c, OTHER), OTHER)


async def test_a_count_of_another_enterprise_is_refused(sent: list[JsonObject]) -> None:
    await assert_refused(
        sent,
        lambda c: c.enterprise.get_enterprise_edge_list.count(enterprise_id=OTHER),
        OTHER,
    )


@pytest.mark.parametrize("enterprises", [[OTHER], [OWN, OTHER], []])
async def test_another_list_of_enterprises_is_refused(
    sent: list[JsonObject], enterprises: list[int]
) -> None:
    await assert_refused(
        sent,
        lambda c: c.monitoring.get_enterprise_edge_link_status(enterprises=enterprises),
        enterprises,
    )
    await assert_refused(
        sent,
        lambda c: c.monitoring.get_aggregate_edge_link_metrics(
            interval=HOUR, enterprises=enterprises
        ),
        enterprises,
    )


async def test_the_list_of_enterprises_sent_has_the_own_one_only(
    sent: list[JsonObject],
) -> None:
    client = make_client(recorder(sent, [])).for_enterprise(OWN)
    _ = await client.monitoring.get_enterprise_edge_link_status()
    _ = await client.monitoring.get_enterprise_edge_link_status(enterprises=[OWN])
    assert [params["enterprises"] for params in sent] == [[OWN], [OWN]]


async def test_an_enterprise_is_read_by_its_own_id_only(sent: list[JsonObject]) -> None:
    await assert_refused(sent, lambda c: c.enterprise.get_enterprise(id_=OTHER), OTHER)
    await assert_refused(
        sent,
        lambda c: c.enterprise.get_enterprise(enterprise_logical_id=LOGICAL_ID),
        LOGICAL_ID,
    )
    await assert_refused(
        sent,
        lambda c: c.enterprise.get_enterprise(id_=OWN, enterprise_id=OTHER),
        OTHER,
    )
    own = {"id": OWN, "name": "own", "created": "2026-01-01T00:00:00Z"}
    client = make_client(recorder(sent, {**own})).for_enterprise(OWN)
    _ = await client.enterprise.get_enterprise(id_=OWN)
    assert sent == [{"id": OWN}]


async def test_the_users_are_read_by_the_own_id_only(sent: list[JsonObject]) -> None:
    await assert_refused(
        sent, lambda c: c.enterprise.get_enterprise_users(id_=OTHER), OTHER
    )
    client = make_client(recorder(sent, [])).for_enterprise(OWN)
    _ = await client.enterprise.get_enterprise_users(id_=OWN)
    assert sent == [{"id": OWN}]


async def test_the_modules_of_an_edge_are_not_read_by_a_logical_enterprise(
    sent: list[JsonObject],
) -> None:
    await assert_refused(
        sent,
        lambda c: c.edge.get_edge_configuration_modules(
            edge_id=1, enterprise_logical_id=LOGICAL_ID
        ),
        LOGICAL_ID,
    )


def test_a_request_that_cannot_name_an_enterprise_is_not_scoped(
    sent: list[JsonObject],
) -> None:
    client = make_client(recorder(sent, {}))
    request = GetNetworkEnterprises()
    assert Group(client).scoped(request) is request
    with pytest.raises(NotForOneEnterpriseError) as refused:
        _ = Group(client, enterprise_id=OWN).scoped(request)
    assert refused.value.operation == "GetNetworkEnterprises"


async def test_events_of_another_enterprise_are_refused_when_none_would_be_read(
    sent: list[JsonObject],
) -> None:
    start = datetime.now(UTC) + timedelta(days=1)
    future = ApiInterval(start=start, end=start + timedelta(hours=1))
    await assert_refused(
        sent, lambda c: c.event.read_enterprise_events(OTHER, future), OTHER
    )
    client = make_client(recorder(sent, {})).for_enterprise(OWN)
    assert (await client.event.read_enterprise_events(OWN, future)).rows == ()
    assert sent == []


async def test_events_of_another_enterprise_are_refused(sent: list[JsonObject]) -> None:
    await assert_refused(
        sent, lambda c: c.event.read_enterprise_events(OTHER, HOUR), OTHER
    )
    await assert_refused(
        sent, lambda c: c.event.poll_events(enterprise_id=OTHER), OTHER
    )


@pytest.mark.parametrize("enterprise_id", [None, OWN])
async def test_the_own_enterprise_is_sent_when_it_or_none_is_named(
    sent: list[JsonObject], enterprise_id: int | None
) -> None:
    client = make_client(recorder(sent, {"id": 1})).for_enterprise(OWN)
    request = GetEdge.model_construct(id_=1, enterprise_id=enterprise_id)
    _ = await client.edge.get_edge.send(request)
    assert sent == [{"enterpriseId": OWN, "id": 1}]
