"""The hub services a plan reads: the profile's hub rows and the enterprise's."""

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, Literal, Protocol, Self

from pydantic import MISSING

from pyvelo.client.enums.enterprise import (
    EnterpriseServicesParamsWith,
    EnterpriseServiceType,
)
from pyvelo.client.exceptions import HubListError
from pyvelo.client.schemas.enterprise import (
    AnyEnterpriseService,
    EdgeHubClusterService,
    EdgeHubService,
    GetEnterpriseServices,
)
from pyvelo.core.base import is_dict, is_list
from pyvelo.core.identity import HubService
from pyvelo.engine.facts import HubServiceFact


def rows_named(raw_refs: object, name: str) -> list[dict[object, object]]:
    """The rows of ref *name* in *raw_refs*; the ref holds a bare object or a list."""
    if not is_dict(raw_refs):
        return []
    held = raw_refs.get(name)
    if is_list(held):
        return [row for row in held if is_dict(row)]
    return [held] if is_dict(held) else []


class _ServiceReader(Protocol):
    async def get_enterprise_services(
        self, request: GetEnterpriseServices
    ) -> Sequence[AnyEnterpriseService]: ...


BACKHAUL_REF: Final = "deviceSettings:backHaulEdge"
EDGE_HUB_REF: Final = "deviceSettings:vpn:edgeHub"
CLUSTER_HUB_REF: Final = "deviceSettings:vpn:edgeHubCluster"


def _uuid(value: object) -> uuid.UUID | None:
    if isinstance(value, uuid.UUID):
        return value
    if isinstance(value, str):
        try:
            return uuid.UUID(value)
        except ValueError:
            return None
    return None


def _service(
    row: dict[object, object], kind: Literal["edge", "cluster"]
) -> HubService | None:
    """The service a hub row of *kind* stands for."""
    object_id = row.get("enterpriseObjectId")
    logical_id = _uuid(row.get("logicalId"))
    if not isinstance(object_id, int) or logical_id is None:
        return None
    segment_object_id = row.get("segmentObjectId")
    held = row.get("data")
    data_logical_id = logical_id
    if kind == "edge":
        data_logical_id = _uuid(held.get("logicalId")) if is_dict(held) else None
    name = row.get("name")
    return HubService(
        object_id=object_id,
        logical_id=logical_id,
        data_logical_id=data_logical_id,
        segment_object_id=segment_object_id
        if isinstance(segment_object_id, int)
        else None,
        kind=kind,
        name=name if isinstance(name, str) else "",
    )


class HubServiceTable:
    """The hub services of a profile's device settings module, by segment."""

    _services: tuple[HubService, ...]

    def __init__(self, services: tuple[HubService, ...]) -> None:
        """A table of *services*; ``from_refs`` builds one from a module's refs."""
        self._services = services

    @classmethod
    def from_refs(cls, raw_refs: object) -> Self:
        """The services the hub rows of *raw_refs* stand for, in read order."""
        found: list[HubService] = []
        kinds: tuple[tuple[str, Literal["edge", "cluster"]], ...] = (
            (EDGE_HUB_REF, "edge"),
            (CLUSTER_HUB_REF, "cluster"),
        )
        for name, kind in kinds:
            for row in rows_named(raw_refs, name):
                service = _service(row, kind)
                if service is not None:
                    found.append(service)
        return cls(tuple(found))

    def services(self) -> tuple[HubService, ...]:
        """Every service of the table."""
        return self._services

    def find(
        self, segment_object_id: int, service_logical_id: uuid.UUID
    ) -> HubService | None:
        """The service of segment *segment_object_id* named by *service_logical_id*."""
        return next(
            (
                s
                for s in self._services
                if s.segment_object_id == segment_object_id
                and s.logical_id == service_logical_id
            ),
            None,
        )

    def find_for_hub(
        self, segment_object_id: int, hub_logical_id: uuid.UUID
    ) -> HubService | None:
        """The service of segment *segment_object_id* for a hub, else ``None``."""
        return next(
            (
                s
                for s in self._services
                if s.segment_object_id == segment_object_id
                and s.data_logical_id == hub_logical_id
            ),
            None,
        )


@dataclass(frozen=True)
class HubServices:
    """The hub services of one read of the enterprise."""

    edge_hubs: tuple[EdgeHubService, ...] = ()
    clusters: tuple[EdgeHubClusterService, ...] = ()

    def edge_service(
        self,
        hub_logical_id: uuid.UUID,
        configuration_id: int,
        module_id: int,
        segment_object_id: int,
    ) -> EdgeHubService | None:
        """The service of the Edge with logical ID *hub_logical_id*, or None."""
        found = [
            service
            for service in self.edge_hubs
            if service.data.logical_id == hub_logical_id
            and _has_configuration(
                service, configuration_id, module_id, segment_object_id
            )
        ]
        if len(found) > 1:
            ids = ", ".join(str(service.id_) for service in found)
            raise HubListError(
                f"The VCO holds {len(found)} Edge hub services (IDs {ids}) for "
                f"the Edge with logical ID {hub_logical_id} in segment object "
                f"{segment_object_id} of profile {configuration_id}, and a "
                "role call could act on any of them: the VCO takes one and "
                "only logs a warning. The save stops before it sends a role "
                "call for the hub, so that no role is set on a service the "
                "profile may not use. Remove the services the VCO holds twice "
                "(in the Orchestrator, the hub's configuration for the "
                "profile), so that one is left, then save again.",
                edges=[
                    (service.edge_id, service.name)
                    for service in found
                    if isinstance(service.edge_id, int)
                ],
            )
        return found[0] if found else None

    def cluster(self, logical_id: uuid.UUID) -> EdgeHubClusterService | None:
        """The hub cluster with logical ID *logical_id*, or None."""
        return next((c for c in self.clusters if c.logical_id == logical_id), None)


def _has_configuration(
    service: EdgeHubService,
    configuration_id: int,
    module_id: int,
    segment_object_id: int,
) -> bool:
    """Whether a row of that profile, module and segment points at *service*."""
    held = service.configuration
    return isinstance(held, list) and any(
        c.id_ == configuration_id
        and c.module_id == module_id
        and c.segment_object_id == segment_object_id
        for c in held
    )


async def read_services(
    client: _ServiceReader, enterprise_id: int | None, *, qos_usage: bool
) -> HubServices:
    """Read the hub services of the enterprise."""
    enterprise = enterprise_id if enterprise_id is not None else MISSING
    with_ = [EnterpriseServicesParamsWith.CONFIGURATION]
    if qos_usage:
        with_.append(EnterpriseServicesParamsWith.EDGE_QOS_USAGE)
    edge_hubs = await client.get_enterprise_services(
        GetEnterpriseServices(
            enterprise_id=enterprise, type_=EnterpriseServiceType.EDGE_HUB, with_=with_
        )
    )
    clusters = await client.get_enterprise_services(
        GetEnterpriseServices(
            enterprise_id=enterprise, type_=EnterpriseServiceType.EDGE_HUB_CLUSTER
        )
    )
    return HubServices(
        tuple(s for s in edge_hubs if isinstance(s, EdgeHubService)),
        tuple(s for s in clusters if isinstance(s, EdgeHubClusterService)),
    )


def _hub_fact(service: HubService) -> HubServiceFact:
    return HubServiceFact(
        service.object_id, str(service.logical_id), service.kind, service.name
    )


def hub_service_facts(
    table: HubServiceTable,
) -> dict[tuple[int, str], HubServiceFact]:
    """The services of *table* by segment object ID and the hub's own logical ID."""
    found: dict[tuple[int, str], HubServiceFact] = {}
    for service in table.services():
        if service.segment_object_id is None or service.data_logical_id is None:
            continue
        key = (service.segment_object_id, str(service.data_logical_id))
        _ = found.setdefault(key, _hub_fact(service))
    return found


def hub_services_by_id(
    table: HubServiceTable,
) -> dict[tuple[int, str], HubServiceFact]:
    """Every service of *table* by segment object ID and its own logical ID."""
    found: dict[tuple[int, str], HubServiceFact] = {}
    for service in table.services():
        if service.segment_object_id is not None:
            key = (service.segment_object_id, str(service.logical_id))
            _ = found.setdefault(key, _hub_fact(service))
    return found
