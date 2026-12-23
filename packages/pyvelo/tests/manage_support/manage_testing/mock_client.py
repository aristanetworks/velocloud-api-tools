"""A mock VCO client over a ``ModuleStore``."""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING, Self, override

from pydantic import MISSING

from pyvelo.client.enums.enterprise import NetworkSegmentType
from pyvelo.client.paged import Paged
from pyvelo.client.schemas.enterprise import (
    GetEnterpriseEdges,
    GetEnterpriseEdgesItem,
    GetEnterpriseNetworkSegments,
    NetworkSegment,
)
from pyvelo.client.vco_client import VcoClient
from manage_testing.fixtures import network_segment_wire
from manage_testing.jsonrpc import make_transport
from manage_testing.module_store import ModuleStore, configuration_row, module_row

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pyvelo.client.operations.edge import GetEdgeConfigurationStackResult
    from pyvelo.client.schemas.configuration import (
        AnyConfigurationModule,
        DeleteConfigurationModule,
        EdgeConfiguration,
        EnterpriseConfigurationProfile,
        GetConfiguration,
        InsertConfigurationModule,
        InsertConfigurationModuleResult,
        UpdateConfigurationModule,
    )
    from pyvelo.client.schemas.edge import GetEdgeConfigurationStack
    from pyvelo.core import RowsModifiedConfirmation
    from pyvelo.core.filters import Filter, Sort

_HOST = "vco.example.invalid"
_GLOBAL_SEGMENT_OBJECT_ID = 1
_GLOBAL_SEGMENT_LOGICAL_ID = uuid.UUID(int=0)


def _register_stack(
    store: ModuleStore, edge: EdgeConfiguration, profile: EnterpriseConfigurationProfile
) -> None:
    """Have *store* answer the stack of every edge with the two configurations."""
    match (edge.id_, profile.id_):
        case (int() as edge_id, int() as profile_id):
            store.add_stack(edge_id, profile_id)
        case _:
            raise ValueError(
                "the mock client can serve a stack only of configurations that "
                "have an ID; give the edge and profile configurations an id_"
            )


class MockVcoClient(VcoClient):
    """Mock VCO client that records its API calls.

    It serves configurations from a store.

    An edge's configuration stack, module updates, inserts, deletes and the
    configurations the store holds go through the real client code to
    ``store``, a :class:`~manage_testing.ModuleStore`; seed it with
    :meth:`seed`. A ``stack`` seeds
    it with both its configurations and is served for every edge. A load reads
    the stack from the store, as new objects each time, so a second load sees
    what an update stored. The store also holds the one segment
    ``get_enterprise_network_segments`` answers, as an object a ref row can
    point at; :meth:`add_service` adds the services. The other calls are
    answered here.
    """

    store: ModuleStore

    def __init__(
        self,
        stack: GetEdgeConfigurationStackResult | None = None,
        edges: Sequence[GetEnterpriseEdgesItem] | None = None,
        *,
        conditional_check: bool = False,
    ) -> None:
        """A client over a new store, seeded with *stack* when one is given.

        *edges* is what ``get_enterprise_edges`` answers, and
        *conditional_check* turns on the store's check of the ``version`` sent.
        """
        self.store = ModuleStore(conditional_check=conditional_check)
        super().__init__(_HOST, "test-token", transport=make_transport(self.store))
        self.store.add_object(
            _GLOBAL_SEGMENT_OBJECT_ID,
            logical_id=str(_GLOBAL_SEGMENT_LOGICAL_ID),
            name="Global Segment",
            type_=NetworkSegmentType.REGULAR.value,
            object_="NETWORK_SEGMENT",
            data={"segmentId": 0},
        )
        self.stack: GetEdgeConfigurationStackResult | None = stack
        self._edges: Sequence[GetEnterpriseEdgesItem] = (
            edges if edges is not None else []
        )
        self.calls: list[tuple[str, object]] = []
        self.update_requests: list[UpdateConfigurationModule] = []
        self.insert_requests: list[InsertConfigurationModule] = []
        self.delete_requests: list[DeleteConfigurationModule] = []
        if stack is not None:
            _ = self.seed(*stack)
            _register_stack(self.store, *stack)

    def seed(
        self, *configs: EdgeConfiguration | EnterpriseConfigurationProfile
    ) -> Self:
        """Put *configs* and their modules in the store, as the VCO holds them."""
        for config in configs:
            modules = [] if config.modules is MISSING else config.modules
            self.store.add_configuration(
                {
                    **configuration_row(config),
                    "modules": [module_row(m) for m in modules],
                }
            )
        return self

    def add_service(
        self, object_id: int, *, logical_id: str, name: str, type_: str
    ) -> None:
        """Have the store hold the network service *object_id*.

        A ref row can point at it.
        """
        self.store.add_object(object_id, logical_id=logical_id, name=name, type_=type_)

    @override
    async def get_edge_configuration_stack(
        self, request: GetEdgeConfigurationStack
    ) -> GetEdgeConfigurationStackResult:
        self.calls.append(("get_edge_configuration_stack", request))
        if not self.store.stacks:
            raise RuntimeError("No configuration stack was provided to the mock client")
        return await super().get_edge_configuration_stack(request)

    @override
    async def get_configuration(
        self, request: GetConfiguration
    ) -> EdgeConfiguration | EnterpriseConfigurationProfile:
        """The configuration from the store when it holds it.

        Else the stack's profile.
        """
        self.calls.append(("get_configuration", request))
        if request.id_ in self.store.configurations:
            return await super().get_configuration(request)
        if self.stack is None:
            raise RuntimeError("No configuration stack was provided to the mock client")
        return self.stack[1]

    @override
    def get_enterprise_edges(
        self,
        request: GetEnterpriseEdges,
        *,
        filters: Filter | None = None,
        sort: Sort | None = None,
        quick_search: str | None = None,
    ) -> Paged[GetEnterpriseEdgesItem]:
        """Every edge, unfiltered and unsorted; *quick_search* is recorded too."""
        self.calls.append(
            ("get_enterprise_edges", (request, filters, sort, quick_search))
        )
        return Paged.from_pages([self._edges])

    @override
    async def get_enterprise_network_segments(
        self, request: GetEnterpriseNetworkSegments
    ) -> Sequence[NetworkSegment]:
        self.calls.append(("get_enterprise_network_segments", request))
        return [
            NetworkSegment.model_validate(
                network_segment_wire(
                    "Global Segment",
                    0,
                    object_id=_GLOBAL_SEGMENT_OBJECT_ID,
                    logical_id=_GLOBAL_SEGMENT_LOGICAL_ID,
                )
            )
        ]

    @override
    async def update_configuration_module(
        self,
        request: UpdateConfigurationModule,
    ) -> AnyConfigurationModule | None:
        self.calls.append(("update_configuration_module", request))
        self.update_requests.append(request)
        return await super().update_configuration_module(request)

    @override
    async def insert_configuration_module(
        self,
        request: InsertConfigurationModule,
    ) -> InsertConfigurationModuleResult | AnyConfigurationModule:
        self.calls.append(("insert_configuration_module", request))
        self.insert_requests.append(request)
        return await super().insert_configuration_module(request)

    @override
    async def delete_configuration_module(
        self, request: DeleteConfigurationModule
    ) -> RowsModifiedConfirmation:
        self.calls.append(("delete_configuration_module", request))
        self.delete_requests.append(request)
        return await super().delete_configuration_module(request)
