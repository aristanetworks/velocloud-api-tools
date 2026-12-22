"""Operations for edge."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, final

from pydantic import RootModel

from pyvelo.client.attributes import OperationAttributes, helper, read
from pyvelo.client.endpoints import (
    Call,
    Group,
    HandledCall,
    ListCall,
)
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.schemas.configuration import (
    EdgeConfiguration,
    EnterpriseConfigurationProfile,
)
from pyvelo.client.schemas.edge import (
    ClientVisibilityModeResult,
    CreateEdge,
    CreateEdgeResult,
    DeleteEdge,
    DisableEdgeBackHaul,
    DisableEdgeHub,
    DisableEdgeToEdgeBridge,
    EdgeCertificate,
    EdgeConfigurationModulesResult,
    EdgeConfigurationSet,
    EdgeGatewayAssignmentResult,
    EdgeSdwanPeerEntry,
    EnableEdgeBackHaul,
    EnableEdgeHub,
    EnableEdgeToEdgeBridge,
    GetClientVisibilityMode,
    GetEdge,
    GetEdgeCertificates,
    GetEdgeConfigurationModules,
    GetEdgeConfigurationStack,
    GetEdgeGatewayAssignmentsView,
    GetEdgeResult,
    GetEdgeSdwanPeers,
    GetHaInterfaces,
    GetInterconnectGateways,
    GetSecureDeviceSecretsOption,
    HaInterfaceItem,
    InterconnectGatewayItem,
    RequestEdgeHaFailover,
    SecureDeviceSecretsOptionResult,
    SetEdgeEnterpriseConfiguration,
    SetSecureDeviceSecretsOption,
    UpdateEdgeAttributes,
)
from pyvelo.client.schemas.enterprise import EnterpriseServiceBase
from pyvelo.core import RowsModifiedConfirmation

if TYPE_CHECKING:
    from collections.abc import Callable

GetEdgeConfigurationStackResult = tuple[
    EdgeConfiguration, EnterpriseConfigurationProfile
]

GetEdgeConfigurationStackResultModel = RootModel[GetEdgeConfigurationStackResult]


class _RawStack(RootModel[list[dict[str, Any]]]):
    """A configuration stack as the JSON it came as."""


def stack_with_levels(
    stack: GetEdgeConfigurationStackResult,
) -> GetEdgeConfigurationStackResult:
    """Give every module of an edge's stack the config level of its layer.

    The edge's own configuration and every model inside it get the edge level,
    the profile's the profile level, as a configuration read with
    ``get_configuration`` has. The two are changed in place and returned.
    """
    return (stack[0].for_edge(), stack[1].for_profile())


def _confirmation(operation: str) -> Callable[[RowsModifiedConfirmation], None]:
    def check(answer: RowsModifiedConfirmation) -> None:
        if answer.error:
            raise VcoOperationError(operation, answer.error)

    return check


def _empty() -> None:
    return None


@final
class EdgeGroup(Group):
    """The edge operations."""

    create_edge = Call(
        method="edge/edgeProvision",
        request=CreateEdge,
        attributes=OperationAttributes(kind="inventory", effect="create"),
        result=CreateEdgeResult,
    )
    """Provision a new edge and return its ID and activation key."""

    delete_edge = HandledCall(
        method="edge/deleteEdge",
        request=DeleteEdge,
        attributes=OperationAttributes(kind="inventory", effect="delete"),
        result=RowsModifiedConfirmation,
        handle=_confirmation("delete edge"),
    )
    """Delete an edge from the enterprise."""

    _get_edge_configuration_stack = Call(
        method="edge/getEdgeConfigurationStack",
        request=GetEdgeConfigurationStack,
        attributes=read("configuration"),
        result=GetEdgeConfigurationStackResultModel,
    )

    @helper(_get_edge_configuration_stack.attributes)
    async def get_edge_configuration_stack(
        self, request: GetEdgeConfigurationStack
    ) -> GetEdgeConfigurationStackResult:
        """Read the Edge configuration followed by its enterprise profile.

        Each module carries the configuration level of its layer, as in
        get_configuration.
        """
        result = await self._get_edge_configuration_stack.send(request)
        return stack_with_levels(result.root)

    _edge_configuration_stack_rows = Call(
        method="edge/getEdgeConfigurationStack",
        request=GetEdgeConfigurationStack,
        attributes=read("configuration"),
        result=_RawStack,
    )

    @helper(_edge_configuration_stack_rows.attributes)
    async def get_edge_configuration_stack_rows(
        self, request: GetEdgeConfigurationStack
    ) -> list[dict[str, Any]]:
        """The edge's configuration stack, each configuration as the JSON it came as.

        The edge's own configuration comes first, then its profile's, each with
        its module rows.
        """
        return (await self._edge_configuration_stack_rows.send(request)).root

    update_edge_attributes = Call(
        method="edge/updateEdgeAttributes",
        request=UpdateEdgeAttributes,
        attributes=OperationAttributes(kind="inventory", effect="update"),
        result=RowsModifiedConfirmation,
    )
    """Change an edge's own attributes, such as its name."""

    set_edge_enterprise_configuration = Call(
        method="edge/setEdgeEnterpriseConfiguration",
        request=SetEdgeEnterpriseConfiguration,
        attributes=OperationAttributes(kind="configuration", effect="update"),
        result=EdgeConfigurationSet,
    )
    """Move an edge to another profile."""

    get_edge_sdwan_peers = ListCall(
        method="edge/getEdgeSDWANPeers",
        request=GetEdgeSdwanPeers,
        attributes=read("status"),
        item=EdgeSdwanPeerEntry,
    )
    """List SD-WAN peers for an Edge with peer identities, path counts, path state and
    associated links over the selected interval.
    """

    get_edge = Call(
        attributes=read("inventory"),
        method="edge/getEdge",
        request=GetEdge,
        result=GetEdgeResult,
    )
    """Read an Edge's identity, model and software version. Use with_ to include
    related records.
    """

    get_edge_gateway_assignment_view = Call(
        method="edge/getEdgeGatewayAssignmentsView",
        request=GetEdgeGatewayAssignmentsView,
        attributes=read("inventory"),
        result=EdgeGatewayAssignmentResult,
    )
    """Inspect an Edge's primary, secondary and super gateway assignments, including
    per-segment roles and IP addresses.
    """

    get_edge_configuration_modules = Call(
        method="edge/getEdgeConfigurationModules",
        request=GetEdgeConfigurationModules,
        attributes=read("configuration"),
        result=EdgeConfigurationModulesResult,
    )
    """Read the effective configuration modules for an Edge after applying its
    overrides to the profile.
    """

    get_client_visibility_mode = Call(
        method="edge/getClientVisibilityMode",
        request=GetClientVisibilityMode,
        attributes=read("configuration"),
        result=ClientVisibilityModeResult,
    )
    """Check how the Edge identifies clients, such as by IP or MAC address."""

    get_ha_interfaces = ListCall(
        method="edge/getHaInterfaces",
        request=GetHaInterfaces,
        attributes=read("status"),
        item=HaInterfaceItem,
    )
    """Inspect HA interfaces, including IP and MAC addresses, link state and active or
    standby status.
    """

    request_edge_ha_failover = HandledCall(
        method="edge/edgeRequestEdgeHaFailover",
        request=RequestEdgeHaFailover,
        attributes=OperationAttributes(kind="action", effect="action"),
        result=RowsModifiedConfirmation,
        handle=_confirmation("request edge HA failover"),
    )
    """Promote the healthy standby appliance to active on an HA pair. Switchover
    briefly interrupts traffic. A refused failover raises VcoOperationError.
    """

    get_interconnect_gateways = ListCall(
        method="edge/getInterconnectGateways",
        request=GetInterconnectGateways,
        attributes=read("inventory"),
        item=InterconnectGatewayItem,
    )
    """List gateways that provide interconnect service for the Edge, including
    location, capabilities and interconnect configuration.
    """

    get_secure_device_secrets_option = ListCall(
        method="edge/getSecureDeviceSecretsOption",
        request=GetSecureDeviceSecretsOption,
        attributes=read("configuration"),
        item=SecureDeviceSecretsOptionResult,
    )
    """Check whether the Edge protects local credentials with secure device secrets."""

    set_secure_device_secrets_option = Call(
        method="edge/setSecureDeviceSecretsOption",
        request=SetSecureDeviceSecretsOption,
        attributes=OperationAttributes(kind="configuration", effect="update"),
        result=SecureDeviceSecretsOptionResult,
    )
    """Turn the secure device secrets option on or off for an edge."""

    get_edge_certificates = ListCall(
        method="edge/getEdgeCertificates",
        request=GetEdgeCertificates,
        attributes=read("inventory"),
        item=EdgeCertificate,
    )
    """Inspect one Edge's certificates, including validity dates, fingerprints, serial
    numbers and subject key IDs. For a fleet, request certificates through
    get_enterprise_edges with the certificates option in with_ to avoid a separate
    call per Edge.
    """

    enable_edge_hub = Call(
        method="edge/enableEdgeForEdgeHub",
        request=EnableEdgeHub,
        attributes=OperationAttributes(kind="configuration", effect="update"),
        result=EnterpriseServiceBase,
    )
    """Designate an edge as a VPN hub on a profile segment."""

    enable_edge_to_edge_bridge = Call(
        method="edge/enableEdgeForEdgeToEdgeBridge",
        request=EnableEdgeToEdgeBridge,
        attributes=OperationAttributes(kind="configuration", effect="update"),
        result=EnterpriseServiceBase,
    )
    """Designate an edge hub as a site-to-site bridge on a profile segment."""

    enable_edge_backhaul = Call(
        method="edge/enableEdgeForBackHaul",
        request=EnableEdgeBackHaul,
        attributes=OperationAttributes(kind="configuration", effect="update"),
        result=EnterpriseServiceBase,
    )
    """Designate an edge hub for backhaul on a profile segment."""

    disable_edge_hub = HandledCall(
        method="edge/disableEdgeForEdgeHub",
        request=DisableEdgeHub,
        attributes=OperationAttributes(kind="configuration", effect="update"),
        result=RowsModifiedConfirmation,
        handle=_confirmation("disable edge hub"),
        empty=RowsModifiedConfirmation,
    )
    """Remove VPN hub designation from an edge on a profile segment.

    An Edge that is not a hub there is answered with ``null``; that is
    returned as ``None`` too.
    """

    disable_edge_to_edge_bridge = Call(
        method="edge/disableEdgeForEdgeToEdgeBridge",
        request=DisableEdgeToEdgeBridge,
        attributes=OperationAttributes(kind="configuration", effect="update"),
        result=EnterpriseServiceBase,
        empty=_empty,
    )
    """Remove site-to-site bridge designation from an edge on a profile segment.

    ``None`` when the VCO answers ``null``: the Edge has no hub service there.
    """

    disable_edge_backhaul = Call(
        method="edge/disableEdgeForBackHaul",
        request=DisableEdgeBackHaul,
        attributes=OperationAttributes(kind="configuration", effect="update"),
        result=EnterpriseServiceBase,
        empty=_empty,
    )
    """Remove backhaul designation from an edge on a profile segment.

    ``None`` when the VCO answers ``null``: the Edge has no hub service there.
    """
