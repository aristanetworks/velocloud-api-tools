"""Operations for edge."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, final

from pydantic import RootModel

from pyvelo.client.attributes import OperationAttributes, read
from pyvelo.client.endpoints import (
    Call,
    Group,
    HandledCall,
    ListCall,
    RootCall,
)
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.schemas.edge import (
    ActivationKeyResult,
    CancelEdgeReactivation,
    ClientVisibilityModeResult,
    CreateEdge,
    CreateEdgeResult,
    DeleteEdge,
    DisableEdgeBackHaul,
    DisableEdgeHub,
    DisableEdgeToEdgeBridge,
    EdgeCertificate,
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
    RenewEdgeActivationKey,
    RequestEdgeHaFailover,
    RequestEdgeReactivation,
    SecureDeviceSecretsOptionResult,
    SetEdgeEnterpriseConfiguration,
    SetSecureDeviceSecretsOption,
    UpdateEdgeAttributes,
)
from pyvelo.client.schemas.enterprise import EnterpriseServiceBase
from pyvelo.core import RowsModifiedConfirmation

if TYPE_CHECKING:
    from collections.abc import Callable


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

    get_edge_configuration_stack = RootCall(
        method="edge/getEdgeConfigurationStack",
        request=GetEdgeConfigurationStack,
        attributes=read("configuration"),
        result=RootModel[tuple[dict[str, Any], dict[str, Any]]],
    )
    """Read the Edge's own configuration and its profile's, with their modules."""

    update_edge_attributes = Call(
        method="edge/updateEdgeAttributes",
        request=UpdateEdgeAttributes,
        attributes=OperationAttributes(kind="inventory", effect="update"),
        result=RowsModifiedConfirmation,
    )
    """Change an edge's own attributes, such as its name."""

    request_edge_reactivation = Call(
        method="edge/edgeRequestReactivation",
        request=RequestEdgeReactivation,
        attributes=OperationAttributes(kind="inventory", effect="update"),
        result=ActivationKeyResult,
    )
    """Give an activated edge a new activation key, for another device to use.

    Refused while an earlier request waits, also when its key has expired.
    """

    cancel_edge_reactivation = Call(
        method="edge/edgeCancelReactivation",
        request=CancelEdgeReactivation,
        attributes=OperationAttributes(kind="inventory", effect="update"),
        result=RowsModifiedConfirmation,
    )
    """Withdraw an edge's reactivation request; refused when none waits.

    The edge gets its earlier key back, but keeps the expiry of the request's.
    """

    renew_edge_activation_key = Call(
        method="edge/updateEdgeActivationKeyExpires",
        request=RenewEdgeActivationKey,
        attributes=OperationAttributes(kind="inventory", effect="update"),
        result=ActivationKeyResult,
    )
    """Replace an edge's activation key with a new one; the old one stops working.

    The VCO checks no state: it replaces the key of an activated edge too.
    """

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

    get_edge_configuration_modules = RootCall(
        enterprise_selectors=frozenset({"enterprise_logical_id"}),
        method="edge/getEdgeConfigurationModules",
        request=GetEdgeConfigurationModules,
        attributes=read("configuration"),
        result=RootModel[dict[str, dict[str, Any] | None]],
    )
    """Read the effective configuration modules for an Edge after applying its
    overrides to the profile, by the VCO's name of each module.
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
