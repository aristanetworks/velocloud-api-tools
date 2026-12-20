"""Operations for pki."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import (
    CERTIFICATE_INVENTORY_READ,
    OperationAttributes,
    read,
)
from pyvelo.client.endpoints import Call, Group, ListCall
from pyvelo.client.schemas.pki import (
    EdgeCsrResult,
    GatewayCsrResult,
    GatewayPendingCsrResult,
    GetCurrentRevokedCertificates,
    GetEdgeCsr,
    GetEdgePendingCsrs,
    GetGatewayCsr,
    GetGatewayPendingCsrs,
    PendingCsrResult,
    RenewEdgeCertificate,
    RenewEdgeCertificateResult,
    RevokedCertificatesResult,
)
from pyvelo.client.tags import EDGE, SECURITY, SYSTEM

_CERTIFICATE_STATUS_READ = read("certificate", "status", "security")


@final
class PkiGroup(Group):
    """The pki operations."""

    get_current_revoked_certificates = Call(
        method="pki/getCurrentRevokedCertificates",
        request=GetCurrentRevokedCertificates,
        attributes=CERTIFICATE_INVENTORY_READ,
        tags=frozenset({SECURITY}),
        result=RevokedCertificatesResult,
    )
    """List revoked Edge and gateway certificates separately. Supply a cutoff date to
    fetch recent revocations.
    """

    get_edge_csr = Call(
        method="pki/getEdgeCSR",
        request=GetEdgeCsr,
        attributes=_CERTIFICATE_STATUS_READ,
        tags=frozenset({SECURITY, EDGE}),
        result=EdgeCsrResult,
    )
    """Read an Edge certificate signing request in PEM format with its creation time
    and signing status.
    """

    get_edge_pending_csrs = ListCall(
        method="pki/getEdgePendingCSRs",
        request=GetEdgePendingCsrs,
        attributes=_CERTIFICATE_STATUS_READ,
        tags=frozenset({SECURITY, EDGE}),
        item=PendingCsrResult,
    )
    """List Edge certificate signing requests awaiting approval, including Edge
    identities.
    """

    renew_edge_certificate = Call(
        method="pki/renewEdgeCertificate",
        request=RenewEdgeCertificate,
        attributes=OperationAttributes(
            entity="certificate",
            kind="action",
            effect="action",
            topics=frozenset({"security"}),
        ),
        tags=frozenset({SECURITY, EDGE}),
        result=RenewEdgeCertificateResult,
    )
    """Request Edge certificate renewal. The Edge must be connected for renewal to take
    effect.
    """

    get_gateway_csr = Call(
        method="pki/getGatewayCSR",
        request=GetGatewayCsr,
        attributes=_CERTIFICATE_STATUS_READ,
        tags=frozenset({SECURITY, SYSTEM}),
        result=GatewayCsrResult,
    )
    """Read a gateway certificate signing request in PEM format with its creation time
    and signing status.
    """

    get_gateway_pending_csrs = ListCall(
        method="pki/getGatewayPendingCSRs",
        request=GetGatewayPendingCsrs,
        attributes=_CERTIFICATE_STATUS_READ,
        tags=frozenset({SECURITY, SYSTEM}),
        item=GatewayPendingCsrResult,
    )
    """List gateway certificate signing requests awaiting approval, including gateway
    identities.
    """
