"""Operations for pki."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import OperationAttributes, read
from pyvelo.client.endpoints import Call, Group, HandledCall, ListCall
from pyvelo.client.exceptions import VcoOperationError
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


class _RenewalAnswer(RenewEdgeCertificateResult):
    error: str | None = None


def _renewed(answer: _RenewalAnswer) -> RenewEdgeCertificateResult:
    if answer.error:
        raise VcoOperationError("renew edge certificate", answer.error)
    return RenewEdgeCertificateResult(id_=answer.id_, rows=answer.rows)


@final
class PkiGroup(Group):
    """The pki operations."""

    get_current_revoked_certificates = Call(
        method="pki/getCurrentRevokedCertificates",
        request=GetCurrentRevokedCertificates,
        attributes=read("inventory"),
        result=RevokedCertificatesResult,
    )
    """List revoked Edge and gateway certificates separately. Supply a cutoff date to
    fetch recent revocations.
    """

    get_edge_csr = Call(
        method="pki/getEdgeCSR",
        request=GetEdgeCsr,
        attributes=read("status"),
        result=EdgeCsrResult,
    )
    """Read an Edge certificate signing request in PEM format with its creation time
    and signing status.
    """

    get_edge_pending_csrs = ListCall(
        method="pki/getEdgePendingCSRs",
        request=GetEdgePendingCsrs,
        attributes=read("status"),
        item=PendingCsrResult,
    )
    """List Edge certificate signing requests awaiting approval, including Edge
    identities.
    """

    renew_edge_certificate = HandledCall(
        method="pki/renewEdgeCertificate",
        request=RenewEdgeCertificate,
        attributes=OperationAttributes(kind="action", effect="action"),
        result=_RenewalAnswer,
        handle=_renewed,
    )
    """Request Edge certificate renewal. The Edge must be connected for renewal to take
    effect. A refused renewal raises VcoOperationError.
    """

    get_gateway_csr = Call(
        method="pki/getGatewayCSR",
        request=GetGatewayCsr,
        attributes=read("status"),
        result=GatewayCsrResult,
    )
    """Read a gateway certificate signing request in PEM format with its creation time
    and signing status.
    """

    get_gateway_pending_csrs = ListCall(
        method="pki/getGatewayPendingCSRs",
        request=GetGatewayPendingCsrs,
        attributes=read("status"),
        item=GatewayPendingCsrResult,
    )
    """List gateway certificate signing requests awaiting approval, including gateway
    identities.
    """
