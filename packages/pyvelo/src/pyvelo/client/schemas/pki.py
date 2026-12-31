"""The requests and results of the ``pki/`` methods.

Revoked certificates, Edge and Gateway certificate signing requests, and Edge
certificate renewal.
"""

from typing import Annotated

from pydantic import MISSING, Field

from pyvelo.core import (
    Alias,
    OptionalEnterpriseId,
    VcoModel,
    VcoRequest,
    VcoTimestamp,
)
from pyvelo.core.fields import Resolvable
from pyvelo.core.identity import EdgeIdentity, GatewayIdentity


class GetCurrentRevokedCertificates(VcoRequest):
    after_revocation_date: VcoTimestamp | MISSING = Field(
        MISSING, description="Only return certificates revoked after this date"
    )


class RevokedCertificateResult(VcoModel):
    id_: Annotated[int | None | MISSING, Alias("id")] = MISSING
    serial_number: str | None | MISSING = MISSING
    revocation_date: VcoTimestamp | None | MISSING = MISSING
    reason: str | None | MISSING = MISSING
    device_type: str | None | MISSING = MISSING
    device_id: int | None | MISSING = MISSING


class RevokedCertificatesResult(VcoModel):
    revoked_edges: list[RevokedCertificateResult] | None | MISSING = MISSING
    revoked_gateways: list[RevokedCertificateResult] | None | MISSING = MISSING


class GetEdgeCsr(VcoRequest):
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)]


class EdgeCsrResult(VcoModel):
    id_: Annotated[int | None | MISSING, Alias("id")] = MISSING
    csr: str | None | MISSING = MISSING
    created: VcoTimestamp | None | MISSING = MISSING
    signed: bool | None | MISSING = MISSING
    edge_id: Annotated[
        int | None | MISSING, Resolvable(EdgeIdentity, lambda i: i.id)
    ] = MISSING


class GetEdgePendingCsrs(VcoRequest):
    after: str | MISSING = MISSING
    edge_id: Annotated[int | MISSING, Resolvable(EdgeIdentity, lambda i: i.id)] = (
        MISSING
    )


class PendingCsrResult(VcoModel):
    id_: Annotated[int | None | MISSING, Alias("id")] = MISSING
    csr: str | None | MISSING = MISSING
    created: VcoTimestamp | None | MISSING = MISSING
    edge_id: Annotated[
        int | None | MISSING, Resolvable(EdgeIdentity, lambda i: i.id)
    ] = MISSING
    enterprise_id: int | None | MISSING = MISSING


class RenewEdgeCertificate(VcoRequest):
    edge_id: Annotated[int, Resolvable(EdgeIdentity, lambda i: i.id)] = Field(
        description="VCO Edge ID"
    )
    enterprise_id: OptionalEnterpriseId = Field(
        MISSING, description="VCO enterprise ID; omit to use the session enterprise"
    )


class RenewEdgeCertificateResult(VcoModel):
    id_: Annotated[int | None | MISSING, Alias("id")] = MISSING
    rows: int | None | MISSING = MISSING


class GetGatewayCsr(VcoRequest):
    gateway_id: Annotated[int, Resolvable(GatewayIdentity, lambda i: i.id)]


class GatewayCsrResult(VcoModel):
    id_: Annotated[int | None | MISSING, Alias("id")] = MISSING
    csr: str | None | MISSING = MISSING
    created: VcoTimestamp | None | MISSING = MISSING
    signed: bool | None | MISSING = MISSING
    gateway_id: Annotated[
        int | None | MISSING, Resolvable(GatewayIdentity, lambda i: i.id)
    ] = MISSING


class GetGatewayPendingCsrs(VcoRequest):
    gateway_id: Annotated[
        int | MISSING, Resolvable(GatewayIdentity, lambda i: i.id)
    ] = MISSING
    after: str | MISSING = MISSING


class GatewayPendingCsrResult(VcoModel):
    id_: Annotated[int | None | MISSING, Alias("id")] = MISSING
    csr: str | None | MISSING = MISSING
    created: VcoTimestamp | None | MISSING = MISSING
    gateway_id: Annotated[
        int | None | MISSING, Resolvable(GatewayIdentity, lambda i: i.id)
    ] = MISSING


__all__ = [
    "EdgeCsrResult",
    "GatewayCsrResult",
    "GatewayPendingCsrResult",
    "GetCurrentRevokedCertificates",
    "GetEdgeCsr",
    "GetEdgePendingCsrs",
    "GetGatewayCsr",
    "GetGatewayPendingCsrs",
    "PendingCsrResult",
    "RevokedCertificateResult",
    "RevokedCertificatesResult",
]
