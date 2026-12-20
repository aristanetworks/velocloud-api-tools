"""Operations for enterprise_export."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import OperationAttributes
from pyvelo.client.endpoints import Call, Group
from pyvelo.client.schemas.enterprise_export import (
    ExportMetadataResult,
    GetExportMetadata,
)


@final
class EnterpriseExportGroup(Group):
    """The enterprise_export operations."""

    get_export_metadata = Call(
        method="enterpriseExport/getExportMetadata",
        request=GetExportMetadata,
        attributes=OperationAttributes(
            entity="migration",
            kind="status",
            effect="read",
            topics=frozenset({"partner"}),
        ),
        result=ExportMetadataResult,
    )
    """Get job metadata for an enterprise configuration export package.

    Fetches the job metadata for a configuration export operation, including the
    secretKey, fileSize, and HMAC of the export package. Enterprise exports allow
    migration of a complete enterprise configuration (profiles, edges, services,
    etc.) from one VCO to another. This method retrieves metadata about an export
    that has been previously initiated. Useful for tracking export job status and
    obtaining information needed to download the export package.

    Returns:
        Export metadata including secretKey, fileSize, HMAC, and job status"""
