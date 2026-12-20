"""Operations for enterprise_export."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import (
    PARTNER_MIGRATION_STATUS_READ,
)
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
        attributes=PARTNER_MIGRATION_STATUS_READ,
        result=ExportMetadataResult,
    )
    """Read export metadata including job status, file size, secret key and HMAC for
    verifying and importing the exported enterprise.
    """
