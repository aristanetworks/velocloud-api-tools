"""Operations for enterprise_import."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import (
    PARTNER_MIGRATION_STATUS_READ,
)
from pyvelo.client.endpoints import Call, Group
from pyvelo.client.schemas.enterprise_export import (
    GetImportResult,
    ImportResultResult,
)


@final
class EnterpriseImportGroup(Group):
    """The enterprise_import operations."""

    get_import_result = Call(
        method="enterpriseImport/getImportResult",
        request=GetImportResult,
        attributes=PARTNER_MIGRATION_STATUS_READ,
        result=ImportResultResult,
    )
    """Inspect an enterprise import result, including the new enterprise, entity
    mappings and validation status.
    """
