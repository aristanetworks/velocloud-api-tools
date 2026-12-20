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
    """Get the results of an enterprise configuration import operation.

    Fetches the details of a newly created enterprise resulting from a configuration
    import. Enterprise imports allow migration of a complete enterprise
    configuration from one VCO to another by importing a previously exported
    configuration package. This method returns the outcome of the import including
    the newly created enterprise details, any mapping changes, and import validation
    results. Useful for verifying that an enterprise migration completed
    successfully.

    Returns:
        Import result with newly created enterprise details, entity mappings, and
        validation status"""
