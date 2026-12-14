"""The requests and result of the ``softwareUpdate/`` software and firmware lists."""

from typing import Annotated, Any

from pydantic import MISSING, AfterValidator
from pydantic.functional_validators import PlainValidator

from pyvelo.client.enums.software_update import SoftwareUpdateType
from pyvelo.client.schemas.event import check_string_empty, lenient_enum
from pyvelo.core import Alias, VcoModel, VcoTimestamp
from pyvelo.core.base import PaginatedVcoModel


class GenericSoftwareUpdateResult(VcoModel):
    id_: Annotated[int | None | MISSING, Alias("id")] = MISSING
    name: Annotated[str | None | MISSING, AfterValidator(check_string_empty)] = MISSING
    file_name: str | None | MISSING = MISSING
    version: str | None | MISSING = MISSING
    build_number: str | None | MISSING = MISSING
    build_type: str | None | MISSING = MISSING
    device_family: str | None | MISSING = MISSING
    device_category: str | None | MISSING = MISSING
    update_type: Annotated[
        SoftwareUpdateType | str | None | MISSING,
        PlainValidator(lenient_enum(SoftwareUpdateType)),
    ] = MISSING
    deprecated: bool | None | MISSING = MISSING
    bastion_state: str | None | MISSING = MISSING
    description: str | None | MISSING = MISSING
    modified: VcoTimestamp | None | MISSING = MISSING


class _UpdatesListRequest(PaginatedVcoModel):
    with_: Annotated[list[str] | MISSING, Alias("with")] = MISSING
    update_type: list[SoftwareUpdateType] | MISSING = MISSING
    limit: int | MISSING = MISSING
    quick_search: dict[str, Any] | MISSING = MISSING
    filters: dict[str, Any] | MISSING = MISSING
    sort_by: dict[str, Any] | MISSING = MISSING
    count: Annotated[bool | MISSING, Alias("_count")] = MISSING
    filter_spec: Annotated[bool | MISSING, Alias("_filterSpec")] = MISSING


class GetSoftwareUpdatesList(_UpdatesListRequest):
    pass


class GetFirmwareUpdatesList(_UpdatesListRequest):
    pass


__all__ = [
    "GenericSoftwareUpdateResult",
    "GetFirmwareUpdatesList",
    "GetSoftwareUpdatesList",
]
