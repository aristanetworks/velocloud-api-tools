"""The requests and result of the ``softwareUpdate/`` software and firmware lists."""

from typing import Annotated, ClassVar

from pydantic import MISSING, AfterValidator, Field
from pydantic.functional_validators import PlainValidator
from pydantic.json_schema import SkipJsonSchema

from pyvelo.client.enums.software_update import SoftwareUpdateType
from pyvelo.client.filters.request import FilterableRequest
from pyvelo.client.filters.spec import Field as FilterField
from pyvelo.client.filters.spec import FilterSpec, QuickSearch
from pyvelo.client.filters.wire import EVENTS_WIRE, CheckedSortItem
from pyvelo.client.schemas.event import check_string_empty, lenient_enum
from pyvelo.client.schemas.software_update_filter_spec import (
    FIRMWARE_UPDATE_FIELDS,
    SOFTWARE_UPDATE_FIELDS,
)
from pyvelo.core import Alias, ApiFilterTree, VcoModel, VcoTimestamp
from pyvelo.core.envelopes import PaginatedVcoModel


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


_SEARCHED = (
    "name",
    "version",
    "build_number",
    "device_family",
    "bastion_state",
    "file_name",
)


def _spec(
    fields: tuple[FilterField, ...], searched: tuple[str, ...]
) -> FilterSpec[ApiFilterTree]:
    return FilterSpec(
        fields,
        EVENTS_WIRE,
        max_sort_keys=sum(field.sort == "server" for field in fields),
        text_equality_ignores_case=True,
        item_type=GenericSoftwareUpdateResult,
        sort_item=CheckedSortItem.of,
        quick_search=QuickSearch(searched, "escape"),
    )


class _UpdatesListRequest(FilterableRequest, PaginatedVcoModel):
    with_: Annotated[list[str] | MISSING, Alias("with")] = MISSING
    update_type: list[SoftwareUpdateType] | MISSING = MISSING
    limit: int | MISSING = MISSING
    quick_search: SkipJsonSchema[str | MISSING] = Field(default=MISSING, init=False)
    filters: SkipJsonSchema[ApiFilterTree | MISSING] = Field(
        default=MISSING, init=False
    )
    sort_by: SkipJsonSchema[list[CheckedSortItem] | MISSING] = Field(
        default=MISSING, init=False
    )
    count: Annotated[bool | MISSING, Alias("_count")] = Field(
        default=MISSING, init=False
    )
    filter_spec: Annotated[bool | MISSING, Alias("_filterSpec")] = Field(
        default=MISSING, init=False
    )


class GetSoftwareUpdatesList(_UpdatesListRequest):
    filterable: ClassVar[FilterSpec[ApiFilterTree]] = _spec(
        SOFTWARE_UPDATE_FIELDS, _SEARCHED
    )


class GetFirmwareUpdatesList(_UpdatesListRequest):
    filterable: ClassVar[FilterSpec[ApiFilterTree]] = _spec(
        FIRMWARE_UPDATE_FIELDS, (*_SEARCHED, "update_type")
    )


__all__ = [
    "GenericSoftwareUpdateResult",
    "GetFirmwareUpdatesList",
    "GetSoftwareUpdatesList",
]
