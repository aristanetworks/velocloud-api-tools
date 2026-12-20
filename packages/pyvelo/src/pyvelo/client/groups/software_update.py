"""Operations for software_update."""

from typing import final

from pydantic import MISSING

from pyvelo.client.attributes import OperationAttributes
from pyvelo.client.endpoints import (
    COUNT_RESULT,
    CountedRead,
    Group,
)
from pyvelo.client.enums.software_update import SoftwareUpdateType
from pyvelo.client.schemas.software_update import (
    GenericSoftwareUpdateResult,
    GetFirmwareUpdatesList,
    GetSoftwareUpdatesList,
)
from pyvelo.client.tags import (
    SYSTEM,
)

_UPDATE_TYPES = {
    GetSoftwareUpdatesList: (SoftwareUpdateType.IMAGE,),
    GetFirmwareUpdatesList: (
        SoftwareUpdateType.MODEM_IMAGE,
        SoftwareUpdateType.PLATFORM_IMAGE,
        SoftwareUpdateType.FACTORY_IMAGE,
    ),
}


def _update_types[R: GetSoftwareUpdatesList | GetFirmwareUpdatesList](request: R) -> R:
    types = list(_UPDATE_TYPES[type(request)])
    if request.update_type is not MISSING and set(request.update_type) != set(types):
        raise ValueError("update_type conflicts with the update list being counted")
    return request.model_copy(update={"update_type": types})


_SOFTWARE_IMAGE_CATALOG_READ = OperationAttributes(
    entity="software_image",
    kind="catalog",
    effect="read",
    topics=frozenset({"platform"}),
)


@final
class SoftwareUpdateGroup(Group):
    """The software_update operations."""

    get_software_updates_list = CountedRead(
        attributes=_SOFTWARE_IMAGE_CATALOG_READ,
        method="softwareUpdate/getSoftwareUpdatesList",
        request=GetSoftwareUpdatesList,
        item=GenericSoftwareUpdateResult,
        count=COUNT_RESULT,
        prepare_count=_update_types,
        tags=frozenset({SYSTEM}),
    )
    """Read the software images available to edges.

    The VCO applies what it can of *filters* and *sort*; pyvelo applies the rest
    and records the split as the read's ``filter_report``, with *quick_search*,
    which is matched literally."""

    get_firmware_updates_list = CountedRead(
        attributes=_SOFTWARE_IMAGE_CATALOG_READ,
        method="softwareUpdate/getFirmwareUpdatesList",
        request=GetFirmwareUpdatesList,
        item=GenericSoftwareUpdateResult,
        count=COUNT_RESULT,
        prepare_count=_update_types,
        tags=frozenset({SYSTEM}),
    )
    """Read the firmware images available to edges.

    The VCO applies what it can of *filters* and *sort*; pyvelo applies the rest
    and records the split as the read's ``filter_report``, with *quick_search*,
    which is matched literally."""
