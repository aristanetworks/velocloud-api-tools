import pytest
from pydantic import MISSING, ValidationError
from pyvelo.client.enums import SoftwareUpdateType
from pyvelo.client.schemas.software_update import (
    GenericSoftwareUpdateResult,
    GetFirmwareUpdatesList,
    GetSoftwareUpdatesList,
)

from ._type_support import JsonObject

type Request = type[GetSoftwareUpdatesList | GetFirmwareUpdatesList]


@pytest.mark.parametrize(
    "request_type", [GetSoftwareUpdatesList, GetFirmwareUpdatesList]
)
def test_the_request_selects_update_types(request_type: Request) -> None:
    request = request_type(update_type=[SoftwareUpdateType.PLATFORM_IMAGE])
    sent = request.model_dump(mode="json", by_alias=True)
    assert sent["updateType"] == ["platformimage"]
    with pytest.raises(ValidationError):
        _ = request_type.model_validate({"updateType": ["firmware"]})


ROW: JsonObject = {
    "id": 4,
    "name": "edge-a.zip",
    "fileName": "edge-a.zip",
    "version": "5.1.0",
    "buildNumber": "R51-1",
    "buildType": None,
    "deviceFamily": "EDGE9X",
    "deviceCategory": "edge",
    "updateType": "factoryimage",
    "deprecated": 1,
    "bastionState": "UNCONFIGURED",
    "description": None,
    "modified": "2026-12-01T00:00:00.000Z",
    "downloadToken": "t",
    "downloadUrl": "u",
    "blobId": "b",
    "uploadDetails": {},
    "manifest": {},
}


def test_an_item_reads_every_field_but_the_download_keys() -> None:
    item = GenericSoftwareUpdateResult.model_validate(ROW)
    assert (item.file_name, item.update_type, item.deprecated) == (
        "edge-a.zip",
        SoftwareUpdateType.FACTORY_IMAGE,
        True,
    )
    assert item.bastion_state == "UNCONFIGURED"
    assert item.modified is not MISSING
    dumped = item.model_dump(by_alias=True)
    for key in ("downloadToken", "downloadUrl", "blobId", "uploadDetails", "manifest"):
        assert key not in dumped


def test_a_blank_name_reads_as_missing() -> None:
    item = GenericSoftwareUpdateResult.model_validate({**ROW, "name": ""})
    assert item.name is MISSING


def test_an_unknown_update_type_reads_as_text() -> None:
    item = GenericSoftwareUpdateResult.model_validate({**ROW, "updateType": "other"})
    assert item.update_type == "other"
