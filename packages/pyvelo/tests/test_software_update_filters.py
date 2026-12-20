import pytest
from pydantic import ValidationError
from pyvelo.client import FilterError
from pyvelo.client.enums import SoftwareUpdateType
from pyvelo.client.filters.report import QuickSearchReport
from pyvelo.client.filters.translate import split
from pyvelo.client.paged import Paged
from pyvelo.client.schemas.software_update import (
    GenericSoftwareUpdateResult,
    GetFirmwareUpdatesList,
    GetSoftwareUpdatesList,
)
from pyvelo.client.vco_client import VcoClient
from pyvelo.core.filters import F, Filter, S, SortKey
from pyvelo.testing import MockVcoClientFactory

from ._type_support import JsonObject, JsonValue, json_object, paged_rows_handler

SOFTWARE = GetSoftwareUpdatesList
FIRMWARE = GetFirmwareUpdatesList
REQUESTS = [SOFTWARE, FIRMWARE]
type Request = type[GetSoftwareUpdatesList | GetFirmwareUpdatesList]


def _sent(
    request: Request, filter_: Filter | None, sort: list[SortKey] | None = None
) -> JsonObject:
    built = split(filter_, request.filterable, None, sort=sort).request(request())
    return json_object(built.model_dump(mode="json", by_alias=True))


def _leaf(field: str, operator: str, value: JsonValue = None) -> JsonObject:
    leaf: JsonObject = {"field": field, "operator": operator}
    return leaf if value is None else {**leaf, "value": value}


@pytest.mark.parametrize("request_type", REQUESTS)
@pytest.mark.parametrize(
    ("filter_", "leaf"),
    [
        (F.version == "5.1", _leaf("version", "is", "5.1")),
        (F.version != "5.1", _leaf("version", "isNot", "5.1")),
        (F.version.in_(["5.1", "5.2"]), _leaf("version", "in", ["5.1", "5.2"])),
        (F.version.not_in(["5.1"]), _leaf("version", "notIn", ["5.1"])),
        (F.version.contains("5."), _leaf("version", "contains", "5.")),
        (F.version.not_contains("5."), _leaf("version", "notContains", "5.")),
        (F.version.starts_with("5"), _leaf("version", "startsWith", "5")),
        (F.version.not_starts_with("5"), _leaf("version", "notStartsWith", "5")),
        (F.version.ends_with("1"), _leaf("version", "endsWith", "1")),
        (F.version.not_ends_with("1"), _leaf("version", "notEndsWith", "1")),
        (F.version.is_null(), _leaf("version", "isNull")),
        (F.version.is_not_null(), _leaf("version", "isNotNull")),
        (F.build_number == "R51-1", _leaf("buildNumber", "is", "R51-1")),
        (F.device_family == "EDGE9X", _leaf("devicefamily", "is", "EDGE9X")),
        (F.name.ends_with(".zip"), _leaf("name", "endsWith", ".zip")),
    ],
)
def test_a_vco_condition_is_sent_under_an_and_root(
    request_type: Request, filter_: Filter, leaf: JsonObject
) -> None:
    assert _sent(request_type, filter_)["filters"] == {"and": [leaf]}


def test_update_type_is_sent_by_the_firmware_list_only() -> None:
    filter_ = F.update_type == SoftwareUpdateType.FACTORY_IMAGE
    assert _sent(FIRMWARE, filter_)["filters"] == {
        "and": [_leaf("updateType", "is", "factoryimage")]
    }
    assert "filters" not in _sent(SOFTWARE, filter_)
    assert split(filter_, SOFTWARE.filterable, None).report.local == (filter_,)


@pytest.mark.parametrize("request_type", REQUESTS)
@pytest.mark.parametrize(
    "filter_",
    [
        F.file_name == "edge-a.zip",
        F.id == 3,
        F.deprecated == True,  # noqa: E712
        F.modified >= "2026-12-01T00:00:00Z",
        F.version.contains("5_1"),
        F.build_number.starts_with("R%"),
    ],
)
def test_conditions_the_vco_cannot_take_are_tested_by_pyvelo(
    request_type: Request, filter_: Filter
) -> None:
    report = split(filter_, request_type.filterable, None).report
    assert (report.sent, report.local) == ((), (filter_,))
    assert "filters" not in _sent(request_type, filter_)


@pytest.mark.parametrize("request_type", REQUESTS)
@pytest.mark.parametrize(
    "filter_",
    [
        F.name.contains("a_b"),
        F.name.starts_with("50%"),
        (F.name == "edge-a.zip") | (F.file_name == "edge-b.zip"),
    ],
)
def test_a_name_condition_the_vco_cannot_take_is_refused(
    request_type: Request, filter_: Filter
) -> None:
    with pytest.raises(FilterError, match="pyvelo cannot test 'name'"):
        _ = split(filter_, request_type.filterable, None)


@pytest.mark.parametrize("request_type", REQUESTS)
@pytest.mark.parametrize(
    "filter_",
    [F.version >= "5.1", F.build_number.between("R1", "R2"), F.name > "a"],
)
def test_a_range_test_is_refused(request_type: Request, filter_: Filter) -> None:
    with pytest.raises(FilterError, match="does not take"):
        _ = split(filter_, request_type.filterable, None)


@pytest.mark.parametrize("request_type", REQUESTS)
def test_a_number_value_is_never_sent(request_type: Request) -> None:
    with pytest.raises(ValueError):  # noqa: PT011
        _ = split(F.version == 5, request_type.filterable, None)


def test_an_empty_in_is_never_built() -> None:
    with pytest.raises(ValidationError, match="non-empty list"):
        _ = F.device_family.in_([])


@pytest.mark.parametrize("request_type", REQUESTS)
@pytest.mark.parametrize(
    ("key", "attribute", "direction"),
    [
        (S.name.asc(), "name", "ASC"),
        (S.version.desc(), "version", "DESC"),
        (S.build_number.asc(), "buildNumber", "ASC"),
        (S.device_family.desc(), "deviceFamily", "DESC"),
        (S.deprecated.asc(), "deprecated", "ASC"),
    ],
)
def test_a_vco_sort_key_is_sent_with_its_direction(
    request_type: Request, key: SortKey, attribute: str, direction: str
) -> None:
    sent = _sent(request_type, None, [key])
    assert sent["sortBy"] == [{"attribute": attribute, "type": direction}]


def test_update_type_is_sorted_by_the_firmware_list_only() -> None:
    key = S.update_type.asc()
    assert _sent(FIRMWARE, None, [key])["sortBy"] == [
        {"attribute": "updateType", "type": "ASC"}
    ]
    report = split(None, SOFTWARE.filterable, None, sort=[key]).report
    assert (report.sort_sent, report.sort_local) == ((), (key,))


@pytest.mark.parametrize("request_type", REQUESTS)
def test_every_vco_key_is_sent_together(request_type: Request) -> None:
    sort = [
        S.device_family.asc(),
        S.version.desc(),
        S.build_number.asc(),
        S.name.asc(),
        S.deprecated.desc(),
    ]
    report = split(None, request_type.filterable, None, sort=sort).report
    assert (report.sort_sent, report.sort_local) == (tuple(sort), ())


@pytest.mark.parametrize("request_type", REQUESTS)
@pytest.mark.parametrize("field", ["id", "modified", "file_name"])
def test_other_keys_are_sorted_by_pyvelo(request_type: Request, field: str) -> None:
    key = getattr(S, field).asc()
    report = split(None, request_type.filterable, None, sort=[key]).report
    assert (report.sort_sent, report.sort_local) == ((), (key,))
    assert "sortBy" not in _sent(request_type, None, [key])


@pytest.mark.parametrize("request_type", REQUESTS)
@pytest.mark.parametrize(
    ("sort", "local"),
    [
        ([S.modified.asc(), S.name.asc()], "'modified', 'name'"),
        ([S.name.asc(), S.file_name.desc()], "'file_name'"),
    ],
)
def test_a_name_sort_left_to_pyvelo_is_refused(
    request_type: Request, sort: list[SortKey], local: str
) -> None:
    with pytest.raises(
        FilterError,
        match=f"sort by {local} itself.*cannot reproduce the VCO's order on 'name'",
    ):
        _ = split(None, request_type.filterable, None, sort=sort)


@pytest.mark.parametrize("request_type", REQUESTS)
def test_no_sort_sends_none(request_type: Request) -> None:
    sent = _sent(request_type, None)
    assert "sortBy" not in sent
    assert "filters" not in sent


@pytest.mark.parametrize("request_type", REQUESTS)
@pytest.mark.parametrize(
    ("raw", "refusal"),
    [
        ({"filters": {"and": [_leaf("version", "is", "5.1")]}}, "Pass the filter"),
        ({"sortBy": [{"attribute": "version", "type": "ASC"}]}, "Pass the sort"),
    ],
)
def test_the_request_refuses_a_raw_filter_or_sort(
    request_type: Request, raw: JsonObject, refusal: str
) -> None:
    with pytest.raises(ValidationError, match=refusal):
        _ = request_type.model_validate(raw)


def _row(id_: int, file_name: str, **overrides: JsonValue) -> JsonObject:
    row: JsonObject = {
        "id": id_,
        "name": file_name,
        "fileName": file_name,
        "version": "5.1",
        "buildNumber": "R51-1",
        "deviceFamily": "EDGE9X",
        "updateType": "image",
        "deprecated": 0,
        "modified": "2026-12-01T00:00:00.000Z",
    }
    return {**row, **overrides}


ROWS: list[JsonObject] = [
    _row(1, "edge-a.zip", version="5_1x", modified="2026-12-03T00:00:00.000Z"),
    _row(2, "edge-b.zip", version="5%1", updateType="factoryimage", deprecated=1),
    _row(3, "Edge-C.zip", version="5\\1", modified="2026-12-02T00:00:00.000Z"),
]


@pytest.fixture
async def client(
    mock_vco_client: MockVcoClientFactory, sent: list[JsonObject]
) -> VcoClient:
    return await mock_vco_client(paged_rows_handler(sent, ROWS))


def _read(
    client: VcoClient,
    request_type: Request,
    filters: Filter | None = None,
    sort: list[SortKey] | None = None,
) -> Paged[GenericSoftwareUpdateResult]:
    if request_type is FIRMWARE:
        return client.software_update.get_firmware_updates_list.where(
            filters=filters, sort=sort
        ).send(FIRMWARE())
    return client.software_update.get_software_updates_list.where(
        filters=filters, sort=sort
    ).send(SOFTWARE())


@pytest.mark.parametrize("request_type", REQUESTS)
async def test_a_read_sends_its_vco_conditions_under_an_and_root(
    client: VcoClient, sent: list[JsonObject], request_type: Request
) -> None:
    filters = (F.version == "5.1") & F.device_family.in_(["EDGE9X"])
    _ = await _read(client, request_type, filters).collect(10)
    assert sent[0]["filters"] == {
        "and": [
            _leaf("version", "is", "5.1"),
            _leaf("devicefamily", "in", ["EDGE9X"]),
        ]
    }


@pytest.mark.parametrize("request_type", REQUESTS)
async def test_a_file_name_is_tested_here_ignoring_case(
    client: VcoClient, sent: list[JsonObject], request_type: Request
) -> None:
    paged = _read(client, request_type, F.file_name.in_(["EDGE-A.ZIP", "edge-c.zip"]))
    assert [item.id_ for item in await paged] == [1, 3]
    assert "filters" not in sent[0]
    assert paged.filter_report is not None
    assert paged.filter_report.local == (F.file_name.in_(["EDGE-A.ZIP", "edge-c.zip"]),)


@pytest.mark.parametrize("request_type", REQUESTS)
@pytest.mark.parametrize(
    ("filter_", "ids"),
    [
        (F.version.contains("5_1"), [1]),
        (F.version.starts_with("5%"), [2]),
        (F.version.ends_with("\\1"), [3]),
    ],
)
async def test_a_like_wildcard_is_matched_here_not_sent(
    client: VcoClient,
    sent: list[JsonObject],
    request_type: Request,
    filter_: Filter,
    ids: list[int],
) -> None:
    paged = _read(client, request_type, filter_)
    assert [item.id_ for item in await paged] == ids
    assert "filters" not in sent[0]
    assert paged.filter_report is not None
    assert paged.filter_report.local == (filter_,)


@pytest.mark.parametrize("request_type", REQUESTS)
async def test_every_vco_sort_key_is_sent_with_its_type(
    client: VcoClient, sent: list[JsonObject], request_type: Request
) -> None:
    sort = [S.version.asc(), S.device_family.desc()]
    paged = _read(client, request_type, sort=sort)
    _ = await paged
    assert sent[0]["sortBy"] == [
        {"attribute": "version", "type": "ASC"},
        {"attribute": "deviceFamily", "type": "DESC"},
    ]
    assert paged.filter_report is not None
    assert paged.filter_report.sort_sent == tuple(sort)


@pytest.mark.parametrize("request_type", REQUESTS)
async def test_a_modified_sort_is_applied_here(
    client: VcoClient, sent: list[JsonObject], request_type: Request
) -> None:
    paged = _read(client, request_type, sort=[S.modified.desc()])
    assert [item.id_ for item in await paged] == [1, 3, 2]
    assert "sortBy" not in sent[0]
    assert paged.filter_report is not None
    assert paged.filter_report.sort_local == (S.modified.desc(),)


async def test_the_firmware_list_sends_update_type(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    filter_ = F.update_type == SoftwareUpdateType.FACTORY_IMAGE
    paged = _read(client, FIRMWARE, filter_)
    _ = await paged
    assert sent[0]["filters"] == {"and": [_leaf("updateType", "is", "factoryimage")]}
    assert paged.filter_report is not None
    assert paged.filter_report.sent == (filter_,)


async def test_the_software_list_tests_update_type_here(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    filter_ = F.update_type == SoftwareUpdateType.FACTORY_IMAGE
    paged = _read(client, SOFTWARE, filter_)
    assert [item.id_ for item in await paged] == [2]
    assert "filters" not in sent[0]
    assert paged.filter_report is not None
    assert paged.filter_report.local == (filter_,)


@pytest.mark.parametrize("request_type", REQUESTS)
async def test_the_report_names_what_was_sent_and_what_was_tested_here(
    client: VcoClient, request_type: Request
) -> None:
    sent_part = F.build_number == "R51-1"
    local_part = F.deprecated == True  # noqa: E712
    paged = _read(client, request_type, sent_part & local_part, [S.id.desc()])
    assert [item.id_ for item in await paged] == [2]
    assert paged.filter_report is not None
    assert paged.filter_report.sent == (sent_part,)
    assert paged.filter_report.local == (local_part,)
    assert paged.filter_report.sort_local == (S.id.desc(),)


@pytest.mark.parametrize(
    ("read_name", "request_"),
    [
        ("get_software_updates_list", SOFTWARE()),
        ("get_firmware_updates_list", FIRMWARE()),
    ],
    ids=["software", "firmware"],
)
async def test_quick_search_is_sent_and_reported(
    client: VcoClient,
    sent: list[JsonObject],
    read_name: str,
    request_: GetSoftwareUpdatesList | GetFirmwareUpdatesList,
) -> None:
    paged: Paged[GenericSoftwareUpdateResult] = (
        getattr(client.software_update, read_name)
        .where(quick_search="edge")
        .send(request_)
    )
    _ = await paged
    assert sent[0]["quickSearch"] == "edge"
    assert paged.filter_report is not None
    quick = request_.filterable.quick_search
    assert quick is not None
    assert paged.filter_report.quick_search == QuickSearchReport("edge", quick.fields)
