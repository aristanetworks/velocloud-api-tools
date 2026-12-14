import pytest
from pydantic import ValidationError
from pyvelo.client import FilterError
from pyvelo.client.enums import SoftwareUpdateType
from pyvelo.client.filters.translate import split
from pyvelo.client.schemas.software_update import (
    GetFirmwareUpdatesList,
    GetSoftwareUpdatesList,
)
from pyvelo.core.filters import F, Filter, S, SortKey

from ._type_support import JsonObject, JsonValue, json_object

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
    "sort",
    [[S.modified.asc(), S.name.asc()], [S.name.asc(), S.file_name.desc()]],
)
def test_a_name_sort_left_to_pyvelo_is_refused(
    request_type: Request, sort: list[SortKey]
) -> None:
    with pytest.raises(FilterError, match="pyvelo cannot read 'name' on the rows"):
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
