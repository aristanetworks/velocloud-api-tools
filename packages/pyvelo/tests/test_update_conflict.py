"""A stale module version, as the VCO answers it.

A VCO with its conditional check on refuses an update carrying a version other
than the module's current one before it writes anything, with the JSON-RPC
``validationError`` ``UPDATE_CONFIGURATION_MODULE_PRECONDITION_FAILED``. With the
check off, as observed against a live Orchestrator, the update is answered with
an ordinary result, ``{"rows": 0}``, and no error; nothing is written. The
current version answers ``{"rows": 1}`` (also when the data is unchanged) and a
request without a version writes unconditionally. No other JSON-RPC error is a
stale version: an unknown module is a ``validationError`` with another code.
"""

import copy

import httpx2
import pytest
from manage_testing import ModuleStore
from pydantic import MISSING
from pyvelo.client.exceptions import (
    NOT_CONFIRMED,
    PRECONDITION_FAILED,
    ConfigConflictError,
    VcoHttpError,
    VcoNothingChangedError,
    VcoOperationError,
    VcoUnconfirmedError,
    is_version_conflict,
)
from pyvelo.client.schemas.configuration import (
    ConfigurationModuleUpdate,
    InsertConfigurationModuleResult,
    InsertQosConfigurationModule,
    UpdateConfigurationModule,
)
from pyvelo.testing import MockVcoClientFactory, make_jsonrpc_response, make_module_json

from ._type_support import JsonObject

UNKNOWN_MODULE_ERROR: JsonObject = {
    "code": -32003,
    "message": "validationError",
    "data": {
        "valid": False,
        "error": [
            {
                "code": "UPDATE_CONFIGURATION_MODULE_0002",
                "message": "module not found with ID: 7",
                "path": "configuration.updateConfigurationModule",
            }
        ],
        "warning": [],
    },
}

RAW: JsonObject = {"segments": [], "firewall_enabled": True}
"""Module 7 as stored."""


def req(
    version: str | None, *, return_data: bool | MISSING = MISSING
) -> UpdateConfigurationModule:
    return UpdateConfigurationModule(
        configuration_module_id=7,
        version=version or MISSING,
        return_data=return_data,
        update=ConfigurationModuleUpdate(data={"segments": []}),
    )


def qos_insert(
    *, return_data: bool | MISSING = MISSING
) -> InsertQosConfigurationModule:
    return InsertQosConfigurationModule(
        configuration_id=10, data={"segments": []}, return_data=return_data
    )


def firewall_store(**knobs: bool) -> ModuleStore:
    """A store holding firewall module 7 of edge configuration 10.

    The module is at version ``"1700"``.
    """
    store = ModuleStore(**knobs)
    store.add_configuration({"id": 10, "name": "Edge Specific Profile"})
    store.rows[7] = make_module_json(
        "firewall",
        copy.deepcopy(RAW),
        module_id=7,
        configuration_id=10,
        version="1700",
    )
    return store


@pytest.mark.parametrize(
    ("error", "rows", "expected"),
    [
        (None, 0, True),
        ("", 0, True),
        (None, 1, False),
        (None, None, False),
        ("validation failed: segments", None, False),
        ("validation failed: segments", 0, False),
        ("module version mismatch", None, False),
        ("Version conflict", 1, False),
        ("address conflict", None, False),
    ],
)
def test_is_version_conflict(
    error: str | None, rows: int | None, *, expected: bool
) -> None:
    assert is_version_conflict(error=error, rows=rows) is expected


@pytest.mark.parametrize("return_data", [True, False])
async def test_precondition_failure_is_a_conflict(
    mock_vco_client: MockVcoClientFactory, *, return_data: bool
) -> None:
    store = firewall_store(conditional_check=True)
    store.other_writer(7, lambda row: row.update(description="changed elsewhere"))
    client = await mock_vco_client(store)
    with pytest.raises(ConfigConflictError) as exc:
        _ = await client.configuration.update_configuration_module(
            req("1700", return_data=return_data)
        )
    assert (exc.value.module_id, exc.value.version) == (7, "1700")
    assert exc.value.detail == "the VCO refused the version"
    assert isinstance(exc.value.__cause__, VcoOperationError)


async def test_zero_rows_with_version_is_a_conflict(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(
        lambda _: httpx2.Response(200, json=make_jsonrpc_response({"rows": 0}))
    )
    with pytest.raises(ConfigConflictError) as exc:
        _ = await client.configuration.update_configuration_module(req("1700"))
    assert (exc.value.module_id, exc.value.version) == (7, "1700")
    assert exc.value.detail == "no rows were modified"
    assert str(exc.value) == (
        "Configuration module 7 changed since it was read (version 1700): "
        "no rows were modified"
    )


@pytest.mark.parametrize("return_data", [True, False])
@pytest.mark.parametrize(
    ("version", "answer", "error", "told"),
    [
        (None, {"rows": 0}, VcoNothingChangedError, "it changed nothing"),
        ("1700", {"error": "busy"}, VcoUnconfirmedError, "busy"),
        ("1700", {"rows": 0, "error": "busy"}, VcoUnconfirmedError, "busy"),
        (
            "1700",
            {},
            VcoUnconfirmedError,
            "the result is neither a module row nor a row count",
        ),
        ("1700", None, VcoUnconfirmedError, NOT_CONFIRMED),
        (
            "1700",
            {"rows": "many"},
            VcoUnconfirmedError,
            "the answer to configuration/updateConfigurationModule cannot be read",
        ),
    ],
    ids=["no rows", "error", "error and no rows", "no count", "null", "unreadable"],
)
async def test_an_answer_that_does_not_confirm_the_update_raises(  # noqa: PLR0913 (the parameters of the cases)
    mock_vco_client: MockVcoClientFactory,
    version: str | None,
    answer: JsonObject | None,
    error: type[VcoUnconfirmedError],
    told: str,
    *,
    return_data: bool,
) -> None:
    body = {"jsonrpc": "2.0", "id": 1, "result": answer}
    client = await mock_vco_client(lambda _: httpx2.Response(200, json=body))
    with pytest.raises(VcoUnconfirmedError) as exc:
        _ = await client.configuration.update_configuration_module(
            req(version, return_data=return_data)
        )
    assert type(exc.value) is error
    assert (exc.value.operation, exc.value.error) == (
        "update configuration module",
        told,
    )


@pytest.mark.parametrize("version", ["1700", None])
async def test_one_row_is_a_write(
    mock_vco_client: MockVcoClientFactory,
    version: str | None,
) -> None:
    client = await mock_vco_client(
        lambda _: httpx2.Response(200, json=make_jsonrpc_response({"rows": 1}))
    )
    assert await client.configuration.update_configuration_module(req(version)) is None


@pytest.mark.parametrize("version", ["1700", None])
async def test_unknown_module_is_still_an_operation_error(
    mock_vco_client: MockVcoClientFactory,
    version: str | None,
) -> None:
    client = await mock_vco_client(
        lambda _: httpx2.Response(
            200, json=make_jsonrpc_response(error=UNKNOWN_MODULE_ERROR)
        )
    )
    with pytest.raises(VcoOperationError) as exc:
        _ = await client.configuration.update_configuration_module(req(version))
    assert not isinstance(exc.value, ConfigConflictError)


async def test_error_response_mentioning_version_is_not_a_conflict(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    """Only the precondition error is a stale version.

    That holds whatever another error's text says.
    """
    client = await mock_vco_client(
        lambda _: httpx2.Response(
            200,
            json=make_jsonrpc_response(
                error={"code": -32000, "message": "unsupported schema version"}
            ),
        )
    )
    with pytest.raises(VcoOperationError) as exc:
        _ = await client.configuration.update_configuration_module(req("1700"))
    assert not isinstance(exc.value, ConfigConflictError)


PRECONDITION_ERROR: JsonObject = {
    "code": -32003,
    "message": "validationError",
    "data": {
        "valid": False,
        # Long enough that the refusal lies past the part of a body an HTTP error shows.
        "warning": [{"message": "w" * 600, "path": "configuration"}],
        "error": [
            {
                "code": PRECONDITION_FAILED,
                "message": "module 7 has changed",
                "path": "configuration.updateConfigurationModule",
            }
        ],
    },
}


@pytest.mark.parametrize("status", [400, 409, 412])
async def test_precondition_failure_in_an_http_error_is_a_conflict(
    mock_vco_client: MockVcoClientFactory,
    status: int,
) -> None:
    client = await mock_vco_client(
        lambda _: httpx2.Response(
            status, json=make_jsonrpc_response(error=PRECONDITION_ERROR)
        )
    )
    with pytest.raises(ConfigConflictError) as exc:
        _ = await client.configuration.update_configuration_module(req("1700"))
    assert (exc.value.module_id, exc.value.version) == (7, "1700")
    assert exc.value.detail == "the VCO refused the version"
    cause = exc.value.__cause__
    assert isinstance(cause, VcoHttpError)
    assert cause.status_code == status
    assert len(cause.body) == 500
    assert PRECONDITION_FAILED in cause.text


async def test_any_other_http_error_of_an_update_is_an_http_error(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    answers = [
        httpx2.Response(400, json=make_jsonrpc_response(error=UNKNOWN_MODULE_ERROR)),
        httpx2.Response(502, text="<html>Bad Gateway</html>"),
        httpx2.Response(400, json=[1, 2]),
    ]
    for answer in answers:
        client = await mock_vco_client(lambda _, answer=answer: answer)
        with pytest.raises(VcoHttpError):
            _ = await client.configuration.update_configuration_module(req("1700"))


async def test_an_update_with_return_data_returns_the_row_as_stored(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    store = firewall_store()
    client = await mock_vco_client(store)
    row = await client.configuration.update_configuration_module(
        req("1700", return_data=True)
    )
    assert row == store.rows[7]
    assert store.rows[7]["data"] == {"segments": []}
    assert store.requests[0][1]["returnData"] is True


async def test_a_returned_row_of_any_module_is_returned(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    row = make_module_json("imageUpdate", {"version": "1"}, module_id=7)
    client = await mock_vco_client(
        lambda _: httpx2.Response(200, json=make_jsonrpc_response(row))
    )
    update = client.configuration.update_configuration_module
    assert await update(req("1700", return_data=True)) == row


async def test_an_update_that_asked_for_data_and_got_a_row_count(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(firewall_store(return_data=False))
    update = client.configuration.update_configuration_module
    assert await update(req("1700", return_data=True)) is None
    with pytest.raises(ConfigConflictError) as stale:
        _ = await update(req("1700", return_data=True))
    assert stale.value.detail == "no rows were modified"


async def test_an_insert_with_return_data_returns_the_row_as_stored(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    store = firewall_store()
    client = await mock_vco_client(store)
    row = await client.configuration.insert_configuration_module(
        qos_insert(return_data=True)
    )
    assert row == store.rows[8]
    assert store.rows[8]["name"] == "QOS"


@pytest.mark.parametrize("return_data", [True, MISSING])
async def test_an_insert_answered_with_an_id_returns_it(
    mock_vco_client: MockVcoClientFactory, *, return_data: bool | MISSING
) -> None:
    client = await mock_vco_client(firewall_store(return_data=False))
    result = await client.configuration.insert_configuration_module(
        qos_insert(return_data=return_data)
    )
    assert isinstance(result, InsertConfigurationModuleResult)
    assert result.id_ == 8


async def test_an_insert_that_did_not_ask_for_the_row_returns_its_id(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    row = make_module_json("QOS", {"segments": []}, module_id=8)
    client = await mock_vco_client(
        lambda _: httpx2.Response(200, json=make_jsonrpc_response(row))
    )
    result = await client.configuration.insert_configuration_module(qos_insert())
    assert isinstance(result, InsertConfigurationModuleResult)
    assert result.id_ == 8


@pytest.mark.parametrize("more", [{"id": 0, "rows": 0}, {}], ids=["with ID", "no ID"])
async def test_an_insert_answered_with_an_error_raises(
    mock_vco_client: MockVcoClientFactory, more: JsonObject
) -> None:
    client = await mock_vco_client(
        lambda _: httpx2.Response(
            200,
            json=make_jsonrpc_response({"error": "duplicate", **more}),
        )
    )
    with pytest.raises(VcoOperationError) as caught:
        _ = await client.configuration.insert_configuration_module(qos_insert())
    assert (caught.value.operation, caught.value.error) == (
        "insert configuration module",
        "duplicate",
    )


async def test_the_same_body_from_another_operation_is_an_http_error(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(
        lambda _: httpx2.Response(
            412, json=make_jsonrpc_response(error=PRECONDITION_ERROR)
        )
    )
    with pytest.raises(VcoHttpError):
        _ = await client.configuration.insert_configuration_module(qos_insert())
