from collections.abc import Callable, Iterator, Mapping
from contextlib import suppress
from inspect import isfunction
from typing import Annotated, final, get_args, get_type_hints, override

import httpx2
import pytest
from pydantic import MISSING, BaseModel, TypeAdapter, ValidationError
from pyvelo.client.attributes import OperationAttributes
from pyvelo.client.catalog import catalog
from pyvelo.client.endpoints import (
    Call,
    FilteredCall,
    Group,
    HandledCall,
    ListCall,
    RootCall,
    WriteCall,
)
from pyvelo.client.exceptions import (
    VcoEmptyResultError,
    VcoNothingChangedError,
    VcoOperationError,
    VcoReadOnlyError,
    VcoUnconfirmedError,
)
from pyvelo.client.protocol import group_types
from pyvelo.core import Alias, VcoModel
from pyvelo.core.errors import VcoError
from pyvelo.testing import make_jsonrpc_response

from ._client_support import make_client
from ._type_support import JsonObject, parse_json_object

METHOD = "thing/deleteThing"
DELETE = OperationAttributes(kind="configuration", effect="delete")


class DeleteThing(VcoModel):
    id_: Annotated[int, Alias("id")]
    enterprise_id: int | MISSING = MISSING


def _unreadable(request: DeleteThing) -> DeleteThing:
    _ = TypeAdapter(int).validate_python("not a number")
    return request


class ForEnterpriseTwo[**P](WriteCall[P, DeleteThing]):
    @override
    def prepared(self, group: Group, request: DeleteThing) -> DeleteThing:
        return request.model_copy(update={"enterprise_id": 2})


def _explained(_error: VcoError, request: DeleteThing) -> LookupError:
    return LookupError(f"no thing {request.id_}")


@final
class ThingGroup(Group):
    delete_thing = WriteCall(method=METHOD, request=DeleteThing, attributes=DELETE)
    fail_over = WriteCall(
        method=METHOD, request=DeleteThing, attributes=DELETE, count_known=False
    )
    disable_thing = WriteCall(
        method=METHOD, request=DeleteThing, attributes=DELETE, null_is_done=True
    )
    delete_renamed = WriteCall(
        method=METHOD,
        request=DeleteThing,
        attributes=DELETE,
        adjust=lambda request: request.model_copy(update={"id_": request.id_ + 1}),
    )
    delete_misbuilt = WriteCall(
        method=METHOD, request=DeleteThing, attributes=DELETE, adjust=_unreadable
    )
    delete_explained = WriteCall(
        method=METHOD,
        request=DeleteThing,
        attributes=DELETE,
        refuse=_explained,
    )
    disable_explained = WriteCall(
        method=METHOD,
        request=DeleteThing,
        attributes=DELETE,
        null_is_done=True,
        refuse=_explained,
    )
    delete_elsewhere = ForEnterpriseTwo(
        method=METHOD, request=DeleteThing, attributes=DELETE
    )
    _delete_hidden = WriteCall(method=METHOD, request=DeleteThing, attributes=DELETE)

    async def delete_hidden(self) -> None:
        await self._delete_hidden(id_=7)


def _answering(
    body: Mapping[str, object], sent: list[JsonObject] | None = None
) -> Callable[[httpx2.Request], httpx2.Response]:
    def handle(request: httpx2.Request) -> httpx2.Response:
        if sent is not None:
            sent.append(parse_json_object(request.content))
        return httpx2.Response(200, json=body)

    return handle


def _things(answer: object, sent: list[JsonObject] | None = None) -> ThingGroup:
    client = make_client(_answering(make_jsonrpc_response(answer), sent))
    return ThingGroup(client, enterprise_id=1)


REFUSED = make_jsonrpc_response(error={"code": -32603, "message": "in use"})


@pytest.mark.parametrize("answer", [{"rows": 1}, {"rows": 3}, {"rows": 1, "error": ""}])
async def test_a_confirmed_write_returns_nothing(answer: JsonObject) -> None:
    sent: list[JsonObject] = []
    await _things(answer, sent).delete_thing(id_=7)
    assert [(body["method"], body["params"]) for body in sent] == [
        (METHOD, {"id": 7, "enterpriseId": 1})
    ]


@pytest.mark.parametrize(
    ("answer", "raised", "text"),
    [
        ({"rows": 0}, VcoNothingChangedError, "it changed nothing"),
        ({"rows": -1}, VcoNothingChangedError, "it changed nothing"),
        ({"rows": 1, "error": "kept"}, VcoUnconfirmedError, "kept"),
        ({"rows": 0, "error": "kept"}, VcoUnconfirmedError, "kept"),
        ({}, VcoUnconfirmedError, "the VCO did not confirm it"),
        ({"rows": None}, VcoUnconfirmedError, "the VCO did not confirm it"),
        (None, VcoUnconfirmedError, "the VCO did not confirm it"),
        (
            {"rows": "?"},
            VcoUnconfirmedError,
            f"the answer to {METHOD} cannot be read",
        ),
    ],
)
async def test_an_unconfirmed_write_raises(
    answer: JsonObject | None, raised: type[VcoUnconfirmedError], text: str
) -> None:
    with pytest.raises(VcoUnconfirmedError) as caught:
        await _things(answer).delete_thing(id_=7)
    assert type(caught.value) is raised
    assert caught.value.error == text
    assert caught.value.operation == "delete thing"
    assert caught.value.is_vco_text is (text == "kept")


@pytest.mark.parametrize(
    ("answer", "cause"), [(None, VcoEmptyResultError), ({"rows": "?"}, ValidationError)]
)
async def test_an_answer_without_a_result_is_the_cause(
    answer: JsonObject | None, cause: type[Exception]
) -> None:
    with pytest.raises(VcoUnconfirmedError) as caught:
        await _things(answer).delete_thing(id_=7)
    assert type(caught.value.__cause__) is cause


@pytest.mark.parametrize("answer", [{}, {"rows": 0}])
async def test_a_write_with_no_known_count_passes_without_an_error(
    answer: JsonObject,
) -> None:
    await _things(answer).fail_over(id_=7)


@pytest.mark.parametrize("answer", [{"error": "x"}, None])
async def test_a_write_with_no_known_count_still_raises(
    answer: JsonObject | None,
) -> None:
    with pytest.raises(VcoUnconfirmedError):
        await _things(answer).fail_over(id_=7)


async def test_a_null_answer_can_mean_done() -> None:
    await _things(None).disable_thing(id_=7)
    with pytest.raises(VcoNothingChangedError):
        await _things({"rows": 0}).disable_thing(id_=7)


async def test_a_refused_write_raises_the_operation_error_with_its_code() -> None:
    things = ThingGroup(make_client(_answering(REFUSED)))
    with pytest.raises(VcoOperationError) as caught:
        await things.delete_thing(id_=7)
    assert type(caught.value) is VcoOperationError
    assert caught.value.code == -32603


async def test_a_declared_refusal_replaces_the_vcos_error() -> None:
    things = ThingGroup(make_client(_answering(REFUSED)))
    with pytest.raises(LookupError, match="no thing 7"):
        await things.delete_explained(id_=7)


async def test_a_read_only_client_refuses_a_write_before_sending() -> None:
    sent: list[JsonObject] = []
    handler = _answering(make_jsonrpc_response({"rows": 1}), sent)
    with pytest.raises(VcoReadOnlyError):
        await ThingGroup(make_client(handler, read_only=True)).delete_thing(id_=7)
    assert sent == []


async def test_a_caller_can_pass_over_zero_rows() -> None:
    with suppress(VcoNothingChangedError):
        await _things({"rows": 0}).delete_thing(id_=7)


async def test_a_request_is_adjusted_once() -> None:
    sent: list[JsonObject] = []
    await _things({"rows": 1}, sent).delete_renamed(id_=7)
    assert [body["params"] for body in sent] == [{"id": 8, "enterpriseId": 1}]


async def test_an_error_in_building_the_request_is_not_the_answers() -> None:
    sent: list[JsonObject] = []
    with pytest.raises(ValidationError):
        await _things({"rows": 1}, sent).delete_misbuilt(id_=7)
    assert sent == []


async def test_the_counted_call_gives_the_answer_for_the_check() -> None:
    things = _things({"rows": 0})
    answer = await ThingGroup.delete_thing.counted.on(things).send(DeleteThing(id_=7))
    assert answer.rows == 0
    with pytest.raises(VcoNothingChangedError):
        ThingGroup.delete_thing.confirm(answer)


async def test_a_write_is_prepared_by_its_own_declaration() -> None:
    sent: list[JsonObject] = []
    await _things({"rows": 1}, sent).delete_elsewhere(id_=7)
    assert [body["params"] for body in sent] == [{"id": 7, "enterpriseId": 2}]


async def test_a_null_answer_that_means_done_is_no_refusal() -> None:
    await _things(None).disable_explained(id_=7)


async def test_a_private_write_is_named_without_its_underscore() -> None:
    with pytest.raises(VcoNothingChangedError) as caught:
        await _things({"rows": 0}).delete_hidden()
    assert caught.value.operation == "delete hidden"


def _given(operation: object) -> object:
    match operation:
        case WriteCall():
            return None
        case Call() | FilteredCall():
            return operation.result
        case RootCall():
            return operation.result.model_fields["root"].annotation
        case ListCall():
            return operation.item
        case HandledCall():
            return get_type_hints(operation.handle)["return"]
        case _ if isfunction(operation):
            return get_type_hints(operation)["return"]
        case _:
            raise TypeError(f"{operation!r} gives an answer of an unknown kind")


def _models(annotation: object) -> Iterator[type[BaseModel]]:
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        yield annotation
    for part in get_args(annotation):
        yield from _models(part)


def test_no_write_leaves_the_vcos_error_for_its_caller_to_find() -> None:
    found = [
        f"{prefix}.{name}"
        for prefix, group in group_types()
        for name, operation in vars(group).items()
        if not name.startswith("_")
        and (known := catalog().get(f"{prefix}.{name}")) is not None
        and known.attributes.effect != "read"
        and any("error" in model.model_fields for model in _models(_given(operation)))
    ]
    assert found == []
