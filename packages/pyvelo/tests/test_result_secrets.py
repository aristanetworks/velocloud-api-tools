from collections.abc import Iterator
from typing import Any, NamedTuple, TypeAliasType, get_args

import pytest
import pyvelo.client
from pydantic import SecretStr
from pyvelo.client.models.enterprise.service_data import (
    AwsVendorSpecificData,
    DataCenterAuthentication,
)
from pyvelo.client.schemas.diagnostic_bundles import DiagnosticBundle
from pyvelo.client.schemas.edge import CreateEdgeResult
from pyvelo.core import VcoModel
from pyvelo.core.base import wire_name
from pyvelo.core.masking import is_secret
from subclasses import import_all, subclasses


class _Field(NamedTuple):
    name: str
    types: frozenset[object]


def _types_in(annotation: object) -> Iterator[object]:
    if isinstance(annotation, TypeAliasType):
        yield from _types_in(annotation.__value__)
        return
    yield annotation
    for part in get_args(annotation):
        yield from _types_in(part)


def _types_of(model: type[VcoModel], name: str) -> frozenset[object]:
    return frozenset(_types_in(model.model_fields[name].annotation))


def _secret_fields() -> list[_Field]:
    _ = import_all(pyvelo.client)
    return [
        _Field(f"{model.__name__}.{name}", _types_of(model, name))
        for model in subclasses(VcoModel)
        if model.__module__.startswith("pyvelo.client.")
        for name in model.model_fields
        if is_secret((wire_name(model, name),))
    ]


def test_no_field_with_a_secrets_key_holds_plain_text() -> None:
    fields = _secret_fields()
    assert len(fields) >= 20
    plain = [field.name for field in fields if field.types & {str, Any, object}]
    assert plain == ["GetEdge.activation_key"]


@pytest.mark.parametrize(
    ("model", "name"),
    [
        (AwsVendorSpecificData, "access_key"),
        (DataCenterAuthentication, "key"),
        (DiagnosticBundle, "download_token"),
    ],
)
def test_a_secret_under_a_key_of_many_meanings_is_hidden(
    model: type[VcoModel], name: str
) -> None:
    types = _types_of(model, name)
    assert SecretStr in types
    assert str not in types


def test_a_new_edges_key_is_hidden_until_asked_for() -> None:
    created = CreateEdgeResult.model_validate({"id": 7, "activationKey": "KEY-7"})
    assert "KEY-7" not in f"{created!r} {created} {created.model_dump_json()}"
    assert created.activation_key.get_secret_value() == "KEY-7"
