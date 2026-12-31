import dataclasses
from collections.abc import Iterable, Iterator
from typing import NamedTuple, TypeAliasType, get_args

from pydantic import BaseModel
from pyvelo import client
from pyvelo.client.endpoints import Counted, Declared, Group
from pyvelo.core import VcoModel

from .subclasses import import_all, subclasses


class OperationModels(NamedTuple):
    requests: frozenset[type[BaseModel]]
    results: frozenset[type[BaseModel]]


def _models_in(annotation: object) -> Iterator[type[BaseModel]]:
    if isinstance(annotation, TypeAliasType):
        yield from _models_in(annotation.__value__)
        return
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        yield annotation
    for argument in get_args(annotation):
        yield from _models_in(argument)


def _pyvelo_subclasses[T](cls: type[T]) -> list[type[T]]:
    return [sub for sub in subclasses(cls) if sub.__module__.startswith("pyvelo.")]


def _with_nested(roots: Iterable[type[BaseModel]]) -> frozenset[type[BaseModel]]:
    found = set[type[BaseModel]]()
    pending = list(roots)
    while pending:
        model = pending.pop()
        if model in found:
            continue
        found.add(model)
        for field in model.model_fields.values():
            pending.extend(_models_in(field.annotation))
    return frozenset(found)


def _result_models(
    operation: Declared[..., VcoModel, object],
) -> Iterator[type[BaseModel]]:
    for field in dataclasses.fields(operation):
        if field.name == "request":
            continue
        value: object = getattr(operation, field.name)
        yield from _models_in(value.answer if isinstance(value, Counted) else value)


def operation_models() -> OperationModels:
    _ = import_all(client)
    operations = [
        value
        for group in _pyvelo_subclasses(Group)
        for value in vars(group).values()
        if isinstance(value, Declared)
    ]
    return OperationModels(
        requests=_with_nested(
            model
            for operation in operations
            for model in (operation.model, *_pyvelo_subclasses(operation.model))
        ),
        results=_with_nested(
            model for operation in operations for model in _result_models(operation)
        ),
    )
