"""No model field makes a new value on each parse.

A default made anew per parse (``default_factory=uuid.uuid4``) differs between
two reads of the same document. An item read without an ID has none. The ID of a
request, which is never read, is the time.
"""

import time

import pyvelo
from pydantic.fields import FieldInfo
from pyvelo.core import JsonRpcRequest, VcoModel
from subclasses import import_all, subclasses


def _made(field_info: FieldInfo) -> object:
    factory = field_info.default_factory
    assert factory is not None
    if field_info.default_factory_takes_validated_data:
        return factory({})  # pyright: ignore[reportCallIssue]
    return factory()  # pyright: ignore[reportCallIssue]


def test_no_model_field_makes_a_new_value_per_parse() -> None:
    _ = import_all(pyvelo)
    models = [
        model
        for model in subclasses(VcoModel)
        if model.__module__.startswith("pyvelo.")
        and not issubclass(model, JsonRpcRequest)
    ]
    assert len(models) > 300
    fields = [
        (f"{model.__name__}.{name}", field_info)
        for model in models
        for name, field_info in model.model_fields.items()
        if field_info.default_factory is not None
    ]
    first = [_made(field_info) for _, field_info in fields]
    time.sleep(0.005)
    differ = [
        name
        for (name, field_info), value in zip(fields, first, strict=True)
        if _made(field_info) != value
    ]
    assert differ == []
