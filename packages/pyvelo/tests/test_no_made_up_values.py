"""No model field makes a new value on each parse.

A default made anew per parse (``default_factory=uuid.uuid4``) differs between
two reads of the same document. An item read without an ID has none.
"""

import pyvelo
from pydantic.fields import FieldInfo
from pyvelo.core import VcoModel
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
    ]
    assert len(models) > 300
    differ = [
        f"{model_cls.__name__}.{name}"
        for model_cls in models
        for name, field_info in model_cls.model_fields.items()
        if field_info.default_factory is not None
        and _made(field_info) != _made(field_info)
    ]
    assert differ == []
