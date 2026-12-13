"""No model field makes a new value on each parse.

A default made anew per parse (``default_factory=uuid.uuid4``) differs
between two reads of the same document, so a plan would send it as a change
nobody made.
"""

from pydantic.fields import FieldInfo
from schema_models import service_models


def _made(field_info: FieldInfo) -> object:
    factory = field_info.default_factory
    assert factory is not None
    if field_info.default_factory_takes_validated_data:
        return factory({})  # pyright: ignore[reportCallIssue]
    return factory()  # pyright: ignore[reportCallIssue]


def test_the_schemas_are_walked() -> None:
    assert len(service_models()) > 10


def test_no_model_field_makes_a_new_value_per_parse() -> None:
    models = service_models()
    differ = [
        f"{model_cls.__name__}.{name}"
        for model_cls in models
        for name, field_info in model_cls.model_fields.items()
        if field_info.default_factory is not None
        and _made(field_info) != _made(field_info)
    ]
    assert differ == []
