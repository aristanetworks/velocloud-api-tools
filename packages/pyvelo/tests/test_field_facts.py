"""Facts about a model field that a schema view needs."""

import pytest
from pyvelo.core import VcoModel, field_models, wire_name

from .patch_models import Hop, Root, Rule, Sub


def test_wire_name_is_the_key_a_field_is_written_under() -> None:
    assert wire_name(Root, "by_name") == "byName"
    with pytest.raises(ValueError, match="Root has no field 'nope'"):
        _ = wire_name(Root, "nope")


def models(model: type[VcoModel], name: str) -> tuple[type[VcoModel], ...]:
    return field_models(model.model_fields[name])


def test_field_models_are_the_classes_a_field_can_hold() -> None:
    assert models(Root, "sub") == (Sub,)
    assert models(Root, "maybe") == (Sub,)
    assert models(Root, "rules") == (Rule,)
    assert models(Root, "hops_safe") == (Hop,)
    assert models(Root, "by_name") == (Sub,)
    for name in ("ports", "blobs", "labels", "count"):
        assert models(Root, name) == ()
