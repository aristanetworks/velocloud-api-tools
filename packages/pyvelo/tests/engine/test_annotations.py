import dataclasses
from typing import get_args

import pytest
from pyvelo.engine.annotations import (
    OWNERS,
    Annotation,
    Default,
    LegacyNormalizer,
    Resolve,
)


def test_every_annotation_has_one_owner() -> None:
    assert set(OWNERS) == set(get_args(Annotation.__value__))
    assert all(owner.startswith("pyvelo.engine.") for owner in OWNERS.values())


def test_resolve_compares_by_name_not_by_function() -> None:
    assert Resolve("false_wins", lambda v: v is False) == Resolve(
        "false_wins", lambda v: v is False
    )


def test_resolve_with_another_name_is_another_annotation() -> None:
    assert Resolve("false_wins", lambda v: v is False) != Resolve(
        "true_wins", lambda v: v is False
    )


def test_a_normalizer_compares_by_name_not_by_function() -> None:
    assert LegacyNormalizer("fold", str.lower) == LegacyNormalizer("fold", str.upper)
    assert LegacyNormalizer("fold", str.lower) != LegacyNormalizer("trim", str.lower)


def test_annotations_are_frozen() -> None:
    with pytest.raises(dataclasses.FrozenInstanceError):
        Default(1).json = 2  # pyright: ignore[reportAttributeAccessIssue]
