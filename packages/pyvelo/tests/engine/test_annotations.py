import dataclasses
from typing import get_args

import pytest
from pyvelo.engine.annotations import OWNERS, Annotation, Default, Resolve


def test_every_annotation_has_one_owner() -> None:
    assert set(OWNERS) == set(get_args(Annotation.__value__))
    assert all(owner.startswith("pyvelo.engine.") for owner in OWNERS.values())


def test_resolve_compares_by_name_not_by_function() -> None:
    assert Resolve("false_wins", lambda v: v is False) == Resolve(
        "false_wins", lambda v: v is False
    )


def test_annotations_are_frozen() -> None:
    with pytest.raises(dataclasses.FrozenInstanceError):
        Default(1).json = 2  # pyright: ignore[reportAttributeAccessIssue]
