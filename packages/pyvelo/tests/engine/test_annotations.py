import dataclasses
from typing import get_args

import pytest
from pyvelo.engine.annotations import (
    OWNERS,
    Annotation,
    Default,
    Equivalent,
    LegacyNormalizer,
    OwnOrder,
    Readded,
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


def test_an_equivalence_compares_by_name_not_by_function() -> None:
    assert Equivalent("ipv6", lambda v: v) == Equivalent("ipv6", lambda v: [v])
    assert Equivalent("ipv6", lambda v: v) != Equivalent("mac", lambda v: v)


def test_the_vco_behaviour_annotations_are_owned_by_normalize() -> None:
    assert OWNERS[Equivalent] == "pyvelo.engine.normalize"
    assert OWNERS[Readded] == "pyvelo.engine.normalize"
    assert OWNERS[OwnOrder] == "pyvelo.engine.normalize"
