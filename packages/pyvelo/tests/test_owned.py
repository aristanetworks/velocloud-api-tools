"""Tests for ``Owned``: its encodings, and the coupled groups."""

import copy
from typing import Annotated, ClassVar

import pytest
from layered_models import Flagged, Mod, Seg, Settings, mod_json
from pydantic import MISSING, Field
from pyvelo.core import (
    ByPresence,
    ConfigContext,
    Default,
    Edge,
    Inheritable,
    Layered,
    MemberOf,
    Owned,
    OwnedGroup,
    Profile,
)
from pyvelo.core.field_kind import L


def _segment(segment_id: int, name: str, **keys: object) -> dict[str, object]:
    return {"segment": {"segmentId": segment_id, "name": name}, **keys}


def _edge(**keys: object) -> Mod[Edge]:
    return Mod[Edge].model_validate(mod_json(**keys))


def test_by_presence_counts_false_zero_and_empty_as_local() -> None:
    e = _edge(enabled=False, level=0, settings={})
    assert e.enabled.is_local
    assert e.enabled.local is False
    assert e.level.is_local
    assert e.level.local == 0
    assert e.settings.is_local
    assert e.settings.local == Settings()
    for name in ("enabled", "level", "settings"):
        assert getattr(_edge(**{name: None}), name).is_local is False
        assert getattr(_edge(), name).is_local is False


def test_an_owned_given_as_input_does_not_alias_the_callers_object() -> None:
    given = Owned(Settings(a=2))
    e = _edge(settings=given)
    assert e.settings is not given
    assert e.settings.stored == given.stored
    assert e.settings.stored is not given.stored


def test_an_owned_that_belongs_to_no_model_reads_by_presence() -> None:
    assert Owned(Flagged(override=False)).is_local


def test_a_deep_copy_of_one_owned_belongs_to_no_model() -> None:
    raw = _segment(1, "Corp", mapping={"override": False, "value": 3})
    mapping = _edge(segments=[raw]).segments[0].mapping
    copied = copy.deepcopy(mapping)
    assert copied.stored == mapping.stored
    assert (mapping.is_local, copied.is_local) == (False, True)


def test_by_flag() -> None:
    e = _edge(
        segments=[
            _segment(1, "Corp", mapping={"override": False, "value": 3}),
            _segment(2, "Guest", mapping={"override": True, "value": 5}),
        ]
    )
    corp, guest = e.segments
    assert corp.mapping.stored == Flagged(override=False, value=3)
    assert corp.mapping.is_local is False
    assert corp.mapping.local is MISSING
    assert guest.mapping.is_local is True


def test_the_group_handle_is_edge_only() -> None:
    p = Mod[Profile].model_validate(mod_json())
    with pytest.raises(AttributeError, match=r"Profile"):
        _ = p.pair  # pyright: ignore[reportAttributeAccessIssue]
    assert isinstance(Mod.pair, OwnedGroup)


def test_a_group_checks_its_declaration() -> None:
    def declare(anchor: str = "x") -> type:
        class Group(Layered[L]):
            x: Annotated[
                Inheritable[bool], ByPresence(), MemberOf("g"), Default(False)
            ] = Field(default=...)
            y: Annotated[
                Inheritable[bool], ByPresence(), MemberOf("g"), Default(False)
            ] = Field(default=...)
            g: ClassVar[OwnedGroup] = OwnedGroup("g", anchor=anchor)

        return Group

    assert declare()

    with pytest.raises(TypeError, match=r"anchor.*nope"):
        declare(anchor="nope")

    with pytest.raises(TypeError, match=r"MemberOf.*h"):

        class Stray(Layered[L]):  # pyright: ignore[reportUnusedClass]
            x: Annotated[
                Inheritable[bool], ByPresence(), MemberOf("h"), Default(False)
            ] = Field(default=...)

    with pytest.raises(TypeError, match=r"Plain\.x.*Inheritable"):

        class Plain(Layered[L]):  # pyright: ignore[reportUnusedClass]
            x: Annotated[bool, MemberOf("g")] = True
            y: Annotated[
                Inheritable[bool], ByPresence(), MemberOf("g"), Default(False)
            ] = Field(default=...)
            g: ClassVar[OwnedGroup] = OwnedGroup("g", anchor="x")


@pytest.mark.parametrize("how", ["model_copy", "copy", "update"])
def test_a_shallow_copy_has_its_own_owned_values(how: str) -> None:
    e = _edge(settings={"a": 2})
    if how == "model_copy":
        copied = e.model_copy()
    elif how == "copy":
        copied = copy.copy(e)
    else:
        copied = e.model_copy(update={"segments": []})

    assert copied.level is not e.level
    assert (
        copied.settings.stored is e.settings.stored
    )  # shallow: one value, two holders
    copied.enabled.stored = False
    assert e.enabled.stored is MISSING


def test_model_construct_fills_the_owned_values() -> None:
    built = Mod[Edge].model_construct(level=Owned(3))
    assert built.level.is_local
    assert built.enabled.stored is MISSING


def test_model_construct_gives_an_owned_the_encoding_of_its_field() -> None:
    built = Seg[Edge].model_construct(mapping=Owned(Flagged(override=False)))
    assert built.mapping.is_local is False


def test_the_config_level_reaches_inside_owned() -> None:
    e = _edge(settings={"a": 2}).for_edge()
    assert e.settings.stored.config_context is ConfigContext.EDGE  # pyright: ignore[reportOptionalMemberAccess, reportUnknownMemberType, reportAttributeAccessIssue]


def test_an_owned_is_not_a_condition() -> None:
    owned = Owned(True)
    with pytest.raises(TypeError, match=r"\.local.*\.stored.*\.is_local") as caught:
        bool(owned)
    assert "effective_view(edge, profile)" in str(caught.value)
    assert ".value" in str(caught.value)
    with pytest.raises(TypeError):  # noqa: PT012  # the test is that an if statement on an Owned is refused
        if owned:
            pass


def test_an_owned_equals_only_an_owned() -> None:
    assert (Owned(True) == True) is False  # noqa: E712 (the == is what this checks)
    assert Owned(True) == Owned(True)
