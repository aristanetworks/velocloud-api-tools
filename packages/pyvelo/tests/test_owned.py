"""Tests for ``Owned``: the encodings, the ownership intents and coupled groups.

And the binding of an edge layer to its profile.
"""

from typing import Annotated, ClassVar

import pytest
from layered_models import Mod, Settings, mod_json
from pydantic import Field, ValidationError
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
    VcoModel,
)
from pyvelo.core.layers import L, inner_adapter
from pyvelo.core.owned import (
    UnflaggedInUse,
    unflagged_in_use_at,
)

# Fields that hold their plain default in every dump and say nothing about ownership.
_PLAIN = {"legacy", "edge_note", "profile_note"}


def _segment(segment_id: int, name: str, **keys: object) -> dict[str, object]:
    return {"segment": {"segmentId": segment_id, "name": name}, **keys}


def _edge(**keys: object) -> Mod[Edge]:
    return Mod[Edge].model_validate(mod_json(**keys))


# ---------------------------------------------------------------------------
# ByPresence
# ---------------------------------------------------------------------------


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


def test_the_inner_adapter_validates_the_type_inside_the_kind() -> None:
    adapter = inner_adapter(Mod[Edge], "settings")
    assert inner_adapter(Mod[Edge], "settings") is adapter
    assert adapter.validate_python({"a": 3}) == Settings(a=3)
    with pytest.raises(ValidationError):
        adapter.validate_python({"a": "x"})


# ---------------------------------------------------------------------------
# ByFlag
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Coupled groups
# ---------------------------------------------------------------------------


_WHOLE_GROUP = '{"pairA": ..., "pairB": ...}'


def test_a_group_checks_its_declaration() -> None:
    class Bundle(VcoModel):
        x: bool
        y: bool

    def declare(anchor: str = "x", bundle: type[VcoModel] = Bundle) -> type:
        class Group(Layered[L]):
            x: Annotated[
                Inheritable[bool], ByPresence(), MemberOf("g"), Default(False)
            ] = Field(default=...)
            y: Annotated[
                Inheritable[bool], ByPresence(), MemberOf("g"), Default(False)
            ] = Field(default=...)
            g: ClassVar[OwnedGroup] = OwnedGroup("g", anchor=anchor, bundle=bundle)

        return Group

    assert declare()

    with pytest.raises(TypeError, match=r"anchor.*nope"):
        declare(anchor="nope")

    class Short(VcoModel):
        x: bool

    with pytest.raises(TypeError, match=r"bundle.*Short.*\by\b"):
        declare(bundle=Short)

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
            g: ClassVar[OwnedGroup] = OwnedGroup("g", anchor="x", bundle=Bundle)


# ---------------------------------------------------------------------------
# Binding
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Detached owners
# ---------------------------------------------------------------------------


def test_the_config_level_reaches_inside_owned() -> None:
    e = _edge(settings={"a": 2}).for_edge()
    assert e.settings.stored.config_context is ConfigContext.EDGE  # pyright: ignore[reportOptionalMemberAccess, reportUnknownMemberType, reportAttributeAccessIssue]


# ---------------------------------------------------------------------------
# localize clears the profile's server-assigned IDs
# ---------------------------------------------------------------------------


def test_an_owned_is_not_a_condition() -> None:
    owned = Owned(True)
    with pytest.raises(TypeError, match=r"\.local.*\.stored.*\.is_local"):
        bool(owned)
    with pytest.raises(TypeError):  # noqa: PT012  # the test is that an if statement on an Owned is refused
        if owned:
            pass


def test_an_owned_equals_only_an_owned() -> None:
    assert (Owned(True) == True) is False  # noqa: E712 (the == is what this checks)
    assert Owned(True) == Owned(True)


def test_unflagged_in_use_finds_each_present_object_with_its_flag_off() -> None:
    data = mod_json(
        segments=[
            _segment(0, "S", mapping={"override": False}),
            _segment(1, "T", mapping={"override": True}),
            _segment(2, "U"),
            _segment(3, "V", mapping={}),
            _segment(4, "W", mapping=None),
        ]
    )
    assert unflagged_in_use_at(Mod, data) == [
        UnflaggedInUse((("segments", "S"), ("mapping", None)), "override"),
        UnflaggedInUse((("segments", "V"), ("mapping", None)), "override"),
    ]


def test_unflagged_in_use_names_a_segment_with_no_name_by_its_id() -> None:
    data = mod_json(segments=[{"segment": {"segmentId": 7}, "mapping": {}}])
    assert unflagged_in_use_at(Mod, data) == [
        UnflaggedInUse((("segments", "7"), ("mapping", None)), "override")
    ]


def test_unflagged_in_use_leaves_other_encodings_and_a_missing_list_alone() -> None:
    assert unflagged_in_use_at(Mod, {}) == []
    data = mod_json(affinity={"override": False}, settings={"a": 2})
    assert unflagged_in_use_at(Mod, data) == []
