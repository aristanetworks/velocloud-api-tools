"""Every reader of a field sees its inner type, markers and value through its kind."""

from collections.abc import Callable
from typing import Annotated, Any, cast

import pytest
from layered_models import Flagged, Mod, Rule, Seg, Settings, mod_json
from pydantic import (
    AfterValidator,
    BeforeValidator,
    Field,
    PlainValidator,
    ValidationError,
    WrapValidator,
    field_validator,
)
from pydantic.fields import FieldInfo
from pyvelo.core import (
    Additive,
    ByPresence,
    Default,
    Edge,
    Inheritable,
    KeyField,
    Layered,
    Path,
    Profile,
    Resolvable,
    Secret,
    Unconverted,
    VcoModel,
    field_models,
    kind_default,
)
from pyvelo.core.field_kind import L
from pyvelo.core.fields import (
    get_key_field,
    get_resolvable,
    is_secret,
)
from pyvelo.core.identity import SegmentIdentity
from pyvelo.core.secrets import hide_secrets


def _edge(**keys: object) -> Mod[Edge]:
    return Mod[Edge].model_validate(mod_json(**keys))


def test_field_models_sees_through_kinds() -> None:
    assert field_models(Mod[Edge].model_fields["settings"]) == (Settings,)
    assert field_models(Mod[Profile].model_fields["settings"]) == (Settings,)
    assert field_models(Seg[Edge].model_fields["mapping"]) == (Flagged,)
    assert field_models(Seg[Edge].model_fields["rules"]) == (Rule,)
    assert field_models(Mod[Edge].model_fields["segments"]) == (Seg[Edge],)
    assert field_models(Mod[Edge].model_fields["enabled"]) == ()
    assert field_models(Seg[Edge].model_fields["legacy"]) == ()


class _Address(VcoModel):
    address_id: Annotated[int, Resolvable(SegmentIdentity, lambda i: i.segment_id)] = 0
    note: str = ""


class _Named(VcoModel):
    name: str
    segment_id: Annotated[int, Resolvable(SegmentIdentity, lambda i: i.segment_id)] = 0


class _Inside(Layered[L]):
    """A ``Resolvable`` and a ``KeyField`` written inside the kinds."""

    target: Annotated[
        Inheritable[
            Annotated[int, Resolvable(SegmentIdentity, lambda i: i.segment_id)]
        ],
        ByPresence(),
        Default(0),
    ] = Field(default=...)
    address: Annotated[
        Inheritable[_Address], ByPresence(), Default(factory=_Address)
    ] = Field(default=...)
    named: Additive[Annotated[list[_Named], KeyField("name")]] = kind_default(
        factory=list
    )


def test_a_resolvable_inside_a_kind_is_found() -> None:
    for model_type in (_Inside[Edge], _Inside[Profile]):
        target = get_resolvable(model_type.model_fields["target"])
        assert target is not None
        assert target.identity_type is SegmentIdentity
        assert target.attribute == "segment_id"
        assert get_resolvable(model_type.model_fields["address"]) is None
        (found,) = field_models(model_type.model_fields["address"])
        assert get_resolvable(found.model_fields["address_id"]) is not None


class _Marked(Layered[L]):
    """A marker inside the type argument of a kind, one field for each getter."""

    keyed: Unconverted[Annotated[list[Rule], KeyField("name")]] = kind_default(
        factory=list
    )
    secret: Unconverted[Annotated[str, Secret()]] = kind_default("")
    bare: Unconverted[list[Rule]] = kind_default(factory=list)


@pytest.mark.parametrize(
    ("name", "found"),
    [
        ("keyed", get_key_field),
        ("secret", is_secret),
    ],
)
def test_every_getter_of_a_marker_finds_one_inside_a_kind(
    name: str, found: Callable[[FieldInfo], object]
) -> None:
    for model_type in (_Marked[Edge], _Marked[Profile]):
        assert found(model_type.model_fields[name])
        # And only for the field that has it.
        others = [other for other in model_type.model_fields if other != name]
        assert not any(found(model_type.model_fields[other]) for other in others)


def test_a_secret_inside_a_kind_is_hidden() -> None:
    data = _Marked[Edge].model_validate({"secret": "hunter2"})
    shown = hide_secrets(
        _Marked[Edge], Path(()), data.model_dump(mode="json", by_alias=True)
    )
    assert cast("dict[str, object]", shown)["secret"] == "***"


def test_a_key_field_inside_a_kind_is_found() -> None:
    named = _Inside[Edge].model_fields["named"]
    key_field = get_key_field(named)
    assert key_field is not None
    assert key_field.key_paths == ("name",)


def _not_negative(value: int) -> int:
    if value < 0:
        raise ValueError("level must not be negative")
    return value


class _Guarded(Layered[L]):
    level: Annotated[Inheritable[int], ByPresence(), Default(0)] = Field(default=...)

    @field_validator("level", mode="before")
    @classmethod
    def _not_negative(cls, value: object) -> object:
        if isinstance(value, int) and value < 0:
            raise ValueError("level must not be negative")
        return value


@pytest.mark.parametrize("mode", ["after", "wrap", "plain"])
def test_a_validator_that_would_see_an_owned_is_refused_at_class_creation(
    mode: str,
) -> None:
    def check(value: object) -> object:
        return value

    def check_wrapping(value: object, _handler: object) -> object:
        return value

    function = check_wrapping if mode == "wrap" else check

    with pytest.raises(TypeError, match=rf"Refused\.level.*{mode} field validator"):

        class Refused(Layered[L]):  # pyright: ignore[reportUnusedClass]
            level: Annotated[Inheritable[int], ByPresence(), Default(0)] = Field(
                default=...
            )
            _check = field_validator("level", mode=mode)(function)  # pyright: ignore[reportArgumentType, reportCallIssue, reportUnknownVariableType, reportUnannotatedClassAttribute]

    # The fix it names, and a before validator, are accepted.
    assert _Guarded[Edge].model_validate({"level": 1}).level.stored == 1


@pytest.mark.parametrize("marker", [AfterValidator, WrapValidator, PlainValidator])
def test_a_validator_marker_outside_the_kind_is_refused_at_class_creation(
    marker: type[Any],
) -> None:
    def check(value: object) -> object:
        return value

    def check_wrapping(value: object, _handler: object) -> object:
        return value

    function = check_wrapping if marker is WrapValidator else check
    name = marker.__name__

    with pytest.raises(TypeError, match=rf"Refused\.level.*{name}.*inside the kind"):

        class Refused(Layered[L]):  # pyright: ignore[reportUnusedClass]
            level: Annotated[
                Inheritable[int],
                ByPresence(),
                Default(0),
                marker(function),  # pyright: ignore[reportArgumentType]
            ] = Field(default=...)

    # A before validator is allowed there, and runs on the raw value on every layer.
    class Allowed(Layered[L]):
        level: Annotated[
            Inheritable[int], ByPresence(), Default(0), BeforeValidator(int)
        ] = Field(default=...)

    assert Allowed[Edge].model_validate({"level": "3"}).level.stored == 3
    assert Allowed[Profile].model_validate({"level": "3"}).level == 3


class _AfterInside(Layered[L]):
    level: Annotated[
        Inheritable[Annotated[int, AfterValidator(_not_negative)]],
        ByPresence(),
        Default(0),
    ] = Field(default=...)


def test_an_after_validator_inside_the_kind_refuses_the_same_value_on_every_path() -> (
    None
):
    with pytest.raises(ValidationError, match="must not be negative"):
        _AfterInside[Edge].model_validate({"level": -1})
    with pytest.raises(ValidationError, match="must not be negative"):
        _AfterInside[Profile].model_validate({"level": -1})
    edge = _AfterInside[Edge].model_validate({"level": 1})
    profile = _AfterInside[Profile].model_validate({"level": 1})
    assert edge.level.stored == 1
    assert profile.level == 1


def test_a_shallow_copy_that_is_validated_leaves_the_original_its_owned_values() -> (
    None
):
    edge = _edge(enabled=True)
    clone = edge.model_copy()
    _ = Mod[Edge].model_validate(clone)
    assert clone.enabled is not edge.enabled
    edge.enabled.stored = False
    assert (edge.enabled.stored, clone.enabled.stored) == (False, True)
