"""Every reader of a field sees its inner type, markers and value through its kind."""

import uuid
from collections.abc import Callable
from typing import Annotated, Any, cast

import pytest
from layered_models import Flagged, Mod, Rule, Seg, Settings, mod_json
from pydantic import (
    MISSING,
    AfterValidator,
    BeforeValidator,
    Field,
    PlainValidator,
    ValidationError,
    WrapValidator,
    field_validator,
)
from pydantic.fields import FieldInfo
from pyvelo.client.groups.edge import (
    GetEdgeConfigurationStackResultModel,
    stack_with_levels,
)
from pyvelo.core import (
    Additive,
    ByPresence,
    ConfigContext,
    ContextDefault,
    Default,
    Edge,
    EdgeLocal,
    FixedList,
    HubRole,
    Inheritable,
    KeyField,
    Layered,
    NameOf,
    Normalizer,
    Owned,
    OwnsRef,
    Path,
    Positional,
    Profile,
    Provides,
    RefersTo,
    RefOnly,
    Resolvable,
    Secret,
    ServerOwned,
    Unconverted,
    VcoModel,
    field_models,
    kind_default,
    list_kind,
)
from pyvelo.core.base import walk_fields
from pyvelo.core.field_kind import L
from pyvelo.core.fields import (
    get_context_defaults,
    get_fixed_list,
    get_hub_role,
    get_key_spec,
    get_name_of,
    get_normalizer,
    get_owns_ref,
    get_provides,
    get_ref_only,
    get_refers_to,
    get_resolvable,
    is_edge_local,
    is_positional,
    is_secret,
    is_server_owned,
    ref_only_defaults,
)
from pyvelo.core.identity import SegmentIdentity
from pyvelo.core.layers import unwrap
from pyvelo.core.secrets import hide_secrets
from pyvelo.testing import make_module_json

PROFILE_LEVEL = ConfigContext.PROFILE
EDGE_LEVEL = ConfigContext.EDGE


def _edge(**keys: object) -> Mod[Edge]:
    return Mod[Edge].model_validate(mod_json(**keys))


def test_unwrap_gives_what_an_owned_stores_and_anything_else_as_it_is() -> None:
    settings = Settings(a=3)
    assert unwrap(Owned(settings)) is settings
    assert unwrap(Owned(0)) == 0
    assert unwrap(Owned(None)) is None
    assert unwrap(Owned(MISSING)) is MISSING
    assert unwrap(settings) is settings
    assert unwrap(None) is None
    assert unwrap([1]) == [1]


def test_list_kind_and_key_spec_see_through_additive() -> None:
    rules = Seg[Edge].model_fields["rules"]
    assert list_kind(rules) == "keyed"
    spec = get_key_spec(rules)
    assert spec is not None
    assert spec.paths == ("name",)
    assert spec.alt == "rule_logical_id"
    assert list_kind(Seg[Profile].model_fields["rules"]) == "keyed"
    assert list_kind(Mod[Edge].model_fields["segments"]) == "keyed"
    # Inheritable and Unconverted fields of other shapes are no lists.
    assert list_kind(Mod[Edge].model_fields["settings"]) is None
    assert list_kind(Mod[Edge].model_fields["legacy"]) == "value"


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
    name: Annotated[str, NameOf(SegmentIdentity)]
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

    normalized: Unconverted[Annotated[str, Normalizer(str.lower)]] = kind_default("")
    contextual: Unconverted[Annotated[int, ContextDefault(edge=1, profile=2)]] = (
        kind_default(0)
    )
    fixed: Unconverted[
        Annotated[list[Rule], KeyField("name"), FixedList(editable=("action",))]
    ] = kind_default(factory=list)
    local: Unconverted[Annotated[int, EdgeLocal]] = kind_default(0)
    positional: Unconverted[Annotated[list[Rule], Positional()]] = kind_default(
        factory=list
    )
    named: Unconverted[Annotated[str, NameOf(SegmentIdentity)]] = kind_default("")
    owned_by_the_vco: Unconverted[Annotated[str, ServerOwned()]] = kind_default("")
    secret: Unconverted[Annotated[str, Secret()]] = kind_default("")
    owns: Unconverted[
        Annotated[
            uuid.UUID | None,
            OwnsRef(
                "marked:owner",
                SegmentIdentity,
                by=lambda i: i.logical_id,
                row="logicalId",
            ),
        ]
    ] = kind_default(None)
    ref_only: Unconverted[
        Annotated[
            uuid.UUID | None | MISSING,
            RefOnly(default="marked:ref"),
            Resolvable(SegmentIdentity, lambda i: i.logical_id),
        ]
    ] = kind_default(factory=lambda: MISSING)
    provides: Unconverted[
        Annotated[list[Rule], KeyField("name"), Provides("rule", key="name")]
    ] = kind_default(factory=list)
    refers: Unconverted[Annotated[int, RefersTo("rule")]] = kind_default(0)
    hubs: Unconverted[Annotated[list[Rule], HubRole("hub")]] = kind_default(
        factory=list
    )


@pytest.mark.parametrize(
    ("name", "found"),
    [
        ("normalized", get_normalizer),
        ("contextual", get_context_defaults),
        ("fixed", get_fixed_list),
        ("local", is_edge_local),
        ("positional", is_positional),
        ("named", get_name_of),
        ("owned_by_the_vco", is_server_owned),
        ("secret", is_secret),
        ("owns", get_owns_ref),
        ("ref_only", get_ref_only),
        ("provides", get_provides),
        ("refers", get_refers_to),
        ("hubs", get_hub_role),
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


def test_markers_inside_a_kind_act_as_they_do_outside() -> None:
    fields = _Marked[Edge].model_fields
    assert ref_only_defaults(_Marked[Edge]) == {"ref_only": "marked:ref"}
    assert fields["ref_only"].exclude  # a dump leaves it out
    assert get_key_spec(fields["fixed"]) is not None
    assert list_kind(fields["fixed"]) == "keyed"
    assert list_kind(fields["positional"]) == "positional"
    assert list_kind(fields["hubs"]) == "undeclared"
    data = _Marked[Edge].model_validate({"secret": "hunter2", "named": "x"})
    shown = hide_secrets(
        _Marked[Edge], Path(()), data.model_dump(mode="json", by_alias=True)
    )
    assert cast("dict[str, object]", shown)["secret"] == "***"


def test_a_key_field_inside_a_kind_is_found() -> None:
    named = _Inside[Edge].model_fields["named"]
    spec = get_key_spec(named)
    assert spec is not None
    assert spec.paths == ("name",)
    assert list_kind(named) == "keyed"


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


def test_the_context_view_sees_the_kind_of_a_field() -> None:
    # A field of one layer is absent at the other level, whatever the layer.
    for model_type in (Mod[Edge], Mod[Profile]):
        at_edge = model_type.context(EDGE_LEVEL)
        at_profile = model_type.context(PROFILE_LEVEL)
        assert at_edge.edge_note.is_present
        assert not at_profile.edge_note.is_present
        assert at_profile.profile_note.is_present
        assert not at_edge.profile_note.is_present
        assert at_edge.settings.is_present
        assert at_profile.settings.field_info is model_type.model_fields["settings"]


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


class _Hub(VcoModel):
    hub_id: Annotated[int, RefersTo("hub", none=(-1,))] = -1


class _Walked(Layered[L]):
    direct: Annotated[Inheritable[_Hub], ByPresence(), Default(factory=_Hub)] = Field(
        default=...
    )
    scalar: Annotated[
        Inheritable[int], RefersTo("hub", none=(-1,)), ByPresence(), Default(-1)
    ] = Field(default=...)
    owner: Annotated[
        Inheritable[uuid.UUID | None],
        OwnsRef(
            "walked:owner", SegmentIdentity, by=lambda i: i.logical_id, row="logicalId"
        ),
        ByPresence(),
        Default(None),
    ] = Field(default=...)


def test_walk_fields_goes_into_the_model_an_owned_stores() -> None:
    data = _Walked[Edge].model_validate({"direct": {"hubId": 4}})
    paths = [str(site.path) for site in walk_fields(data, holds=lambda _cls: True)]
    assert paths == ["direct", "direct.hub_id", "scalar", "owner"]


def test_a_shallow_copy_that_is_validated_leaves_the_original_its_owned_values() -> (
    None
):
    edge = _edge(enabled=True)
    clone = edge.model_copy()
    _ = Mod[Edge].model_validate(clone)
    assert clone.enabled is not edge.enabled
    edge.enabled.stored = False
    assert (edge.enabled.stored, clone.enabled.stored) == (False, True)


def test_every_module_of_an_edge_stack_has_its_config_level() -> None:
    def config(config_id: int, first: int) -> dict[str, object]:
        return {
            "id": config_id,
            "name": f"c{config_id}",
            "modules": [
                make_module_json(
                    "firewall",
                    {"segments": []},
                    module_id=first,
                    configuration_id=config_id,
                ),
                make_module_json(
                    "WAN",
                    {"links": []},
                    module_id=first + 1,
                    configuration_id=config_id,
                ),
            ],
        }

    read = GetEdgeConfigurationStackResultModel.model_validate(
        [config(10, 1), config(20, 3)]
    )
    edge, profile = stack_with_levels(read.root)
    assert edge.modules is not MISSING
    assert profile.modules is not MISSING

    assert [(str(m.name), m.config_context) for m in edge.modules] == [
        ("firewall", ConfigContext.EDGE),
        ("WAN", ConfigContext.EDGE),
    ]
    assert [(str(m.name), m.config_context) for m in profile.modules] == [
        ("firewall", ConfigContext.PROFILE),
        ("WAN", ConfigContext.PROFILE),
    ]
