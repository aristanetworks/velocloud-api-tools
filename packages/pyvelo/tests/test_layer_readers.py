"""Every reader of a field goes through ``field_kind``.

A carrier field behaves as a plain field of its inner type.

The save computation, the merge engine, the change list and the walkers read
the type and the markers of a field. On a ``Layered`` model that is the
carrier, not the type, so each reads it through ``field_kind``; and they read
the value of a field through ``unwrap``, which sees the value an ``Owned`` stores.
"""

import random
import uuid
from collections.abc import Callable
from typing import Annotated, Any

import pytest
from layered_models import Flagged, Mod, Rule, Seg, Settings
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
from pyvelo.client.operations.edge import (
    GetEdgeConfigurationStackResultModel,
    stack_with_levels,
)
from pyvelo.config.resolver import ResolverRegistry
from pyvelo.core import (
    Additive,
    ConfigContext,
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
from pyvelo.core.fields import (
    WireOmit,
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
)
from pyvelo.core.identity import SegmentIdentity
from pyvelo.core.layers import L, unwrap
from pyvelo.engine.annotations import Layering, Presence
from pyvelo.testing import make_module_json

from ._type_support import SegmentResolverFactory

_PRESENT = Layering("inheritable", Presence(null_inherits=True))

PROFILE_LEVEL = ConfigContext.PROFILE
EDGE_LEVEL = ConfigContext.EDGE


# ---------------------------------------------------------------------------
# unwrap
# ---------------------------------------------------------------------------


def test_unwrap_gives_what_an_owned_stores_and_anything_else_as_it_is() -> None:
    settings = Settings(a=3)
    assert unwrap(Owned(settings)) is settings
    assert unwrap(Owned(0)) == 0
    assert unwrap(Owned(None)) is None
    assert unwrap(Owned(MISSING)) is MISSING
    assert unwrap(settings) is settings
    assert unwrap(None) is None
    assert unwrap([1]) == [1]


# ---------------------------------------------------------------------------
# The identity of the save computation, on generated documents
# ---------------------------------------------------------------------------

_JUNK = [None, True, False, 0, 1, -3, 2.5, "", "x", "0"]
_BOOLS = [True, False, 1, 0, "true", "false", "yes", "no"]
_INTS = [0, 3, -2, "4", 5.0]


def _junk(rng: random.Random, depth: int = 0) -> object:
    roll = rng.random()
    if depth > 1 or roll < 0.5:
        return rng.choice(_JUNK)
    if roll < 0.75:
        return [_junk(rng, depth + 1) for _ in range(rng.randint(0, 2))]
    return {
        f"k{rng.randint(0, 9)}": _junk(rng, depth + 1) for _ in range(rng.randint(0, 2))
    }


def _with_unknown_keys(rng: random.Random, node: object) -> None:
    """Add unknown keys at every object of a valid document.

    Add them below the unknown values too.
    """
    if isinstance(node, dict):
        for value in list(node.values()):  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
            _with_unknown_keys(rng, value)
        for _ in range(rng.randint(0, 2)):
            node[f"future{rng.randint(0, 99)}"] = _junk(rng)
    elif isinstance(node, list):
        for item in node:  # pyright: ignore[reportUnknownVariableType]
            _with_unknown_keys(rng, item)


# ---------------------------------------------------------------------------
# What a field holds, seen through its kind
# ---------------------------------------------------------------------------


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


def test_field_models_see_through_kinds() -> None:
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
        _PRESENT,
        Default(0),
    ] = Field(default=...)
    address: Annotated[Inheritable[_Address], _PRESENT, Default(factory=_Address)] = (
        Field(default=...)
    )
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
    contextual: Unconverted[Annotated[int, WireOmit.PROFILE]] = kind_default(0)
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


def test_a_typed_omission_inside_a_carrier_applies_to_stated_values() -> None:
    edge = _Marked[Edge].model_validate({"contextual": 3})
    profile = _Marked[Profile].model_validate({"contextual": 3})
    assert edge.model_dump(include={"contextual"}) == {"contextual": 3}
    assert profile.model_dump(include={"contextual"}) == {}


def test_a_key_field_inside_a_kind_is_found() -> None:
    named = _Inside[Edge].model_fields["named"]
    spec = get_key_spec(named)
    assert spec is not None
    assert spec.paths == ("name",)
    assert list_kind(named) == "keyed"


@pytest.fixture
async def registry(make_segment_resolver: SegmentResolverFactory) -> ResolverRegistry:
    resolver = await make_segment_resolver(
        [
            {
                "name": "Global Segment",
                "segment_id": 0,
                "object_id": 100,
                "segment_logical_id": uuid.UUID(int=1),
            },
            {
                "name": "PCI",
                "segment_id": 7,
                "object_id": 101,
                "segment_logical_id": uuid.UUID(int=2),
            },
        ]
    )
    found = ResolverRegistry()
    found.register(resolver)
    return found


def _not_negative(value: int) -> int:
    if value < 0:
        raise ValueError("level must not be negative")
    return value


class _Guarded(Layered[L]):
    level: Annotated[Inheritable[int], _PRESENT, Default(0)] = Field(default=...)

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
            level: Annotated[Inheritable[int], _PRESENT, Default(0)] = Field(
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
                _PRESENT,
                Default(0),
                marker(function),  # pyright: ignore[reportArgumentType]
            ] = Field(default=...)

    # A before validator is allowed there, and runs on the raw value on every layer.
    class Allowed(Layered[L]):
        level: Annotated[
            Inheritable[int], _PRESENT, Default(0), BeforeValidator(int)
        ] = Field(default=...)

    assert Allowed[Edge].model_validate({"level": "3"}).level.stored == 3
    assert Allowed[Profile].model_validate({"level": "3"}).level == 3


class _AfterInside(Layered[L]):
    level: Annotated[
        Inheritable[Annotated[int, AfterValidator(_not_negative)]],
        _PRESENT,
        Default(0),
    ] = Field(default=...)


def test_an_after_validator_inside_the_kind_refuses_the_same_value_on_every_path() -> (
    None
):
    with pytest.raises(ValidationError, match="must not be negative"):
        _AfterInside[Edge].model_validate({"level": -1})
    with pytest.raises(ValidationError, match="must not be negative"):
        _AfterInside[Profile].model_validate({"level": -1})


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


class _LevelInner(VcoModel):
    edge_note: Annotated[str, WireOmit.PROFILE] = ""
    profile_note: Annotated[str, WireOmit.EDGE] = ""


class _LevelOuter(VcoModel):
    inner: _LevelInner = Field(default_factory=_LevelInner)
    inners: list[_LevelInner] = Field(default_factory=list)


def test_a_nested_field_of_the_other_layer_is_left_out_of_a_layer_dump() -> None:
    raw = {
        "inner": {"edgeNote": "e", "profileNote": "p"},
        "inners": [{"edgeNote": "e", "profileNote": "p"}],
    }
    profile = _LevelOuter.model_validate(raw).for_profile()
    edge = _LevelOuter.model_validate(raw).for_edge()
    assert profile.model_dump(by_alias=True) == {
        "inner": {"profileNote": "p"},
        "inners": [{"profileNote": "p"}],
    }
    assert edge.model_dump(by_alias=True) == {
        "inner": {"edgeNote": "e"},
        "inners": [{"edgeNote": "e"}],
    }
