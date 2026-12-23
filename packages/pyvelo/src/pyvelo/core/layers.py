"""The carriers of the field kinds, display defaults, and ``LayeredBase``.

Here too are the coupled groups of ``Owned`` fields and the binding of an edge
layer to its profile layer. Models derive from ``model.Layered``, which is
``LayeredBase`` as a ``VcoModel``.

A configuration model has four faces, one per layer: ``Edge`` and ``Profile``
(what each stores, and the only ones a caller writes), ``Effective`` (what an
edge shows once its profile is applied; computed) and ``Composed`` (what the
server returns for an edge; read only). One declaration gives all four::

    class Data(Layered[L]):
        segments: Annotated[list[Seg[L]], KeyField("segment.name")]
        enabled: Annotated[Inheritable[bool], ByPresence(), Default(True)] = Field(
            default=...
        )

``Data[Edge]`` holds ``Owned[bool]`` in ``enabled``, ``Data[Profile]`` a
``bool``. The field *kind* (``Inheritable``, ``EdgeOnly``, ``ProfileOnly``,
``Additive``, ``Unconverted``, or none: structural) decides the type each layer
gives. At runtime ``Kind[T]`` is a *carrier*, generic over the layer and ``T``;
pydantic substitutes the layer when the model is parametrized and the
carrier's schema is the one for that layer. For the type checker ``Kind[T]``
is a descriptor whose ``__get__`` is overloaded on the layer, so an access a
layer does not allow is an error. ``field_kind`` is the one place that looks
inside a carrier.

Where a marker goes: those that describe the field as a whole (``Alias``,
``KeyField``, the encoding, ``Default``) are written in the field's own
``Annotated``, outside the kind. A validator that must see the raw value
before it becomes an ``Owned`` (``DefaultingScalar``, ``Lenient``) goes inside
the kind's type argument: ``Inheritable[Annotated[bool, DefaultingScalar(...)]]``.
"""

from __future__ import annotations

import copy
import functools
from dataclasses import dataclass
from types import UnionType
from typing import (
    TYPE_CHECKING,
    Annotated,
    Any,
    ClassVar,
    Final,
    Generic,
    NamedTuple,
    Never,
    Self,
    Union,  # pyright: ignore[reportDeprecated]  # the origin of ``T | MISSING``, below
    cast,
    final,
    get_args,
    get_origin,
    overload,
    override,
)

from pydantic import (
    MISSING,
    AfterValidator,
    BaseModel,
    BeforeValidator,
    Discriminator,
    Field,
    GetCoreSchemaHandler,
    ModelWrapValidatorHandler,
    PlainValidator,
    PrivateAttr,
    PydanticUserError,
    TypeAdapter,
    WrapValidator,
    model_validator,
)
from pydantic_core import CoreSchema, core_schema

from pyvelo.core.errors import GroupOwnershipError

from .base import (
    JsonObject,
    VcoModelBase,
    field_models,
    note_read_copy,
    same_state,
    wire_name,
)
from .field_kind import (
    ANY_SCHEMA,
    Carrier,
    Composed,
    Edge,
    Effective,
    Kind,
    L,
    Profile,
    T,
    carrier_layer,
    field_kind,
)
from .fields import ConfigContext, LevelMarker, get_key_spec, is_server_owned
from .narrowing import is_dict, is_list
from .owned import ByFlag, ByPresence, Encoding, MemberOf, Owned, unbound_error
from .owned import unwrap as unwrap  # noqa: PLC0414 (re-exported: it is defined beside Owned, which base imports)
from .patch import PatchError
from .path import Path
from .validation import validate_patched_value

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Mapping

    from pydantic.fields import FieldInfo

    from .resolved import Resolved


type Layer = type[Edge | Profile | Effective | Composed]

_LAYERS: tuple[type, ...] = (Edge, Profile, Effective, Composed)


def layer_for(level: ConfigContext) -> type[Edge | Profile]:
    """The stored layer a config level reads and writes."""
    return Edge if level is ConfigContext.EDGE else Profile


def _is_layer(value: object) -> bool:
    return any(value is layer for layer in _LAYERS)


# ---------------------------------------------------------------------------
# Kinds
# ---------------------------------------------------------------------------


_UNSET: object = object()


@final
class Default:
    """Annotated marker: the display default of an ``Inheritable`` field.

    ``Default(value)`` or ``Default(factory=callable)``. It is not the
    pydantic default of the field, which would apply on the edge layer too:
    on the profile layer (and the composed one) an absent key reads as the
    display default, and the field is then not in ``model_fields_set``; on the
    edge layer an absent key is an ``Owned`` with nothing stored.

    Usage: ``Annotated[Inheritable[bool], ByPresence(), Default(True)]``
    """

    __slots__ = ("_factory", "_value")
    _value: object
    _factory: Callable[[], object] | None

    def __init__(
        self, value: object = _UNSET, *, factory: Callable[[], object] | None = None
    ) -> None:
        """Raises ``TypeError`` unless exactly one of *value* and *factory* is given."""
        if (value is _UNSET) == (factory is None):
            raise TypeError(
                "Default takes a value or a factory, not both and not neither: "
                "Default(True) or Default(factory=list)"
            )
        self._value = value
        self._factory = factory

    def make(self) -> object:
        """A fresh display default.

        It is a deep copy of the value, or what the factory returns.
        """
        if self._factory is not None:
            return self._factory()
        return copy.deepcopy(self._value)

    def __get_pydantic_core_schema__(
        self, source: object, handler: GetCoreSchemaHandler
    ) -> CoreSchema:
        """The field's schema, with this default on the profile and composed layers.

        On the edge layer the schema is left as it is: an absent key there is an
        ``Owned`` with nothing stored.
        """
        schema = handler(source)
        layer = carrier_layer(source)
        if layer is Profile or layer is Composed:
            return core_schema.with_default_schema(schema, default_factory=self.make)
        return schema

    @override
    def __repr__(self) -> str:
        if self._factory is not None:
            return f"Default(factory={self._factory!r})"
        return f"Default({self._value!r})"


@final
@dataclass(frozen=True)
class Authority:
    """Annotated marker: the profile's value wins when *rule* holds.

    When *rule* holds, the profile's value replaces the effective value of an
    ``Inheritable`` field.

    ``rule`` is called with the profile layer's value of the field (what it
    stores, or the display default), and when it returns true the effective
    value is that value with the origin ``PROFILE``, whatever the edge holds.
    It is the VCO's own rule for a few fields: the effective ``firewall_enabled``
    is ``false`` whenever the profile's is. Only the effective view reads it.

    Usage: ``Annotated[Inheritable[bool], ByPresence(), Default(True),
    Authority(lambda profile_value: profile_value is False)]``
    """

    rule: Callable[[object], bool]


_NO_VALUE: Final = object()
"""What ``kind_default`` reads as "no value given"; ``MISSING`` is a value it takes."""


def kind_default(
    value: object = _NO_VALUE, *, factory: Callable[[], object] | None = None
) -> Any:
    """The default of a field of one of four kinds.

    The kinds are ``EdgeOnly``, ``ProfileOnly``, ``Additive`` and ``Unconverted``.

    ``kind_default("")`` or ``kind_default(factory=list)``: exactly one of the two; the
    value may be ``MISSING``. It is ``Field(default=value)`` or
    ``Field(default_factory=factory)`` typed ``Any``, because the checker takes a plain
    default for a value that is not the field's declared kind (``EdgeOnly[str] = ""`` is
    an error) and still treats the field as optional. An ``Inheritable`` field has no
    use for it: it is ``= Field(default=...)`` and its default is the ``Default``.
    """
    if (value is _NO_VALUE) == (factory is None):
        raise TypeError(
            "kind_default takes a value or a factory, not both and not neither: "
            'kind_default("") or kind_default(factory=list)'
        )
    if factory is not None:
        return Field(default_factory=factory)
    return Field(default=value)


# ---------------------------------------------------------------------------
# Carriers: what Kind[T] is at runtime
# ---------------------------------------------------------------------------


def _ignore_input(_value: object) -> object:
    return MISSING


def _missing_for_json(_value: object) -> None:
    return None


def _holds_missing() -> CoreSchema:
    """A schema that reads no input and holds ``MISSING``.

    The field is of the other layer.
    """
    return core_schema.no_info_plain_validator_function(
        _ignore_input,
        json_schema_input_schema=ANY_SCHEMA,
        serialization=core_schema.plain_serializer_function_ser_schema(
            _missing_for_json
        ),
    )


def _empty_owned() -> Owned[Any]:
    return Owned(MISSING)


class _InheritableCarrier(Carrier[L, T]):
    kind: ClassVar[Kind] = Kind.INHERITABLE

    @classmethod
    @override
    def _edge_schema(cls, inner: object, handler: GetCoreSchemaHandler) -> CoreSchema:
        value_schema = core_schema.nullable_schema(handler.generate_schema(inner))

        def to_owned(value: object, validate: Callable[[object], object]) -> Owned[Any]:
            if isinstance(value, Owned):
                # A copy of what the caller's Owned stores: a model is
                # validated as the same object, and the two must not share it.
                stored: object = value.stored  # pyright: ignore[reportUnknownMemberType, reportUnknownVariableType]
                if stored is MISSING:
                    return Owned(MISSING)
                held = validate(copy.deepcopy(stored))
                note_read_copy(held)
                return Owned(held)
            return Owned(validate(value))

        def stored_of(value: Owned[Any], dump: Callable[[object], object]) -> object:
            return None if value.stored is MISSING else dump(value.stored)

        owned_schema = core_schema.no_info_wrap_validator_function(
            to_owned,
            value_schema,
            serialization=core_schema.wrap_serializer_function_ser_schema(
                stored_of, schema=value_schema
            ),
        )
        return core_schema.with_default_schema(
            owned_schema, default_factory=_empty_owned
        )


class _EdgeOnlyCarrier(Carrier[L, T]):
    kind: ClassVar[Kind] = Kind.EDGE_ONLY

    @classmethod
    @override
    def _profile_schema(
        cls, inner: object, handler: GetCoreSchemaHandler
    ) -> CoreSchema:
        return _holds_missing()


class _ProfileOnlyCarrier(Carrier[L, T]):
    kind: ClassVar[Kind] = Kind.PROFILE_ONLY

    @classmethod
    @override
    def _edge_schema(cls, inner: object, handler: GetCoreSchemaHandler) -> CoreSchema:
        return _holds_missing()


class _AdditiveCarrier(Carrier[L, T]):
    kind: ClassVar[Kind] = Kind.ADDITIVE


class _UnconvertedCarrier(Carrier[L, T]):
    kind: ClassVar[Kind] = Kind.UNCONVERTED


_CARRIERS: Mapping[Kind, type[Carrier[Any, Any]]] = {
    Kind.INHERITABLE: _InheritableCarrier,
    Kind.EDGE_ONLY: _EdgeOnlyCarrier,
    Kind.PROFILE_ONLY: _ProfileOnlyCarrier,
    Kind.ADDITIVE: _AdditiveCarrier,
    Kind.UNCONVERTED: _UnconvertedCarrier,
}


def carrier(kind: Kind, inner: object) -> object:
    """``Kind[inner]`` at runtime: the carrier of *kind*.

    The carrier is over the shared layer variable and *inner*.
    """
    generic: Any = _CARRIERS[kind]
    return generic[L, inner]


if TYPE_CHECKING:

    class Inheritable[T]:
        """Field kind: the edge may override what the profile provides.

        ``Owned[T]`` on the edge layer, ``T`` on the profile and composed ones,
        ``Resolved[T]`` on the effective view. Declared with an encoding and a
        ``Default``, and ``= Field(default=...)``.
        """

        @overload
        def __get__(self, obj: None, owner: type) -> Self: ...
        @overload
        def __get__(
            self, obj: LayeredBase[Edge], owner: type | None = None
        ) -> Owned[T]: ...
        @overload
        def __get__(
            self, obj: LayeredBase[Profile], owner: type | None = None
        ) -> T: ...
        @overload
        def __get__(
            self, obj: LayeredBase[Effective], owner: type | None = None
        ) -> Resolved[T]: ...
        @overload
        def __get__(
            self, obj: LayeredBase[Composed], owner: type | None = None
        ) -> T: ...
        def __get__(self, obj: object, owner: type | None = None) -> object:
            """The field's value, typed per layer by the overloads above."""

        def __set__(self, obj: object, value: T | Owned[T]) -> None:
            """Assign the field a ``T``, or on the edge layer an ``Owned[T]``."""

    class Additive[T]:
        """Field kind: a list whose edge entries come ahead of the profile's.

        Give it as ``Additive[list[X]]``.

        ``list[X]`` on the stored and composed layers, ``list[Resolved[X]]`` on
        the effective view.
        """

        @overload
        def __get__(self, obj: None, owner: type) -> Self: ...
        @overload
        def __get__(self, obj: LayeredBase[Edge], owner: type | None = None) -> T: ...
        @overload
        def __get__(
            self, obj: LayeredBase[Profile], owner: type | None = None
        ) -> T: ...
        @overload
        def __get__[E](
            self: Additive[list[E]],
            obj: LayeredBase[Effective],
            owner: type | None = None,
        ) -> list[Resolved[E]]: ...
        @overload
        def __get__(
            self, obj: LayeredBase[Composed], owner: type | None = None
        ) -> T: ...
        def __get__(self, obj: object, owner: type | None = None) -> object:
            """The field's value, typed per layer by the overloads above."""

        def __set__(self, obj: object, value: T) -> None:
            """Assign the field a ``T``."""

    class Unconverted[T]:
        """Field kind: inheritance not declared yet.

        ``T`` on the stored and composed layers, exactly as the field is today;
        not available on the effective view.
        """

        @overload
        def __get__(self, obj: None, owner: type) -> Self: ...
        @overload
        def __get__(self, obj: LayeredBase[Edge], owner: type | None = None) -> T: ...
        @overload
        def __get__(
            self, obj: LayeredBase[Profile], owner: type | None = None
        ) -> T: ...
        @overload
        def __get__(
            self, obj: LayeredBase[Composed], owner: type | None = None
        ) -> T: ...
        def __get__(self, obj: object, owner: type | None = None) -> object:
            """The field's value, typed per layer by the overloads above."""

        def __set__(self, obj: object, value: T) -> None:
            """Assign the field a ``T``."""

    class EdgeOnly[T](LevelMarker):
        """Annotated marker: field absent at profile level.

        Subscripted, ``EdgeOnly[T]`` is the field kind of a ``Layered`` model:
        the field exists only in the edge layer (``T``), and the effective
        view gives it with its origin (``Resolved[T]``).
        """

        kind: ClassVar[Kind] = Kind.EDGE_ONLY

        @overload
        def __get__(self, obj: None, owner: type) -> Self: ...
        @overload
        def __get__(self, obj: LayeredBase[Edge], owner: type | None = None) -> T: ...
        @overload
        def __get__(
            self, obj: LayeredBase[Effective], owner: type | None = None
        ) -> Resolved[T]: ...
        @overload
        def __get__(
            self, obj: LayeredBase[Composed], owner: type | None = None
        ) -> T: ...
        def __get__(self, obj: object, owner: type | None = None) -> object:
            """The field's value, typed per layer by the overloads above."""

        def __set__(self, obj: object, value: T) -> None:
            """Assign the field a ``T``."""

    class ProfileOnly[T](LevelMarker):
        """Annotated marker: field absent at edge level.

        Subscripted, ``ProfileOnly[T]`` is the field kind of a ``Layered``
        model: the field exists only in the profile layer (``T``), and the
        effective view gives it with its origin (``Resolved[T]``).
        """

        kind: ClassVar[Kind] = Kind.PROFILE_ONLY

        @overload
        def __get__(self, obj: None, owner: type) -> Self: ...
        @overload
        def __get__(
            self, obj: LayeredBase[Profile], owner: type | None = None
        ) -> T: ...
        @overload
        def __get__(
            self, obj: LayeredBase[Effective], owner: type | None = None
        ) -> Resolved[T]: ...
        @overload
        def __get__(
            self, obj: LayeredBase[Composed], owner: type | None = None
        ) -> T: ...
        def __get__(self, obj: object, owner: type | None = None) -> object:
            """The field's value, typed per layer by the overloads above."""

        def __set__(self, obj: object, value: T) -> None:
            """Assign the field a ``T``."""

else:

    class Inheritable:
        """Field kind: the edge may override what the profile provides.

        ``Owned[T]`` on the edge layer, ``T`` on the profile and composed ones,
        ``Resolved[T]`` on the effective view. Declared with an encoding and a
        ``Default``, and ``= Field(default=...)``.
        """

        def __class_getitem__(cls, item: object) -> object:
            """``Inheritable[item]``: the ``Kind.INHERITABLE`` carrier of *item*."""
            return carrier(Kind.INHERITABLE, item)

    class Additive:
        """Field kind: a list whose edge entries come ahead of the profile's.

        Give it as ``Additive[list[X]]``.

        ``list[X]`` on the stored and composed layers, ``list[Resolved[X]]`` on
        the effective view.
        """

        def __class_getitem__(cls, item: object) -> object:
            """``Additive[item]``: the ``Kind.ADDITIVE`` carrier of *item*."""
            return carrier(Kind.ADDITIVE, item)

    class Unconverted:
        """Field kind: inheritance not declared yet.

        ``T`` on the stored and composed layers, exactly as the field is today;
        not available on the effective view.
        """

        def __class_getitem__(cls, item: object) -> object:
            """``Unconverted[item]``: the ``Kind.UNCONVERTED`` carrier of *item*."""
            return carrier(Kind.UNCONVERTED, item)

    class EdgeOnly(LevelMarker):
        """Annotated marker: field absent at profile level.

        Subscripted, ``EdgeOnly[T]`` is the field kind of a ``Layered`` model:
        the field exists only in the edge layer (``T``), and the effective
        view gives it with its origin (``Resolved[T]``).
        """

        kind: ClassVar[Kind] = Kind.EDGE_ONLY

        def __class_getitem__(cls, item: object) -> object:
            """``EdgeOnly[item]``: the ``Kind.EDGE_ONLY`` carrier of *item*."""
            return carrier(Kind.EDGE_ONLY, item)

    class ProfileOnly(LevelMarker):
        """Annotated marker: field absent at edge level.

        Subscripted, ``ProfileOnly[T]`` is the field kind of a ``Layered``
        model: the field exists only in the profile layer (``T``), and the
        effective view gives it with its origin (``Resolved[T]``).
        """

        kind: ClassVar[Kind] = Kind.PROFILE_ONLY

        def __class_getitem__(cls, item: object) -> object:
            """``ProfileOnly[item]``: the ``Kind.PROFILE_ONLY`` carrier of *item*."""
            return carrier(Kind.PROFILE_ONLY, item)


@dataclass(frozen=True, slots=True)
class FieldShape:
    """What a field is declared to hold, one level deep."""

    models: tuple[type[VcoModelBase], ...]
    """The classes of a model it holds as it is."""
    items: tuple[type[VcoModelBase], ...]
    """The classes of the items of a list it holds."""
    entries: tuple[type[VcoModelBase], ...]
    """The classes of the values of a map it holds."""
    is_list: bool
    """Whether it can hold a list, of models or of anything else."""


_UNION_ORIGINS: Final = (Union, UnionType)  # pyright: ignore[reportDeprecated]  # still an origin
"""The origins of a union.

Before Python 3.14 ``X | Y`` and ``typing.Union`` are two, and ``T | MISSING``
is the second, since ``MISSING`` is a value and not a class.
"""


def _alternatives(annotation: object) -> list[object]:
    """The types *annotation* allows: the members of a union, else itself.

    Each is without its ``Annotated`` wrapper.
    """
    while get_origin(annotation) is Annotated:
        annotation = get_args(annotation)[0]
    if get_origin(annotation) in _UNION_ORIGINS:
        return [
            inner for member in get_args(annotation) for inner in _alternatives(member)
        ]
    return [annotation]


def _model_classes(annotation: object) -> list[type[VcoModelBase]]:
    """The model classes among the types *annotation* allows."""
    return [
        member
        for member in _alternatives(annotation)
        if isinstance(member, type) and issubclass(member, VcoModelBase)
    ]


@functools.cache
def field_shape(field_info: FieldInfo) -> FieldShape:
    """What *field_info* is declared to hold.

    The one reading of it for the walks that go by the declared type (the
    names a value is shown by, and its secrets). A model is looked for in the
    field itself, in the items of a list and in the values of a map, and no
    deeper: the keys of a map of lists are data, and nothing below them is
    known. A tuple of any length (``tuple[X, ...]``) is a list here: its JSON
    is one. A tuple of fixed length is not read.
    """
    models: list[type[VcoModelBase]] = []
    items: list[type[VcoModelBase]] = []
    entries: list[type[VcoModelBase]] = []
    holds_list = False
    for member in _alternatives(field_kind(field_info).inner_type):
        origin, args = get_origin(member), get_args(member)
        any_length = origin is tuple and args[1:] == (Ellipsis,)
        if member is list or origin is list or any_length:
            holds_list = True
            items += _model_classes(args[0]) if args else []
        elif origin is dict and len(args) == 2:  # noqa: PLR2004 (dict[K, V] has two type arguments)
            entries += _model_classes(args[1])
        else:
            models += _model_classes(member)
    return FieldShape(tuple(models), tuple(items), tuple(entries), holds_list)


def _default_of(field_info: FieldInfo) -> Default | None:
    return next(
        (m for m in field_kind(field_info).metadata if isinstance(m, Default)), None
    )


def display_default(field_info: FieldInfo) -> object:
    """A fresh display default of an ``Inheritable`` field.

    It is what the profile layer reads at an absent key.

    ``TypeError`` for a field that has none.
    """
    default = _default_of(field_info)
    if default is None:
        raise TypeError(
            f"{field_info!r} is not an Inheritable field: only that kind has a "
            "display default"
        )
    return default.make()


def _is_stored(model: VcoModelBase, name: str, default: Default) -> bool:
    return name in model.model_fields_set or not same_state(
        getattr(model, name), default.make()
    )


def profile_stores(model: LayeredBase[Profile], name: str) -> bool:
    """Whether the profile layer stores the ``Inheritable`` field *name* of *model*.

    It does when the field is in ``model_fields_set`` (read from data or
    assigned) or its value differs from the display default (changed in
    place). The profile dump writes exactly the fields that are stored, and
    the effective view takes a value from the profile only when it is.
    """
    default = _default_of(type(model).model_fields[name])
    if default is None:
        raise TypeError(
            f"{type(model).__name__}.{name} is not an Inheritable field: only that "
            "kind has a display default, which says whether a profile stores it"
        )
    return _is_stored(model, name, default)


_FIELD_VALIDATOR_MARKERS = {
    "before": BeforeValidator,
    "after": AfterValidator,
    "wrap": WrapValidator,
    "plain": PlainValidator,
}


@functools.cache
def inner_adapter(model_cls: type[VcoModelBase], name: str) -> TypeAdapter[object]:
    """A validator for the value of field *name* of *model_cls*.

    The value is validated as pydantic validates it on parse.

    It validates the type the field holds (``field_kind(...).inner_type``: the
    field's annotation for a plain field, the type inside its kind for a
    carrier) with every marker of the field, so value validators
    (``DefaultingScalar``) and constraints apply to the value itself, with the
    discriminator of a union, the class's ``@field_validator``s for the field
    (``"*"`` ones too) applied after the metadata in the order defined, as
    pydantic does, and the class's config (``use_enum_values`` and the
    rest). Model validators are not field validation and do not run here. When
    a model instance is the value, as the merge gives one, the class's
    ``after`` and ``wrap`` model validators do run on it.

    It reads a value and gives a value: on the edge layer the ``Owned`` around
    it is not made. Use it with the context ``{"patch": True}``, which stops a
    defaulting validator from turning a bad value into the default.
    ``merge_patch`` and ``Owned.set_local`` validate with it, so a patch and
    ``set_local`` take the same values.
    """
    field_info = model_cls.model_fields[name]
    found = field_kind(field_info)
    metadata: list[object] = list(found.metadata)
    if isinstance(field_info.discriminator, str):
        metadata.append(Discriminator(field_info.discriminator))
    elif field_info.discriminator is not None:
        metadata.append(field_info.discriminator)
    for decorator in model_cls.__pydantic_decorators__.field_validators.values():
        info = decorator.info
        if name in info.fields or "*" in info.fields:
            metadata.append(_FIELD_VALIDATOR_MARKERS[info.mode](decorator.func))
    annotation: object = (
        Annotated[found.inner_type, *metadata] if metadata else found.inner_type
    )
    try:
        return TypeAdapter[object](annotation, config=model_cls.model_config)  # pyright: ignore[reportArgumentType]
    except PydanticUserError as exc:
        # A model type has its own config, and TypeAdapter refuses another.
        if exc.code != "type-adapter-config-unused":
            raise
        return TypeAdapter[object](annotation)  # pyright: ignore[reportArgumentType]


class Binding:
    """The profile-layer model an edge-layer model inherits from, or ``None``.

    ``None`` when it has no counterpart.

    ``bind_layers`` sets one on each model it reaches. A deep copy keeps it
    and shares the profile: the copy inherits from the same profile.
    """

    __slots__: ClassVar[tuple[str, ...]] = ("parent",)
    parent: LayeredBase[Profile] | None

    def __init__(self, parent: LayeredBase[Profile] | None) -> None:
        """*parent* is the profile-layer model, or ``None`` when there is none."""
        self.parent = parent

    def __deepcopy__(self, memo: dict[int, Any]) -> Self:
        """The binding itself: a deep copy inherits from the same profile."""
        return self

    def __copy__(self) -> Self:
        """The binding itself, as a deep copy keeps it."""
        return self


def as_stored(value: object) -> object:
    """*value* as a stored one: a model has every field set, recursively.

    It has them set as a model read from its own JSON has.

    A display default is built from the model's defaults, so most of its
    fields are not *set*, and a dump that leaves out what was never set would
    write ``{}``. Once the edge stores the value, each of its fields is the
    edge's. A value that is not a model is returned as it is.
    """
    if isinstance(value, BaseModel):
        dumped = TypeAdapter(object).dump_python(value, mode="json", by_alias=True)
        return type(value).model_validate(dumped)
    return value


def _stored_default(value: object) -> object:
    """A copy of *value*, a display default, as the edge stores it once it is local."""
    return clear_server_owned(as_stored(copy.deepcopy(value)))


def clear_server_owned(value: object) -> object:
    """*value*, a copy the caller owns, with every ``ServerOwned`` field cleared.

    That is every such field of every model inside it.

    A field the VCO assigns (a rule's ``ruleLogicalId``) holds an ID that
    belongs to the profile's object, not to the copy the edge makes of it, so
    the copy carries none: the field becomes ``MISSING`` where its type
    accepts that, else its default. The type is the one the field's kind holds
    (``field_kind.field_kind``), not the carrier. Models, list items, dict values
    and what an ``Owned`` stores are walked; *value* is changed in place and
    returned.
    """
    if isinstance(value, BaseModel):
        cls = type(value)
        for name, info in cls.model_fields.items():
            if is_server_owned(info):
                if MISSING in get_args(field_kind(info).inner_type):
                    cleared: object = MISSING
                else:
                    cleared = info.get_default(call_default_factory=True)
                object.__setattr__(value, name, cleared)
                value.__pydantic_fields_set__.discard(name)
            else:
                _ = clear_server_owned(unwrap(getattr(value, name, None)))
    elif isinstance(value, list):
        for item in cast("list[object]", value):
            _ = clear_server_owned(item)
    elif isinstance(value, dict):
        for item in cast("dict[object, object]", value).values():
            _ = clear_server_owned(item)
    return value


def _key(owner: LayeredBase[Edge], field: str) -> str:

    return wire_name(type(owner), field)


def _null_is_inherit(owner: LayeredBase[Edge], field: str) -> PatchError:
    key = _key(owner, field)
    return PatchError(
        f"null is not a local value of {key}: a null at this key means the edge "
        f"inherits it, so nothing would be overridden; call .{field}.inherit() "
        f'or send {{"{key}": null}} to inherit, or give a value',
        Path((field,)),
        "null",
    )


def _validate_inner(owner: LayeredBase[Edge], field: str, value: object) -> object:
    """*value* validated as the inner type of *field* of *owner*.

    It is validated as ``merge_patch`` validates a patched value.

    ``validate_patched_value`` does it, so a refusal is the one a patch of the
    field gives: the same ``PatchError``, at the python name of the field.
    """
    cls = type(owner)
    return validate_patched_value(
        inner_adapter(cls, field),
        value,
        field_models(cls.model_fields[field]),
        Path((field,)),
    )


def _group_name(owner: LayeredBase[Edge], field: str) -> str | None:

    info = type(owner).model_fields[field]
    return next(
        (m.group for m in field_kind(info).metadata if isinstance(m, MemberOf)), None
    )


def group_of(owner: LayeredBase[Edge], field: str) -> OwnedGroup | None:
    """The coupled group that field *field* of *owner* is a member of, or ``None``."""
    return groups_of(type(owner)).get(_group_name(owner, field) or "")


def _refuse_member(
    owner: LayeredBase[Edge], field: str, group: OwnedGroup, intent: str
) -> None:
    cls = type(owner)
    handle = f"{group.attribute}"
    anchor_key = _key(owner, group.anchor)
    where = f"{cls.__name__}.{field}"
    if intent == "inherit":
        message = (
            f'{where} is a member of the group "{group.name}", whose members '
            "change ownership together: a group with some members inherited "
            "and others local is a state the VCO UI does not recognize. "
            f"Inherit the whole group with .{handle}.inherit(), or in a patch "
            f'send {{"{anchor_key}": null}}'
        )
    else:
        member_key = _key(owner, field)
        message = (
            f'{where} is a member of the group "{group.name}", which the edge '
            "inherits, and a group with some members inherited and others "
            "local is a state the VCO UI does not recognize, so "
        )
        if intent == "set_local":
            message += (
                "setting one member would leave the others behind. Make the "
                f"group local first, with .{handle}.set_local(bundle) or "
                f".{handle}.localize(), or in a patch send the member "
                f'alone, {{"{member_key}": <value>}}, which copies the '
                "group from the profile and then sets that member"
            )
        else:
            message += (
                "localizing one member would leave the others behind. "
                f"Localize the whole group with .{handle}.localize(), or in a "
                f'patch send the member alone, {{"{member_key}": <value>}}, '
                "which copies the group from the profile and then sets "
                "that member"
            )
    raise GroupOwnershipError(message, group=group.name, field=field)


def _refuse_null_member(
    owner: LayeredBase[Edge], field: str, group: OwnedGroup
) -> Never:
    where = f"{type(owner).__name__}.{field}"
    message = (
        f'{where} is a member of the group "{group.name}", and neither the profile '
        "nor the field's default gives it a value. A null cannot be the edge's own "
        "value, so this member cannot be copied in as local, and a group with some "
        "members inherited and others local is a state the VCO UI does not "
        "recognize. Nothing was changed. Give the profile a value first, with a "
        f'patch to the profile\'s module, {{"{_key(owner, field)}": <value>}}, and '
        "make the group local then"
    )
    if field == group.anchor:
        # The group is local when its anchor is, so no edge patch can give the
        # anchor a value while the group is inherited.
        message += (
            "; this member is the group's anchor, so a patch to the edge cannot "
            "give it a value while the group is inherited"
        )
    else:
        members = ", ".join(
            f'"{_key(owner, name)}": ...' for name in group.members(type(owner))
        )
        message += (
            "; or send one patch that gives every member of the group a value: "
            f"{{{members}}}"
        )
    raise GroupOwnershipError(message, group=group.name, field=field)


class OwnedGroup:
    """Declares a coupled group on a ``Layered`` class.

    The members of a group change ownership together.

    A class variable: ``stateful: ClassVar[OwnedGroup] = OwnedGroup("stateful",
    anchor="stateful_firewall_settings", bundle=StatefulLocal)``. Its members
    are the ``Inheritable`` fields marked ``MemberOf("stateful")``, ``anchor``
    among them: the group is local when the anchor is. *bundle* is a model
    with a required field for each member (and no other), what ``set_local``
    of the group takes.

    On an edge-layer instance the attribute is the group's handle
    (``GroupHandle``); on any other layer it does not exist, as the members
    are plain values there. The declaration is checked when the class is
    created.
    """

    def __init__(self, name: str, *, anchor: str, bundle: type[VcoModelBase]) -> None:
        """The group *name*, its *anchor* member and its *bundle* model."""
        self.name: str = name
        self.anchor: str = anchor
        self.bundle: type[VcoModelBase] = bundle
        self.attribute: str = name

    def __set_name__(self, owner: type, name: str) -> None:
        """Keep the class attribute's name, which the handle's messages use."""
        self.attribute = name

    @overload
    def __get__(self, obj: None, owner: type) -> Self: ...
    @overload
    def __get__(
        self, obj: LayeredBase[Edge], owner: type | None = None
    ) -> GroupHandle: ...
    def __get__(
        self, obj: LayeredBase[Any] | None, owner: type | None = None
    ) -> Self | GroupHandle:
        """The group's handle on an edge-layer model, the declaration on the class.

        On a model of any other layer it raises ``AttributeError``.
        """
        if obj is None:
            return self

        layer = type(obj).layer()
        if layer is not Edge:
            raise AttributeError(
                f"{type(obj).__name__} has no group handle {self.attribute!r}: "
                f"the {layer.__name__} layer has no coupled groups, its members "
                "are plain values; the handle is on the edge layer"
            )
        return self.handle(obj)

    def handle(self, owner: LayeredBase[Edge]) -> GroupHandle:
        """The handle of this group on the edge-layer model *owner*."""
        return GroupHandle(self, owner)

    def members(self, cls: type[LayeredBase[Any]]) -> tuple[str, ...]:
        """The python names of the members in *cls*, in declaration order."""
        return tuple(
            name
            for name, info in cls.model_fields.items()
            if any(
                isinstance(m, MemberOf) and m.group == self.name
                for m in field_kind(info).metadata
            )
        )


@functools.cache
def groups_of(cls: type) -> dict[str, OwnedGroup]:
    """The groups declared on *cls* and its bases, by name."""
    found: dict[str, OwnedGroup] = {}
    for klass in reversed(cls.__mro__):
        for value in vars(klass).values():
            if isinstance(value, OwnedGroup):
                found[value.name] = value
    return found


def check_groups(cls: type[LayeredBase[Any]]) -> None:
    """Check the groups of *cls*.

    ``TypeError`` for the first declaration that is wrong.
    """
    groups = groups_of(cls)
    members: dict[str, list[str]] = {name: [] for name in groups}
    for name, info in cls.model_fields.items():
        for marker in field_kind(info).metadata:
            if not isinstance(marker, MemberOf):
                continue
            if field_kind(info).kind is not Kind.INHERITABLE:
                raise TypeError(
                    f"{cls.__name__}.{name}: MemberOf marks an Inheritable field, "
                    "the only kind that is owned by the edge or inherited"
                )
            if marker.group not in groups:
                raise TypeError(
                    f"{cls.__name__}.{name}: MemberOf({marker.group!r}) names a "
                    "group the class does not declare; declare it with "
                    f"{marker.group}: ClassVar[OwnedGroup] = "
                    f'OwnedGroup("{marker.group}", anchor=..., bundle=...)'
                )
            members[marker.group].append(name)
    for group in groups.values():
        named = members[group.name]
        anchor = cls.model_fields.get(group.anchor)
        if anchor is None or group.anchor not in named:
            raise TypeError(
                f"{cls.__name__}: the anchor {group.anchor!r} of the group "
                f"{group.name!r} is not an Inheritable field marked "
                f"MemberOf({group.name!r}); the anchor is one of the members"
            )
        bundle_fields = set(group.bundle.model_fields)
        if bundle_fields != set(named):
            missing = sorted(set(named) - bundle_fields)
            extra = sorted(bundle_fields - set(named))
            raise TypeError(
                f"{cls.__name__}: the bundle {group.bundle.__name__} of the group "
                f"{group.name!r} has the fields of its members and no others"
                + (f"; it lacks {missing}" if missing else "")
                + (f"; it has {extra} too" if extra else "")
            )


class GroupHandle:
    """The coupled group *group* of one edge-layer model.

    It has ``is_local``, ``inherit``, ``set_local`` and ``localize`` for every member at
    once.
    """

    def __init__(self, group: OwnedGroup, owner: LayeredBase[Edge]) -> None:
        """The handle of *group* on the edge-layer model *owner*."""
        self._group: OwnedGroup = group
        self._owner: LayeredBase[Edge] = owner

    def _members(self) -> list[Owned[Any]]:
        names = self._group.members(type(self._owner))
        return [getattr(self._owner, name) for name in names]

    def _check(self, intent: str) -> None:
        self._owner.check_not_detached(f"{self._group.attribute}.{intent}()")

    @property
    def is_local(self) -> bool:
        """Whether the group is local: its anchor member is."""
        anchor: Owned[Any] = getattr(self._owner, self._group.anchor)
        return anchor.is_local

    def inherit(self) -> None:
        """Inherit every member: the edge stores none of them."""
        self._check("inherit")
        for owned in self._members():
            owned._inherit()  # pyright: ignore[reportPrivateUsage]  # the group handle does each member's intent

    def set_local(self, bundle: VcoModelBase) -> None:
        """Make every member local, each from the field of *bundle* that has its name.

        *bundle* is an instance of the group's bundle model.

        Every member is validated before any is changed.
        """
        self._check("set_local")
        if not isinstance(bundle, self._group.bundle):
            raise TypeError(
                f"{self._group.attribute}.set_local takes a "
                f"{self._group.bundle.__name__} with every member of the group, "
                f"not a {type(bundle).__name__}; "
                "a text-driven caller sends every member in a patch: "
                "{"
                + ", ".join(
                    f'"{_key(self._owner, name)}": ...'
                    for name in self._group.members(type(self._owner))
                )
                + "}"
            )
        members = self._group.members(type(self._owner))
        values = {
            name: getattr(self._owner, name)._local_value(getattr(bundle, name))
            for name in members
        }
        for name, value in values.items():
            getattr(self._owner, name).stored = value

    def localize(self, *, given: Collection[str] = ()) -> None:
        """Make every member local, copied from the profile.

        One that is local already is kept, and so is a ``presence_wins`` object the edge
        stores with its flag off (``Owned.localize``). A member the profile holds
        ``null`` for starts from the field's display default, as one the profile does
        not store does.

        The members are edited through their own ``Owned``
        (``fw.stateful_firewall_settings.local.udp_flow_timeout = 600``). It
        raises ``UnboundError`` when a member has to be copied from the profile
        and the object did not come from a loaded state, and
        ``GroupOwnershipError`` when a member gets ``null`` from the profile and
        from its default, as a ``null`` cannot be local; no member is changed
        then.

        *given* names the members (python names) the caller sets next: one of them
        that has no value is left inherited for the caller to set, not refused. A
        patch that gives every member a value passes them, so it makes such a group
        local on the edge alone. The anchor is refused all the same: left inherited,
        it would keep the group inherited, and then the patch could not set it.
        """
        self._check("localize")
        owned = self._members()
        values = [
            None if o.is_local else self._localize_value(o, given=given) for o in owned
        ]
        for member, value in zip(owned, values, strict=True):
            if value is not None:
                member._store_copy(value)  # pyright: ignore[reportPrivateUsage]  # the group handle does each member's intent

    def _localize_value(self, owned: Owned[Any], *, given: Collection[str]) -> object:
        """What ``localize`` stores for the member *owned*, which is not local.

        That is its ``_localize_source``, else the field's display default. When both
        are ``null`` it is ``None`` for a member in *given* that is not the anchor, and
        raises ``GroupOwnershipError`` for any other.
        """
        value = owned._localize_source()  # pyright: ignore[reportPrivateUsage]  # the group handle does each member's intent
        if value is not None:
            return value
        field = owned._field  # pyright: ignore[reportPrivateUsage]  # the group handle does each member's intent
        value = _stored_default(display_default(type(self._owner).model_fields[field]))
        if value is None and (field not in given or field == self._group.anchor):
            _refuse_null_member(self._owner, field, self._group)
        return value


def bind_layers(edge: LayeredBase[Edge], profile: LayeredBase[Profile] | None) -> None:
    """Link an edge-layer model to the profile-layer model it inherits from.

    The models below each are linked to theirs.

    ``Owned.localize`` and a group's ``localize`` copy from the profile, which
    they find through this. The roots are bound to each other. Below them, a
    ``Layered`` field is bound to the profile's field of that name, and the
    items of a keyed list of ``Layered`` models to the profile's item with the
    same alt key (the stable ID of a segment, ``segment.segment_id``), or the
    same key where the list has no alt key. A model with no counterpart is
    bound to no profile, and ``localize`` gives it the display default. A list
    without a ``KeyField`` is not bound. An item added to a keyed list after
    binding is bound by ``bind_new_item`` (``get_or_create_segment(owner=)``,
    which a module's ``segment()`` calls, does so for the placeholder it adds);
    one added any other way is not bound until this runs again.

    *profile* is ``None`` for an edge with no profile: every model is bound to
    nothing.
    """
    if type(edge).layer() is not Edge:
        raise TypeError(
            "bind_layers links an edge layer, Data[Edge], to its profile layer, "
            f"Data[Profile]; got {type(edge).__name__}"
        )
    edge._binding = Binding(profile)  # pyright: ignore[reportPrivateUsage]  # the binding is set and read here for Layered
    for name, info in type(edge).model_fields.items():
        if field_kind(info).kind is not Kind.STRUCTURAL:
            continue
        value: object = getattr(edge, name)
        other: object = getattr(profile, name, None) if profile is not None else None
        if isinstance(value, LayeredBase):
            bind_layers(
                cast("LayeredBase[Edge]", value),
                next(iter(_profile_models(other)), None),
            )
        elif isinstance(value, list):
            items = [
                cast("LayeredBase[Edge]", item)
                for item in cast("list[object]", value)
                if isinstance(item, LayeredBase)
            ]
            spec = get_key_spec(info)
            if not items or spec is None:
                continue
            counterparts = {
                item_identity(model, spec.paths, spec.alt): model
                for model in _profile_models(other)
            }
            for item in items:
                bind_layers(
                    item, counterparts.get(item_identity(item, spec.paths, spec.alt))
                )


def bind_new_item(
    owner: LayeredBase[Edge], field: str, item: LayeredBase[Edge]
) -> None:
    """Bind *item* to the profile's entry with the same identity.

    *item* is an entry just added to *owner*'s keyed list *field*.

    ``bind_layers`` binds the entries a list holds when it runs; an entry added
    after that is bound here, so ``localize`` in it copies from the profile's
    entry (matched as ``bind_layers`` matches: the alt key, else the key), or
    gives the display default when the profile has none. When *owner* is not
    bound, nothing is done: *item* is as unbound as *owner*, and ``localize``
    in it raises ``UnboundError``.
    """
    binding = owner._binding  # pyright: ignore[reportPrivateUsage]  # the binding is set and read here for Layered
    if binding is None:
        return
    spec = get_key_spec(type(owner).model_fields[field])
    counterpart: LayeredBase[Profile] | None = None
    if spec is not None and binding.parent is not None:
        identity = item_identity(item, spec.paths, spec.alt)
        counterpart = next(
            (
                model
                for model in _profile_models(getattr(binding.parent, field, None))
                if item_identity(model, spec.paths, spec.alt) == identity
            ),
            None,
        )
    bind_layers(item, counterpart)


def _profile_models(value: object) -> list[LayeredBase[Profile]]:
    """The ``Layered`` models in *value*.

    That is the model itself, or those among the items of a list.
    """
    items = cast("list[object]", value) if isinstance(value, list) else [value]
    return [
        cast("LayeredBase[Profile]", item)
        for item in items
        if isinstance(item, LayeredBase)
    ]


def item_identity(
    item: object, paths: tuple[str, ...], alt: str | None
) -> tuple[str, object]:
    """What names *item* in its list: its alt key, else its key.

    The alt key names it if the list has one and it has a value.
    """
    if alt is not None:
        found = item_value_at(item, alt)
        if found not in (None, MISSING):
            return ("alt", found)
    return ("key", tuple(item_value_at(item, path) for path in paths))


def item_value_at(item: object, path: str) -> object:
    """The value at the dotted python *path* in *item*; ``None`` past an absent step."""
    value = item
    for part in path.split("."):
        value = getattr(value, part, None)
    return value


@dataclass(frozen=True)
class UnflaggedInUse:
    """An object stored at a ``presence_wins`` field with its flag off.

    ``unflagged_in_use_at`` returns these.
    """

    steps: tuple[tuple[str, str | None], ...]
    """The route to the field in wire keys: each step is a key and, when it
    names a keyed list, the key of the item the route goes into."""
    flag: str
    """The wire key of the flag inside the object."""


def _wire_value(model: type[VcoModelBase], item: object, path: str) -> object:
    """The value at the python-name *path* below *item*; None when a step is absent.

    *item* is a raw dict of *model*, read under wire keys.
    """
    value: object = item
    current: type[VcoModelBase] | None = model
    for name in path.split("."):
        if current is None or not is_dict(value) or name not in current.model_fields:
            return None
        value = value.get(wire_name(current, name))
        found = field_models(current.model_fields[name])
        current = found[0] if found else None
    return value


def unflagged_in_use_at(  # noqa: C901 (existing: split it when it next changes)
    model: type[LayeredBase[Any]], data: Mapping[str, object]
) -> list[UnflaggedInUse]:
    """Every object in raw *data* that the backend uses although its flag is off.

    *data* is read as *model*'s wire keys. A field declared
    ``ByFlag(..., presence_wins=True)`` is read by the backend composer
    whenever the edge stores the object, so an object that is present, not
    ``null``, and has its flag absent or false, is the one the edge runs with
    although ``is_local`` reads False. It walks structural ``Layered`` fields
    and keyed lists of ``Layered`` items, an item by its key or else its alt
    key; an item with neither is not walked. The plan names each place found
    in its ``flag_off_in_use`` warning.
    """
    found: list[UnflaggedInUse] = []

    def walk(  # noqa: C901, PLR0912 (existing: split it when it next changes)
        cls: type[LayeredBase[Any]],
        raw: Mapping[object, object],
        above: tuple[tuple[str, str | None], ...],
    ) -> None:
        for name, info in cls.model_fields.items():
            kind = field_kind(info)
            key = wire_name(cls, name)
            value = raw.get(key)
            if value is None:
                continue
            if kind.kind is Kind.INHERITABLE:
                encoding = kind.encoding
                if not (isinstance(encoding, ByFlag) and encoding.presence_wins):
                    continue
                if not is_dict(value):
                    continue
                inner = kind.inner_type
                flag = (
                    wire_name(inner, encoding.flag)
                    if isinstance(inner, type) and hasattr(inner, "model_fields")
                    else encoding.flag
                )
                if not value.get(flag):
                    found.append(UnflaggedInUse((*above, (key, None)), flag))
            elif kind.kind is Kind.STRUCTURAL:
                nested = [m for m in field_models(info) if issubclass(m, LayeredBase)]
                if not nested:
                    continue
                if is_dict(value):
                    walk(nested[0], value, (*above, (key, None)))
                elif is_list(value):
                    spec = get_key_spec(info)
                    if spec is None:
                        continue
                    for entry in value:
                        if not is_dict(entry):
                            continue
                        identity = _wire_value(nested[0], entry, spec.paths[0])
                        if identity is None and spec.alt is not None:
                            identity = _wire_value(nested[0], entry, spec.alt)
                        if identity is None:
                            continue
                        walk(nested[0], entry, (*above, (key, str(identity))))

    walk(model, cast("Mapping[object, object]", data), ())
    return found


# ---------------------------------------------------------------------------
# LayeredBase
# ---------------------------------------------------------------------------

_READ_ONLY_MESSAGE = (
    "{model}.{name}: this is the {layer} layer, which is computed or read from the "
    "server and not edited; edit state.edge or state.profile"
)


class _DumpRule(NamedTuple):
    name: str
    alias: str
    action: str  # "drop", "owned" or "unless_stored"
    default: Default | None


_OUTSIDE_VALIDATOR_MARKERS = (AfterValidator, WrapValidator, PlainValidator)


def _refuse_validators_after_the_kind(cls: type[VcoModelBase], name: str) -> None:
    """``TypeError`` if a validator of field *name* of *cls* would see an ``Owned``.

    *name* is an ``Inheritable`` field of *cls*.

    Pydantic runs a class's field validators, and the validator markers in the
    field's own ``Annotated`` (``AfterValidator``, ``WrapValidator``,
    ``PlainValidator``), outside the field's type, so on an edge parse one of
    those would be given the ``Owned`` and everywhere else (profile, composed,
    ``set_local``, a patch) the value. A ``before`` one, ``BeforeValidator``
    included, runs ahead of the kind on the raw value on every path, and is
    allowed.
    """
    for function, decorator in cls.__pydantic_decorators__.field_validators.items():
        info = decorator.info
        if info.mode != "before" and (name in info.fields or "*" in info.fields):
            raise TypeError(
                f"{cls.__name__}.{name}: the {info.mode} field validator "
                f"{function!r} would be given an Owned when the edge layer is "
                "parsed and the value on every other path. Put the validation "
                "inside the kind's type argument, where every path runs it on "
                "the value: Inheritable[Annotated[T, AfterValidator(check)]]; "
                "a before validator is allowed"
            )
    for marker in cls.model_fields[name].metadata:
        if isinstance(marker, _OUTSIDE_VALIDATOR_MARKERS):
            kind = type(marker).__name__
            raise TypeError(
                f"{cls.__name__}.{name}: the {kind} in the field's Annotated, "
                "outside the kind, would be given an Owned when the edge layer "
                "is parsed and the value on every other path. Put it inside "
                "the kind's type argument, where every path runs it on the "
                f"value: Inheritable[Annotated[T, {kind}(check)]]; a "
                "BeforeValidator is allowed there"
            )


class LayeredBase(VcoModelBase, Generic[L]):  # noqa: UP046 (one shared constrained L, as a TypeVar)
    """Base of the models whose fields depend on the layer.

    Those are ``Data[Edge]``, ``Data[Profile]``, ...

    Generic over the layer ``L``. A model validated or built without a layer
    raises ``TypeError``, so does validation into an ``[Effective]`` class,
    and a ``[Effective]`` or ``[Composed]`` model refuses attribute
    assignment. On the edge layer an assignment to an ``Inheritable`` field
    raises too: it would replace who owns the value with a bare value.

    A class may not declare an ``after``, ``wrap`` or ``plain``
    ``@field_validator`` on an ``Inheritable`` field (``TypeError`` when the
    class is created): it would see an ``Owned`` on an edge parse and the value
    on every other path. Validate inside the kind's type argument instead,
    ``Inheritable[Annotated[T, AfterValidator(check)]]``, which every path runs
    on the value; a ``before`` validator is allowed.
    """

    _binding: Binding | None = PrivateAttr(default=None)
    """The profile layer this edge-layer model inherits from; ``None`` until bound.

    ``bind_layers`` sets it.
    """

    @classmethod
    @functools.cache
    def layer(cls) -> Layer:
        """The layer this class is for. ``TypeError`` for a class with no layer."""
        for klass in cls.__mro__:
            metadata: Any = getattr(klass, "__pydantic_generic_metadata__", None)
            if metadata:
                for argument in metadata["args"]:
                    if _is_layer(argument):
                        return argument
        name = cls.__name__
        raise TypeError(
            f"{name} is generic over its layer and has none: parametrize it, "
            f"{name}[Edge] or {name}[Profile], before validating or building it"
        )

    @property
    @override
    def config_context(self) -> ConfigContext | None:
        layer = type(self).layer()
        if layer is Edge:
            return ConfigContext.EDGE
        if layer is Profile:
            return ConfigContext.PROFILE
        return None

    @model_validator(mode="wrap")
    @classmethod
    def _check_layer(
        cls, data: object, handler: ModelWrapValidatorHandler[Self]
    ) -> Self:
        # Before any field is validated: a model whose fields all have defaults
        # validates {} without running a field schema.
        layer = cls.layer()
        if layer is Effective:
            base = cls.__pydantic_generic_metadata__["origin"] or cls
            raise TypeError(
                f"{cls.__name__}: the effective view is computed from an edge layer "
                "and a profile layer, not validated from data: validate "
                f"{base.__name__}[Edge] or {base.__name__}[Profile], and read "
                "state.effective for the view"
            )
        model = handler(data)
        # A field of the other layer holds MISSING, whatever its default says.
        for name in cls._other_layer_fields():
            object.__setattr__(model, name, MISSING)
            model.__pydantic_fields_set__.discard(name)
        model._attach_owned()
        return model

    def _attach_owned(self) -> None:
        """Tell each ``Owned`` this edge-layer model holds where it belongs.

        Each is made to know the model and the field it belongs to.
        """
        cls = type(self)
        if cls.layer() is not Edge:
            return
        for name, encoding in cls._owned_encodings().items():
            owned: object = self.__dict__.get(name)
            if isinstance(owned, Owned):
                owned._attach(self, name, encoding)  # pyright: ignore[reportArgumentType, reportPrivateUsage]

    def _refuse_intent(self: LayeredBase[Edge], field: str, intent: str) -> None:
        """Raise if *intent* on *field* would leave its coupled group half inherited."""
        found = group_of(self, field)
        if found is None:
            return
        if intent == "inherit" or not found.handle(self).is_local:
            _refuse_member(self, field, found, intent)

    def _validated_local(self: LayeredBase[Edge], field: str, value: object) -> object:
        """*value* validated as the type of *field*; ``PatchError`` for ``None``."""
        if value is None:
            raise _null_is_inherit(self, field)
        return _validate_inner(self, field, value)

    def _parent_value(self: LayeredBase[Edge], field: str) -> object:
        """A deep copy of what the profile gives *field*, or the display default.

        ``UnboundError`` if unbound.
        """
        binding = self._binding
        if binding is None:
            raise unbound_error(f"{type(self).__name__}.{field}", _key(self, field))
        info = type(self).model_fields[field]
        parent = binding.parent
        if parent is None or not profile_stores(parent, field):
            # What the profile does not store is its display default, built
            # from the model's defaults with most fields unset; once the edge
            # stores it, each of them is the edge's.
            value: object = (
                display_default(info) if parent is None else getattr(parent, field)
            )
            return _stored_default(value)
        return clear_server_owned(copy.deepcopy(getattr(parent, field)))

    @classmethod
    @override
    def model_construct(
        cls, _fields_set: set[str] | None = None, **values: Any
    ) -> Self:
        model = super().model_construct(_fields_set, **values)
        if cls.layer() is Edge:
            # The required Inheritable fields have no default to construct.
            for name in cls._owned_fields():
                if name not in model.__dict__:
                    object.__setattr__(model, name, Owned(MISSING))
            model._attach_owned()
        elif cls.layer() is Profile or cls.layer() is Composed:
            # A key that was not given reads as its display default, as it does
            # on a parse, and is not a field the model holds as set.
            for name, info in cls.model_fields.items():
                default = _default_of(info)
                if default is not None and name not in model.__dict__:
                    object.__setattr__(model, name, default.make())
        return model

    @override
    def __copy__(self) -> Self:
        # model_copy() (with or without update=) and copy.copy come here. The
        # copy gets an Owned of its own for each field, holding the same stored
        # object, so an intent on the copy leaves the original as it was. Written
        # past __setattr__: an assignment would be refused on a detached copy,
        # and pydantic's would validate. The binding is private, so it is copied.
        copied = super().__copy__()
        for name in type(self)._owned_encodings():
            owned: object = copied.__dict__.get(name)
            if isinstance(owned, Owned):
                object.__setattr__(copied, name, Owned(owned.stored))
        copied._attach_owned()
        return copied

    @override
    def __deepcopy__(self, memo: dict[int, Any] | None = None) -> Self:
        # The copy's Owned values are copies without an owner (the binding is
        # shared, not copied); the copy attaches them to itself.
        copied = super().__deepcopy__(memo)
        copied._attach_owned()
        return copied

    @classmethod
    @functools.cache
    def _other_layer_fields(cls) -> tuple[str, ...]:
        layer = cls.layer()
        other = (
            Kind.EDGE_ONLY
            if layer is Profile
            else Kind.PROFILE_ONLY
            if layer is Edge
            else None
        )
        return tuple(
            name
            for name, info in cls.model_fields.items()
            if other is not None and field_kind(info).kind is other
        )

    @classmethod
    @functools.cache
    def _owned_fields(cls) -> frozenset[str]:
        """The ``Inheritable`` fields, which hold an ``Owned`` on the edge layer."""
        return frozenset(cls._owned_encodings())

    @classmethod
    @functools.cache
    def _owned_encodings(cls) -> dict[str, Encoding | None]:
        """The ``Inheritable`` fields, each with its encoding."""
        return {
            name: found.encoding
            for name, info in cls.model_fields.items()
            if (found := field_kind(info)).kind is Kind.INHERITABLE
        }

    @override
    @classmethod
    def __pydantic_on_complete__(cls) -> None:
        super().__pydantic_on_complete__()
        for name, info in cls.model_fields.items():
            found = field_kind(info)
            defaults = sum(isinstance(m, Default) for m in found.metadata)
            if found.kind is Kind.INHERITABLE:
                if defaults != 1:
                    raise TypeError(
                        f"{cls.__name__}.{name}: an Inheritable field needs exactly "
                        "one Default, its display default (Default(True), "
                        f"Default(factory=list)); found {defaults}"
                    )
                if sum(isinstance(m, ByPresence | ByFlag) for m in found.metadata) != 1:
                    raise TypeError(
                        f"{cls.__name__}.{name}: an Inheritable field needs exactly "
                        "one encoding, ByPresence() or ByFlag(...), which says "
                        "how the edge stores an override"
                    )
                _refuse_validators_after_the_kind(cls, name)
            elif defaults:
                raise TypeError(
                    f"{cls.__name__}.{name}: only an Inheritable field has a display "
                    "Default; the other kinds use the field's own default"
                )
            if found.kind is not Kind.INHERITABLE and any(
                isinstance(m, Authority) for m in found.metadata
            ):
                raise TypeError(
                    f"{cls.__name__}.{name}: Authority replaces the effective value "
                    "of an Inheritable field with the profile's; this field is "
                    f"{found.kind.value}, which has no profile value to replace it "
                    "with"
                )
        check_groups(cls)

    @classmethod
    def _refuse_replacing(cls, name: str) -> None:
        """``TypeError`` if the layer's rules forbid replacing field *name*'s value.

        The value replaced is that of an instance.
        """
        layer = cls.layer()
        if layer is Effective or layer is Composed:
            raise TypeError(
                _READ_ONLY_MESSAGE.format(
                    model=cls.__name__, name=name, layer=layer.__name__
                )
            )
        if layer is Edge and name in cls._owned_fields():
            key = wire_name(cls, name)
            raise TypeError(
                f"{cls.__name__}.{name}: the edge layer holds who owns this "
                "value, and assigning a plain value would lose that. Use "
                f".{name}.set_local(value) to override the profile, "
                f".{name}.inherit() to inherit it, .{name}.localize() to "
                "copy the profile's value in and edit it; in a patch, "
                f'{{"{key}": <value>}} overrides and {{"{key}": null}} inherits'
            )

    @override
    def __setattr__(self, name: str, value: object) -> None:
        if not name.startswith("_"):
            type(self)._refuse_replacing(name)
        super().__setattr__(name, value)

    @override
    def model_copy(
        self, *, update: Mapping[str, Any] | None = None, deep: bool = False
    ) -> Self:
        # An update is stored without validation or the assignment guard, so
        # it would put a bare value where the edge layer holds an Owned.
        for name in update or ():
            if not name.startswith("_"):
                type(self)._refuse_replacing(name)
        return super().model_copy(update=update, deep=deep)

    @classmethod
    @functools.cache
    def _dump_rules(cls) -> tuple[_DumpRule, ...]:
        layer = cls.layer()
        rules: list[_DumpRule] = []
        for name, info in cls.model_fields.items():
            kind = field_kind(info).kind
            alias = wire_name(cls, name)
            if (kind is Kind.EDGE_ONLY and layer is Profile) or (
                kind is Kind.PROFILE_ONLY and layer is Edge
            ):
                rules.append(_DumpRule(name, alias, "drop", None))
            elif kind is Kind.INHERITABLE and layer is Edge:
                rules.append(_DumpRule(name, alias, "owned", None))
            elif kind is Kind.INHERITABLE and layer is Profile:
                rules.append(_DumpRule(name, alias, "unless_stored", _default_of(info)))
        return tuple(rules)

    @override
    def _finish_dump(
        self,
        dumped: JsonObject,
        *,
        by_alias: bool,
        compact_value: Callable[[object], object] | None,
    ) -> JsonObject:
        # What the layer writes: an edge field with nothing stored, and the
        # fields of the other layer, are left out; a profile field is written
        # when the profile stores it (assigned or read from data) or when its
        # value is not the display default, so reading a display default
        # never writes it.
        for rule in type(self)._dump_rules():
            key = rule.alias if by_alias else rule.name
            if rule.action == "drop":
                _ = dumped.pop(key, None)
            elif rule.action == "owned":
                owned: object = getattr(self, rule.name)
                if not isinstance(owned, Owned):
                    continue
                if owned.stored is MISSING:  # pyright: ignore[reportUnknownMemberType]
                    _ = dumped.pop(key, None)
                elif compact_value is not None:
                    dumped[key] = compact_value(owned.stored)  # pyright: ignore[reportUnknownMemberType]
            elif rule.default is not None and not _is_stored(
                self, rule.name, rule.default
            ):
                _ = dumped.pop(key, None)
        return dumped
