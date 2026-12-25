"""The kind of a field of a layered model, the type it holds and its markers."""

from enum import StrEnum
from typing import (
    Annotated,
    ClassVar,
    Generic,
    NamedTuple,
    TypeVar,
    get_args,
    get_origin,
)

from pydantic import (
    GetCoreSchemaHandler,
)
from pydantic.fields import FieldInfo
from pydantic_core import CoreSchema, core_schema

from .owned import (
    ByFlag,
    ByPresence,
    Encoding,
)


class Edge:
    """Layer marker: the stored edge-specific layer. Never instantiated."""


class Profile:
    """Layer marker: the stored profile layer. Never instantiated."""


class Effective:
    """Layer marker: computed from an edge and a profile, each value with its origin.

    Never instantiated.
    """


class Composed:
    """Layer marker: what the server returns for an edge, plain values.

    Never instantiated.
    """


L = TypeVar("L", Edge, Profile, Effective, Composed)
"""The layer a ``Layered`` model is generic over: one object, shared by every model."""


class Kind(StrEnum):
    """How a field of a ``Layered`` model is inherited (``field_kind``)."""

    STRUCTURAL = "structural"
    INHERITABLE = "inheritable"
    EDGE_ONLY = "edge_only"
    PROFILE_ONLY = "profile_only"
    ADDITIVE = "additive"
    UNCONVERTED = "unconverted"


class FieldKind(NamedTuple):
    """What ``field_kind`` finds in a field.

    That is its kind, the type it holds, its encoding and its markers.
    """

    kind: Kind
    inner_type: object
    """The kind's type argument without its ``Annotated``.

    For a structural field, the annotation.
    """
    encoding: Encoding | None
    metadata: tuple[object, ...]
    """The field's own metadata, then the metadata inside the kind's type argument."""


T = TypeVar("T")


def _refuse_effective(_value: object) -> object:
    raise TypeError(
        "the effective view is computed from an edge layer and a profile layer, "
        "not validated from data: validate the model for the Edge or Profile "
        "layer, and compute the view with effective_view"
    )


ANY_SCHEMA = core_schema.any_schema()


class Carrier(Generic[L, T]):  # noqa: UP046 (one shared constrained L, as a TypeVar)
    """What ``Kind[T]`` is at runtime: ``Carrier[L, T]``, never instantiated.

    Pydantic replaces ``L`` when a ``Layered`` model is parametrized; this
    class's schema hook then builds the schema for that layer.
    """

    kind: ClassVar[Kind]

    @classmethod
    def __get_pydantic_core_schema__(
        cls, source: object, handler: GetCoreSchemaHandler
    ) -> CoreSchema:
        """The schema of the type inside, for the layer the annotation names."""
        layer, inner = get_args(source)
        if layer is Effective:
            return core_schema.no_info_plain_validator_function(
                _refuse_effective, json_schema_input_schema=ANY_SCHEMA
            )
        if layer is Edge:
            return cls._edge_schema(inner, handler)
        if layer is Profile:
            return cls._profile_schema(inner, handler)
        return handler.generate_schema(
            inner
        )  # Composed, or a class not yet parametrized

    @classmethod
    def _edge_schema(cls, inner: object, handler: GetCoreSchemaHandler) -> CoreSchema:
        return handler.generate_schema(inner)

    @classmethod
    def _profile_schema(
        cls, inner: object, handler: GetCoreSchemaHandler
    ) -> CoreSchema:
        return handler.generate_schema(inner)


def carrier_layer(annotation: object) -> object | None:
    """The layer a carrier annotation names; ``None`` for other types.

    The layer is a layer class, or ``L`` before parametrizing.
    """
    origin = get_origin(annotation)
    if isinstance(origin, type) and issubclass(origin, Carrier):
        return get_args(annotation)[0]
    return None


_FIELD_KINDS: dict[int, tuple[FieldInfo, object, int, FieldKind]] = {}
"""The ``FieldKind`` of each field seen, by the identity of its ``FieldInfo``.

It holds on to that ``FieldInfo``.

An entry is stale when the annotation changed or markers were appended to the
metadata since (``apply_vco_markers`` does); it is then computed again.
"""


def _without_annotated(annotation: object) -> tuple[object, tuple[object, ...]]:
    if get_origin(annotation) is Annotated:
        inner, *metadata = get_args(annotation)
        return inner, tuple(metadata)
    return annotation, ()


def field_kind(field_info: FieldInfo) -> FieldKind:
    """What kind a field is, the type it holds, its encoding and its markers.

    Every reader of ``FieldInfo.annotation`` and ``FieldInfo.metadata`` of a
    ``Layered`` model goes through here: ``model_fields[name].annotation`` is
    the carrier, not the type. A plain annotation is a structural field.
    """
    annotation: object = field_info.annotation
    size = len(field_info.metadata)
    cached = _FIELD_KINDS.get(id(field_info))
    if (
        cached is not None
        and cached[0] is field_info
        and cached[1] is annotation
        and cached[2] == size
    ):
        return cached[3]
    origin = get_origin(annotation)
    if isinstance(origin, type) and issubclass(origin, Carrier):
        _, argument = get_args(annotation)
        inner_type, inner_metadata = _without_annotated(argument)
        kind = origin.kind
    else:
        inner_type, inner_metadata = annotation, ()
        kind = Kind.STRUCTURAL
    metadata = (*field_info.metadata, *inner_metadata)
    encoding = next((m for m in metadata if isinstance(m, ByPresence | ByFlag)), None)
    found = FieldKind(kind, inner_type, encoding, metadata)
    _FIELD_KINDS[id(field_info)] = (field_info, annotation, size, found)
    return found
