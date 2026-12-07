"""Field declarations, stored-input conversions, and metadata readers for VCO models."""

# EdgeOnly and ProfileOnly are the kinds of the layer models: their static
# types and their runtime carriers are in layers.py, which imports this module.
# pyright: reportImportCycles=false

from __future__ import annotations

import dataclasses
import difflib
from dataclasses import KW_ONLY, dataclass, field
from enum import Enum, StrEnum
from types import UnionType
from typing import (
    TYPE_CHECKING,
    Annotated,
    Any,
    ClassVar,
    Final,
    Literal,
    NewType,
    Self,
    TypeAliasType,
    Union,  # pyright: ignore[reportDeprecated]  # get_origin(Optional[X]) is typing.Union
    cast,
    get_args,
    get_origin,
    get_type_hints,
    overload,
    override,
)

from pydantic import (
    MISSING,
    BaseModel,
    BeforeValidator,
    GetCoreSchemaHandler,
    TypeAdapter,
    ValidationError,
    ValidationInfo,
)

from .identity import SERVICE_TYPES

if TYPE_CHECKING:
    from collections.abc import Callable

    from pydantic.fields import FieldInfo
    from pydantic_core import CoreSchema


class ConfigContext(StrEnum):
    """The level a configuration is read or written at: an Edge's or a profile's."""

    EDGE = "edge"
    PROFILE = "profile"


class WireOmit(Enum):
    """Where the typed transport omits a field, even when it was explicitly set.

    OTHER_LAYER uses the field's exclusive document placement for typed dumps too.
    """

    EDGE = "edge"
    PROFILE = "profile"
    OTHER_LAYER = "other_layer"


def _markers(field_info: FieldInfo) -> tuple[object, ...]:
    """The markers of a field: its own, and those inside its kind (``field_kind``)."""
    from .layers import field_kind  # noqa: PLC0415 (layers imports this module)

    return field_kind(field_info).metadata


def get_key_spec(field_info: FieldInfo) -> KeySpec | None:
    """The ``KeySpec`` of a field marked ``KeyField``, or None."""
    for m in _markers(field_info):
        if isinstance(m, KeySpec):
            return m
    return None


def get_fixed_list(field_info: FieldInfo) -> FixedList | None:
    """The ``FixedList`` of a field marked with one, or None."""
    for m in _markers(field_info):
        if isinstance(m, FixedList):
            return m
    return None


def get_resolvable(field_info: FieldInfo) -> _ProcessedResolvable | None:
    """Extract Resolvable info from FieldInfo.metadata, or None."""
    for m in _markers(field_info):
        if isinstance(m, _ProcessedResolvable):
            return m
    return None


def is_positional(field_info: FieldInfo) -> bool:
    """Check if a field is marked with ``Positional``."""
    return any(isinstance(m, Positional) for m in _markers(field_info))


def get_name_of(field_info: FieldInfo) -> type | None:
    """The identity type a field is marked ``NameOf`` for, or None."""
    for m in _markers(field_info):
        if isinstance(m, NameOf):
            return m.identity_type
    return None


def is_server_owned(field_info: FieldInfo) -> bool:
    """Check if a field is marked with ``ServerOwned``."""
    return any(isinstance(m, ServerOwned) for m in _markers(field_info))


def is_new_item_id(field_info: FieldInfo) -> bool:
    """Check if a field is marked with ``NewItemId``."""
    return any(isinstance(m, NewItemId) for m in _markers(field_info))


def is_secret(field_info: FieldInfo) -> bool:
    """Check if a field is marked with ``Secret``."""
    return any(isinstance(m, Secret) for m in _markers(field_info))


def get_owns_ref(field_info: FieldInfo) -> OwnsRef[Any] | None:
    """The ``OwnsRef`` a field is marked with, or None."""
    for m in _markers(field_info):
        if isinstance(m, OwnsRef):
            return cast("OwnsRef[Any]", m)
    return None


def get_ref_only(field_info: FieldInfo) -> RefOnly | None:
    """The ``RefOnly`` a field is marked with, or None."""
    for m in _markers(field_info):
        if isinstance(m, RefOnly):
            return m
    return None


def service_type_of(model: BaseModel | type[BaseModel], field_name: str) -> str | None:
    """The type of network service the field *field_name* of *model* takes.

    ``None`` for a field that is no provider field: one with neither a ``RefOnly``
    nor an ``OwnsRef`` marker, or whose ref name is not in ``SERVICE_TYPES``. The
    ref name is the ``ref`` of *model* when it is an instance that has one as
    text, else the field's ``RefOnly`` default, else its ``OwnsRef`` name. A
    *field_name* that is no field of *model* raises ``KeyError``.
    """
    if isinstance(model, type):
        return _service_type(model.model_fields[field_name])
    field_info = type(model).model_fields[field_name]
    return _service_type(field_info, getattr(model, "ref", None))


def _service_type(field_info: FieldInfo, stub_ref: object = None) -> str | None:
    """``service_type_of`` from a field's *field_info*.

    *stub_ref* is the ``ref`` its model holds, or ``None``.
    """
    ref_only = get_ref_only(field_info)
    owns_ref = get_owns_ref(field_info)
    if ref_only is None and owns_ref is None:
        return None
    name: str | None
    if isinstance(stub_ref, str) and stub_ref:
        name = stub_ref
    elif ref_only is not None:
        name = ref_only.default
    else:
        name = None if owns_ref is None else owns_ref.name
    return None if name is None else SERVICE_TYPES.get(name)


def get_provides(field_info: FieldInfo) -> Provides | None:
    """The ``Provides`` a field is marked with, or None."""
    for m in _markers(field_info):
        if isinstance(m, Provides):
            return m
    return None


def get_refers_to(field_info: FieldInfo) -> RefersTo | None:
    """The ``RefersTo`` a field is marked with, or None."""
    for m in _markers(field_info):
        if isinstance(m, RefersTo):
            return m
    return None


def get_hub_role(field_info: FieldInfo) -> HubRole | None:
    """The ``HubRole`` a field is marked with, or None."""
    for m in _markers(field_info):
        if isinstance(m, HubRole):
            return m
    return None


# ---------------------------------------------------------------------------
# Annotated validators
# ---------------------------------------------------------------------------


def _none_to(default: Any) -> Callable[[Any], Any]:
    """Create a validator that replaces None with *default*."""

    def validator(v: Any) -> Any:
        return default if v is None else v

    return validator


_none_to_missing = _none_to(MISSING)
_none_to_false = _none_to(False)
_none_to_true = _none_to(True)
_none_to_zero = _none_to(0)


def _coerce_int(v: Any) -> Any:
    """Accept quoted-int strings ("42") in addition to real ints.

    Pydantic v2 does not coerce str->int in lax mode; some VCO endpoints
    inconsistently return numeric fields as strings on older builds. Attach
    this to ``int`` fields whose wire form has been observed to vary.
    """
    if isinstance(v, str) and v.strip():
        try:
            return int(v)
        except ValueError:
            return v  # let pydantic raise the real error
    return v


CoerceInt = BeforeValidator(_coerce_int)


# ---------------------------------------------------------------------------
# DefaultingModel
# ---------------------------------------------------------------------------


class _StoredInput(BeforeValidator):
    """A typed wire conversion whose inner schema defines document validation."""

    @override
    def __get_pydantic_core_schema__(
        self, source_type: Any, handler: GetCoreSchemaHandler
    ) -> CoreSchema:
        schema = super().__get_pydantic_core_schema__(source_type, handler)
        schema.setdefault("metadata", {})["pyvelo_stored_input"] = True
        return schema


def Lenient(rewrite: Callable[[Any], Any]) -> BeforeValidator:  # noqa: N802 (an Annotated marker)
    """Rewrite a stored value before validating its field type."""
    return _StoredInput(rewrite)


NoneIsMissing = Lenient(_none_to_missing)
NoneIsFalse = Lenient(_none_to_false)
NoneIsTrue = Lenient(_none_to_true)
NoneIsZero = Lenient(_none_to_zero)


def _audit(info: ValidationInfo, v: Any, reason: str) -> None:
    ctx = info.context or {}
    audit = ctx.get("audit")
    if audit is None or not isinstance(audit, list):
        return

    audit.append(
        {
            "field": info.field_name if info.field_name is not None else "<unknown>",
            "bad_value": v,
            "reason": reason,
            "action": "set_to_default",
        }
    )


def DefaultingModel[T](  # noqa: N802 (an Annotated marker, named like the types it stands beside)
    model_type: type[T] | UnionType,
    *,
    default_factory: Callable[..., Any] | None = None,
) -> BeforeValidator:
    """Annotated marker: validate as *model_type*, and fall back to a default.

    The default is what *default_factory* returns, else ``model_type()``. The bad
    value is appended to the validation context's ``audit`` list, when it has one.

    Usage: ``networks: Annotated[list[BgpNetwork], DefaultingModel(list[BgpNetwork],
    default_factory=list)]``
    """
    adapter: TypeAdapter[Any] = TypeAdapter(cast("Any", model_type))

    if default_factory is None:
        default_factory = model_type  # pyright: ignore[reportAssignmentType]  # ty: ignore[invalid-assignment]

    def _validator(v: Any, info: ValidationInfo) -> Any:
        try:
            return adapter.validate_python(v)
        except ValidationError as e:
            _audit(
                info, v, f"failed model validation: {e.errors(include_context=False)}"
            )
            return default_factory()  # pyright: ignore[reportOptionalCall]  # ty: ignore[call-non-callable]

    return _StoredInput(_validator)


def DefaultingScalar(model_type: Any, *, default: Any) -> BeforeValidator:  # noqa: N802 (an Annotated marker, named like the types it stands beside)
    """Annotated marker: fall back to *default* when validation fails.

    Usage: duplex: Annotated[PortDuplex, DefaultingScalar(PortDuplex,
    default="FULL")] = "FULL"
    """
    adapter = TypeAdapter(model_type)

    def _validator(v: Any, info: ValidationInfo) -> Any:
        try:
            return adapter.validate_python(v)
        except ValidationError as e:
            _audit(
                info, v, f"failed model validation: {e.errors(include_context=False)}"
            )
            return default

    return _StoredInput(_validator)


# ---------------------------------------------------------------------------
# Composable Annotated markers
# ---------------------------------------------------------------------------


class Alias:
    """Annotated marker for non-standard VCO JSON key aliases.

    Usage: dh_group: Annotated[int, Alias("DHGroup")] = 0
    """

    __slots__: ClassVar[tuple[str, ...]] = ("key",)

    def __init__(self, key: str) -> None:
        """*key* is the VCO's JSON key for the field."""
        self.key: str = key


if TYPE_CHECKING:
    from .layers import Composed, Edge, Layered, Profile

    class EdgeOnly[T]:
        """A layer model field that holds its value only on the edge layer."""

        @overload
        def __get__(self, obj: None, owner: type) -> Self: ...
        @overload
        def __get__(self, obj: Layered[Edge], owner: type | None = None) -> T: ...
        @overload
        def __get__(self, obj: Layered[Composed], owner: type | None = None) -> T: ...
        def __get__(self, obj: object, owner: type | None = None) -> object:
            """The field's value, typed per layer by the overloads above."""

        def __set__(self, obj: object, value: T) -> None:
            """Assign the field a ``T``."""

    class ProfileOnly[T]:
        """A layer model field that holds its value only on the profile layer."""

        @overload
        def __get__(self, obj: None, owner: type) -> Self: ...
        @overload
        def __get__(self, obj: Layered[Profile], owner: type | None = None) -> T: ...
        @overload
        def __get__(self, obj: Layered[Composed], owner: type | None = None) -> T: ...
        def __get__(self, obj: object, owner: type | None = None) -> object:
            """The field's value, typed per layer by the overloads above."""

        def __set__(self, obj: object, value: T) -> None:
            """Assign the field a ``T``."""

else:

    class EdgeOnly:
        """A layer model field that holds its value only on the edge layer."""

        def __class_getitem__(cls, item: object) -> object:
            """``EdgeOnly[item]``: the ``Kind.EDGE_ONLY`` carrier of *item*."""
            from .layers import Kind, carrier  # noqa: PLC0415 (layers imports this module)

            return carrier(Kind.EDGE_ONLY, item)

    class ProfileOnly:
        """A layer model field that holds its value only on the profile layer."""

        def __class_getitem__(cls, item: object) -> object:
            """``ProfileOnly[item]``: the ``Kind.PROFILE_ONLY`` carrier of *item*."""
            from .layers import Kind, carrier  # noqa: PLC0415 (layers imports this module)

            return carrier(Kind.PROFILE_ONLY, item)


class OptionalPath(str):
    """A key path that reads as ``None`` in the key of an item that lacks it."""

    __slots__: ClassVar[tuple[str, ...]] = ()


class KeyField:
    """Annotated marker: the items of a list field are named by a key.

    Usage: ``segments: Annotated[list[Segment], KeyField("segment.name",
    alt="segment.segment_id")]``

    Each path is a dotted path of python field names. The key is the value at
    the one path, or the tuple of the values at several (a composite key).
    *alt* names a second field that identifies an item on its own (a stable
    ID): a selector that is no item's key is tried as it. *label* names a
    field people use for the item that is not kept unique. *fold_case* is for
    keys the VCO compares ignoring letter case (a MAC address): two keys that
    differ only by case are one key wherever keys of the list are compared,
    and the stored text of a key is never changed. *renames*: the key is a
    label, so a new name is the same item. *lasting*: the alt ID is kept for
    the item's life. *alt_form* is the text form every alt ID takes
    ("uuid"), where one is declared. *optional* names key paths that read as
    ``None`` inside the key when an item lacks them (a field only some kinds of
    item have); any other absent part leaves the item with no key. Stored as a
    ``KeySpec`` (``get_key_spec``).
    """

    __slots__: ClassVar[tuple[str, ...]] = (
        "alt",
        "alt_form",
        "fold_case",
        "key_paths",
        "label",
        "lasting",
        "optional",
        "renames",
    )

    def __init__(  # noqa: PLR0913 (the key's paths and the facts declared of it)
        self,
        *key_paths: str,
        alt: str | None = None,
        label: str | None = None,
        fold_case: bool = False,
        renames: bool = False,
        lasting: bool = False,
        alt_form: Literal["uuid"] | None = None,
        optional: tuple[str, ...] = (),
    ) -> None:
        """Raises ``TypeError`` for no key path, or an optional path that is none."""
        if not key_paths:
            raise TypeError("KeyField needs at least one key path")
        if unknown := [path for path in optional if path not in key_paths]:
            raise TypeError(f"optional paths are not key paths: {unknown}")
        self.optional: tuple[str, ...] = optional
        self.key_paths: tuple[str, ...] = tuple(
            OptionalPath(path) if path in optional else path for path in key_paths
        )
        self.alt: str | None = alt
        self.label: str | None = label
        self.fold_case: bool = fold_case
        self.renames: bool = renames
        self.lasting: bool = lasting
        self.alt_form: Literal["uuid"] | None = alt_form


@dataclass(frozen=True, slots=True)
class KeySpec:
    """How the items of a ``KeyField`` list are named (``get_key_spec``).

    Stored in FieldInfo.metadata by _apply_vco_markers. *paths* are the key's
    paths, one per part; *alt* is the alt key's path and *label* the label's,
    if the list has them; *fold_case*, whether keys are compared ignoring
    letter case; *renames*, *lasting*, *alt_form* and *optional* as on
    ``KeyField`` (*paths* holds an ``OptionalPath`` for each optional one).
    """

    paths: tuple[str, ...]
    alt: str | None = None
    label: str | None = None
    fold_case: bool = False
    renames: bool = False
    lasting: bool = False
    alt_form: Literal["uuid"] | None = None
    optional: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class FixedList:
    """A keyed list whose entries are fixed except for the named editable fields."""

    editable: tuple[str, ...]
    derived_from: str | None = None


class Resolvable[IdentityT]:
    """Annotated marker: field accepts a name, resolves to a specific ID.

    The merge engine detects when a string is provided where a newtype ID
    is expected and calls the registered resolver for *identity_type*,
    reading the ID off the identity it finds with *accessor*.

    *accessor* is read once, on a probe that records what it reads, when the
    marker is built: it must read exactly one field of *identity_type* and
    return it, as in ``lambda i: i.segment_id``. That field's name is kept as
    ``attribute``. ``apply_vco_markers`` then refuses, at class creation, a
    field whose type cannot hold what the accessor returns.
    """

    __slots__: ClassVar[tuple[str, ...]] = ("accessor", "attribute", "identity_type")

    def __init__(
        self, identity_type: type[IdentityT], accessor: Callable[[IdentityT], object]
    ) -> None:
        """Probe *accessor* for the one field it reads, kept as ``attribute``."""
        self.identity_type: type[IdentityT] = identity_type
        self.accessor: Callable[[IdentityT], object] = accessor
        self.attribute: str = _probe_accessor(identity_type, accessor)


def _identity_field_names(identity_type: type) -> list[str]:
    """The names of the dataclass fields of *identity_type*, in order.

    Any other class has none.
    """
    if not dataclasses.is_dataclass(identity_type):
        return []
    return [f.name for f in dataclasses.fields(identity_type)]


class _ProbeAnswer:
    """What the probe answers for each attribute read.

    It cannot be tested for truth, so an accessor that falls back to another value for a
    falsy one (``i.segment_id or None``) is refused.
    """

    __slots__: ClassVar[tuple[str, ...]] = ()

    def __bool__(self) -> bool:
        raise TypeError("the value read was tested for truth")


@dataclass(frozen=True)
class _MarkerWords:
    """How the refusals of a marker that reads an identity name it.

    *written* is how the marker is written, with ``{name}`` for the identity and
    ``{accessor}`` for the accessor, and *consequence* what an accessor that is no
    plain read could lead to. *marker* is the marker's name, *mismatch* the sentence
    on what a field that cannot hold the attribute would do, and *fitting* how an
    accessor that fits is written, with the same two places as *written*.
    """

    written: str
    consequence: str
    marker: str
    mismatch: str
    fitting: str


_RESOLVABLE_WORDS: Final = _MarkerWords(
    written="Resolvable({name}, {accessor})",
    consequence="a name resolved through it could give a value the field refuses",
    marker="Resolvable",
    mismatch=(
        "A name resolved through it would give a value the field refuses, and that "
        "would show only when a name is merged in."
    ),
    fitting="Resolvable({name}, {accessor})",
)
_OWNS_REF_WORDS: Final = _MarkerWords(
    written="OwnsRef(..., {name}, by={accessor}, ...)",
    consequence="a ref row could be matched by a value the field never holds",
    marker="OwnsRef",
    mismatch=(
        "A ref row could never be matched to the value the field holds, and that "
        "would show only when a write derives its refs."
    ),
    fitting="by={accessor}",
)


def _probe_accessor(
    identity_type: type, accessor: object, words: _MarkerWords = _RESOLVABLE_WORDS
) -> str:
    """The name of the one field of *identity_type* that *accessor* reads and returns.

    Any other accessor raises ``TypeError``, whose text names the marker as *words*
    write it.

    The accessor is called once on a stand-in for the identity that records each
    attribute read and answers a unique sentinel. One that reads a name that is
    not a field, reads several, computes from what it reads or raises cannot be
    checked against the type of the field it goes on, so none is accepted. The
    answer cannot be tested for truth: an accessor that falls back to another
    value for a falsy ID (the Global Segment's ``segment_id`` is 0) is refused.
    """
    read, problem = _probe_problem(identity_type, accessor)
    if problem is None:
        return read[0]
    raise TypeError(_probe_refusal(identity_type, accessor, read, problem, words))


def _probe_problem(
    identity_type: type, accessor: object
) -> tuple[list[str], str | None]:
    """The names *accessor* read on the stand-in, and what is wrong with it.

    The problem is None when it read one field of *identity_type* and returned it.
    """
    read: list[str] = []
    if not callable(accessor):
        return read, f"{accessor!r} is not a function."
    answer = _ProbeAnswer()

    class Probe:
        def __getattr__(self, name: str) -> object:
            read.append(name)
            return answer

    try:
        returned = cast("Callable[[object], object]", accessor)(Probe())
    except Exception as err:  # noqa: BLE001 - whatever it raises, it is not a plain read
        returned = err
    problem: str | None = None
    if not read and isinstance(returned, Exception):
        problem = (
            f"It raised {type(returned).__name__}: {returned} before reading any "
            "field of the identity."
        )
    elif not read:
        problem = "It read no field of the identity."
    elif len(read) > 1:
        problem = f"It read several fields ({', '.join(read)}); it must read one."
    elif read[0] not in _identity_field_names(identity_type):
        problem = (
            f"It read '{read[0]}', which is not a field of {identity_type.__name__}."
        )
    elif returned is not answer:
        problem = f"It did more than return '{read[0]}'."
    return read, problem


def _probe_refusal(
    identity_type: type,
    accessor: object,
    read: list[str],
    problem: str,
    words: _MarkerWords,
) -> str:
    """The refusal of an accessor that *problem* says is wrong, with one to write.

    The suggested accessor reads the field it read, or the field closest to it, or
    the first field of *identity_type*. *words* say how the marker is written.
    """
    names = _identity_field_names(identity_type)
    target = read[0] if read else accessor if isinstance(accessor, str) else None
    if target in names:
        suggested = target
    elif target is not None and (close := difflib.get_close_matches(target, names, 1)):
        suggested = close[0]
    else:
        suggested = names[0] if names else "<field>"
    name = identity_type.__name__
    return (
        f"{words.written.format(name=name, accessor='accessor')} needs an accessor "
        f"that reads one field of {name} and returns it. {problem} An accessor that "
        "does anything else cannot be checked against the type of the field it goes "
        f"on, so {words.consequence}. Write it as "
        f"{words.written.format(name=name, accessor=f'lambda i: i.{suggested}')}."
    )


@dataclass(frozen=True, slots=True)
class NameOf:
    """Annotated marker: this string field holds the name of an identity."""

    identity_type: type


@dataclass(frozen=True, slots=True)
class Positional:
    """Annotated marker: order is the only identity of this list's items.

    Its items are selected by position (``at(n)``) or the list is replaced
    whole; no field of an item names it.

    Usage: ``nodes: Annotated[list[Node], Positional()]``
    """


@dataclass(frozen=True, slots=True)
class ServerOwned:
    """Annotated marker: the VCO may store another value than the one sent.

    The response check leaves the field out: a difference there is reported,
    and is never a write that was not applied.

    Usage: ``rule_logical_id: Annotated[str | MISSING, ServerOwned()] = MISSING``
    """


@dataclass(frozen=True, slots=True)
class NewItemId:
    """Annotated marker: an item ID the VCO makes; an added item is sent without one."""


@dataclass(frozen=True, slots=True)
class Secret:
    """Annotated marker: the field holds a configuration secret.

    A secret is a password, a key or a community string. The ``data`` of a
    ref row is marked too: it is the data of the object the row refers to,
    which can hold a service's credentials.

    ``pyvelo.engine.secrets.masked`` shows ``***`` in its place.

    Usage: ``password: Annotated[str, Secret()] = ""``
    """


@dataclass(frozen=True, slots=True)
class OwnsRef[IdentityT]:
    """Annotated marker: this data field holds an identity that a ref row goes with.

    A row of ref name *name* goes with the identity. *identity* is
    the identity type, whose resolver gives the ``object_id`` a new row needs;
    *by* is an accessor that reads the field of the identity whose value the data
    holds, as ``Resolvable``'s does, and *row* the row field that value is compared
    with (``"logicalId"``, ``"data.segmentId"``). *value* is the path from the
    annotated field to that value, in field names, when the marker sits on an
    object and not on the scalar. *per_segment* is true for a ref that is kept per
    segment. *level* limits the declaration to one config level; None is both.

    *by* is probed when the marker is built, as ``Resolvable``'s accessor is: it
    must read exactly one field of *identity* and return it, and that field's name
    is kept as ``attribute``. Two markers that differ only in the accessor object
    are equal. ``apply_vco_markers`` then refuses, at class creation, a field (or
    the field *value* names) whose type cannot hold that attribute.

    Usage: ``logical_id: Annotated[uuid.UUID | Literal[""],
    OwnsRef("deviceSettings:css:provider", NetworkServiceIdentity,
    by=lambda i: i.logical_id, row="logicalId", per_segment=True)] = ""``
    """

    name: str
    identity: type[IdentityT]
    _: KW_ONLY
    by: Callable[[IdentityT], object] = field(compare=False)
    row: str
    value: str | None = None
    per_segment: bool = False
    level: ConfigContext | None = None
    attribute: str = field(init=False, default="")

    def __post_init__(self) -> None:
        """Probe *by* for the field of *identity* it reads, kept as ``attribute``."""
        object.__setattr__(
            self, "attribute", _probe_accessor(self.identity, self.by, _OWNS_REF_WORDS)
        )


@dataclass(frozen=True, slots=True)
class Provides:
    """Annotated marker: the items of this list (or map) are referred to by name.

    They are the things a set of names refers to.

    *name* is the name of the set (``"segment"``); *key* is the dotted
    python path in an item to the value a ``RefersTo`` of the same name holds
    (as a ``KeyField`` path is). *per_segment* is true when the set is that
    of one segment's entries, not of the whole module: the ``RefersTo`` fields
    are then read inside the segment that holds them.

    Usage: ``segments: Annotated[list[DeviceSegment], KeyField("segment.name"),
    Provides("segment", key="segment.segment_id")]``
    """

    name: str
    _: KW_ONLY
    key: str
    per_segment: bool = False


@dataclass(frozen=True, slots=True)
class RefersTo:
    """Annotated marker: this scalar field holds a value of a ``Provides`` set.

    The value is one that a ``Provides`` of the same name lists.

    A value that no item of the set has is a dangling reference. *none* lists
    the values that say "no reference" (``-1`` for an interface that is in no
    segment) and are never looked up. *per_segment* is true when the set is
    the one of the segment the field sits in; it agrees with the
    ``Provides`` of the same name.

    Usage: ``segment_id: Annotated[int, RefersTo("segment", none=(-1,))] = -1``
    """

    name: str
    _: KW_ONLY
    none: tuple[object, ...] = ()
    per_segment: bool = False


@dataclass(frozen=True, slots=True)
class HubRole:
    """Annotated marker: this list holds the hubs that play a role for its segment.

    *role* is ``"hub"`` (the Edges and clusters the segment's Edges connect
    to as a hub), ``"bridge"`` (those that bridge Edge to Edge traffic) or
    ``"backhaul"`` (those that carry the segment's backhauled traffic).

    Usage: ``vpn_hubs: Annotated[list[VpnHub], KeyField("logical_id"),
    HubRole("hub")]``
    """

    role: Literal["hub", "bridge", "backhaul"]


@dataclass(frozen=True, slots=True)
class RefOnly:
    """Annotated marker: this field stands for a ref row and is never in the wire data.

    A dump leaves it out, validation leaves it ``MISSING``; *default* is a ref name.
    *match_item* uses a list item's logical ID or a unique name to find its row.
    """

    default: str | None = None
    match_item: bool = False

    def __get_pydantic_core_schema__(
        self, source: Any, handler: GetCoreSchemaHandler
    ) -> CoreSchema:
        """The field's schema, after a validator that leaves validated input unread."""
        return _StoredInput(lambda _: MISSING).__get_pydantic_core_schema__(
            source, handler
        )


def ref_only_defaults(cls: type[BaseModel]) -> dict[str, str | None]:
    """Each ``RefOnly`` field of *cls* with its marker's *default*."""
    found: dict[str, str | None] = {}
    for name, field_info in cls.model_fields.items():
        marker = get_ref_only(field_info)
        if marker is not None:
            found[name] = marker.default
    return found


@dataclass(frozen=True, slots=True)
class _ProcessedResolvable:
    """Stored in FieldInfo.metadata by _apply_vco_markers."""

    identity_type: type[object]
    accessor: Callable[[Any], object]
    attribute: str


@dataclass(frozen=True)
class _LiteralValue:
    """One value of a ``Literal``, as a type atom of its own."""

    value: object


def _type_atoms(tp: object) -> frozenset[object]:
    """The types *tp* allows, apart from ``None`` and ``MISSING``.

    ``Annotated``, ``type`` aliases and unions are taken apart, a ``NewType`` counts
    as its supertype, and each ``Literal`` value is an atom.
    """
    while isinstance(tp, NewType) or get_origin(tp) is Annotated:
        tp = tp.__supertype__ if isinstance(tp, NewType) else get_args(tp)[0]
    if isinstance(tp, TypeAliasType):
        return _type_atoms(tp.__value__)
    if get_origin(tp) is Literal:
        return frozenset(_LiteralValue(v) for v in get_args(tp) if v is not None)
    if get_origin(tp) in (Union, UnionType):  # pyright: ignore[reportDeprecated]
        return frozenset().union(*(_type_atoms(m) for m in get_args(tp)))
    return frozenset() if tp is MISSING or tp is type(None) else frozenset({tp})


def _allows_none(tp: object) -> bool:
    """Whether *tp* allows ``None``.

    ``Annotated``, ``type`` aliases and unions are taken apart. ``MISSING`` does not
    count.
    """
    while get_origin(tp) is Annotated:
        tp = get_args(tp)[0]
    if isinstance(tp, TypeAliasType):
        return _allows_none(tp.__value__)
    if get_origin(tp) is Literal:
        return None in get_args(tp)
    if get_origin(tp) in (Union, UnionType):  # pyright: ignore[reportDeprecated]
        return any(_allows_none(m) for m in get_args(tp))
    return tp is None or tp is type(None)


def _atoms_text(atoms: frozenset[object]) -> str:
    """The atoms as a type expression, in a stable order."""
    values = sorted(repr(a.value) for a in atoms if isinstance(a, _LiteralValue))
    named = sorted(
        a.__name__ if isinstance(a, type) else repr(a)
        for a in atoms
        if not isinstance(a, _LiteralValue)
    )
    return " | ".join([*named, *([f"Literal[{', '.join(values)}]"] if values else [])])


def _fits(wanted: object, held: frozenset[object]) -> bool:
    """Whether a field that holds the atoms *held* can hold the atom *wanted*.

    It can when *wanted* is one of them, is a class that subclasses one of them, or is a
    ``Literal`` value that is an instance of one of them.
    """
    if wanted in held:
        return True
    classes = tuple(h for h in held if isinstance(h, type))
    if isinstance(wanted, _LiteralValue):
        return isinstance(wanted.value, classes)
    return isinstance(wanted, type) and issubclass(wanted, classes)


def _check_resolvable(
    cls: type[BaseModel],
    field_name: str,
    fi: FieldInfo,
    marker: Resolvable[Any],
) -> None:
    """Refuse a field that cannot hold what its ``Resolvable`` accessor returns.

    The field's ID type is the type held inside its field kind; ``_check_holds``
    says what it must allow. A field that cannot hold the attribute is refused here
    because it would otherwise fail only when a name resolved to a value it refuses.
    """
    from .layers import field_kind  # noqa: PLC0415 (layers imports this module)

    _check_holds(
        f"{cls.__name__}.{field_name}",
        _list_items(field_kind(fi).inner_type),
        marker.identity_type,
        marker.attribute,
        _RESOLVABLE_WORDS,
    )


def _list_items(tp: object) -> object:
    """*tp* with each ``list[X]`` it allows read as ``X``, one name an item."""
    while get_origin(tp) is Annotated:
        tp = get_args(tp)[0]
    if isinstance(tp, TypeAliasType):
        return _list_items(tp.__value__)
    if get_origin(tp) is list:
        return get_args(tp)[0]
    if get_origin(tp) in (Union, UnionType):  # pyright: ignore[reportDeprecated]
        return Union[tuple(_list_items(m) for m in get_args(tp))]  # pyright: ignore[reportDeprecated]  # noqa: UP007 (the members are only known at run time)
    return tp


def _check_holds(
    owner: str,
    held_type: object,
    identity: type,
    attribute: str,
    words: _MarkerWords,
) -> None:
    """Refuse *held_type*, the field *owner*'s type, when it cannot hold *attribute*.

    Each type the identity's *attribute* allows apart from ``None`` must fit
    *held_type* apart from ``None`` and ``MISSING`` (``Annotated`` and ``type``
    aliases taken apart): it fits when it is one of the field's types, or is a class
    that subclasses one, or is a ``Literal`` value that is an instance of one. A
    ``NewType`` counts as its supertype on both sides. A field that holds ``Any`` or
    ``object`` is not checked at all. An attribute that allows ``None`` needs a
    field that allows it too (a field that holds only ``MISSING`` besides its type
    does not). The ``TypeError`` names the marker as *words* write it.
    """
    hints = get_type_hints(identity)
    wanted = _type_atoms(hints[attribute])
    held = _type_atoms(held_type)
    if Any in held or object in held:
        return
    gives_none = _allows_none(hints[attribute])
    holds_none = _allows_none(held_type)
    if all(_fits(w, held) for w in wanted) and (holds_none or not gives_none):
        return
    fitting = [
        name
        for name in _identity_field_names(identity)
        if name in hints
        and (atoms := _type_atoms(hints[name]))
        and all(_fits(a, held) for a in atoms)
        and (holds_none or not _allows_none(hints[name]))
    ]
    advice = (
        "Read a field that fits instead: "
        + " or ".join(
            words.fitting.format(name=identity.__name__, accessor=f"lambda i: i.{n}")
            for n in fitting
        )
        if fitting
        else (
            f"No field of {identity.__name__} fits this field's type: change the "
            "field to hold what the identity gives, or read another identity."
        )
    )
    raise TypeError(
        f"{owner} holds {_atoms_text(held)}{' or None' if holds_none else ''}, but "
        f"its {words.marker} reads {identity.__name__}.{attribute}, which can be "
        f"{_atoms_text(wanted)}{' or None' if gives_none else ''}. {words.mismatch} "
        f"{advice}"
    )


def _check_owns_ref(
    cls: type[BaseModel],
    field_name: str,
    fi: FieldInfo,
    marker: OwnsRef[Any],
) -> None:
    """Refuse a field that cannot hold what its ``OwnsRef`` accessor reads.

    The field is the annotated one or, with ``value``, the field that path names:
    its dotted parts are followed from the one model class the field holds, through
    each model's fields. A part that is no field, or a step with no model class to
    follow, raises ``TypeError``. The field found is then checked as
    ``_check_holds`` says, and the refusal names it by the path.
    """
    from .layers import field_kind  # noqa: PLC0415 (layers imports this module)

    owner = f"{cls.__name__}.{field_name}"
    held_type = field_kind(fi).inner_type
    for part in [] if marker.value is None else marker.value.split("."):
        models = [
            a
            for a in _type_atoms(held_type)
            if isinstance(a, type) and issubclass(a, BaseModel)
        ]
        if len(models) != 1 or part not in models[0].model_fields:
            raise TypeError(
                f"{owner}: OwnsRef(value={marker.value!r}) is no path to a field of "
                "what the field holds, so the value a ref row goes with could not "
                "be read. Give the path from this field to the value in field "
                'names, as in value="segment_id".'
            )
        held_type = field_kind(models[0].model_fields[part]).inner_type
    if marker.value is not None:
        owner = f"{owner}.{marker.value}"
    _check_holds(owner, held_type, marker.identity, marker.attribute, _OWNS_REF_WORDS)


def _process_key(fi: FieldInfo, m: KeyField) -> None:
    """Add the key specification for the field's first declaration."""
    if not any(isinstance(marker, KeySpec) for marker in _markers(fi)):
        fi.metadata.append(
            KeySpec(
                m.key_paths,
                alt=m.alt,
                label=m.label,
                fold_case=m.fold_case,
                renames=m.renames,
                lasting=m.lasting,
                alt_form=m.alt_form,
                optional=m.optional,
            )
        )


def _process_identity_marker(
    cls: type[BaseModel],
    field_name: str,
    fi: FieldInfo,
    marker: object,
    already: set[type],
) -> None:
    """Check *marker* when it is an ``OwnsRef``, or the field's first ``Resolvable``.

    A ``Resolvable`` is then processed; nothing is added for an ``OwnsRef``, as
    ``get_owns_ref`` reads the marker itself. It does nothing for any other marker.
    """
    if isinstance(marker, OwnsRef):
        _check_owns_ref(cls, field_name, fi, cast("OwnsRef[Any]", marker))
    elif isinstance(marker, Resolvable) and _ProcessedResolvable not in already:
        resolvable = cast("Resolvable[Any]", marker)
        _check_resolvable(cls, field_name, fi, resolvable)
        fi.metadata.append(
            _ProcessedResolvable(
                identity_type=resolvable.identity_type,
                accessor=resolvable.accessor,
                attribute=resolvable.attribute,
            )
        )
        already.add(_ProcessedResolvable)


def apply_vco_markers(cls: type[BaseModel]) -> None:
    """Scan FieldInfo.metadata for VCO markers.

    The processed results are stored back in metadata.
    """
    needs_rebuild = False
    for field_name, fi in cls.model_fields.items():
        if not fi.exclude and get_ref_only(fi) is not None:
            fi.exclude = True  # a dump leaves it out
            needs_rebuild = True
        # The markers inside a kind count as the field's own; what is processed
        # is appended to the field's metadata, outside the kind.
        markers = _markers(fi)
        already = {type(m) for m in markers}
        for m in markers:
            if isinstance(m, Alias):
                fi.validation_alias = m.key
                fi.serialization_alias = m.key
                needs_rebuild = True
            elif isinstance(m, KeyField):
                _process_key(fi, m)
            else:
                _process_identity_marker(cls, field_name, fi, m, already)
    if needs_rebuild:
        cls.model_rebuild(force=True)
