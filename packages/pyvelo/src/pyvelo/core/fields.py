"""Field declaration toolkit for VcoModel.

Provides:
- Constants and sentinels (CONTEXT_NOT_SET)
- ConfigContext enum and ContextDefaults dataclass
- Normalizer helpers for compact serialization equivalence
- Annotated validators (NoneIsFalse, NoneIsTrue, NoneIsZero, NoneIsMissing, CoerceInt)
- DefaultingModel for fallback-to-default validation
- Composable Annotated markers (Alias, Normalizer, ContextDefault, KeyField,
  Resolvable, RefOnly, Secret); ``EdgeOnly`` and ``ProfileOnly`` are in
  ``layers``, as ``LevelMarker``s
"""

from __future__ import annotations

import dataclasses
import difflib
import functools
import inspect
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from types import UnionType
from typing import (
    TYPE_CHECKING,
    Annotated,
    Any,
    ClassVar,
    Literal,
    NewType,
    TypeAliasType,
    Union,  # pyright: ignore[reportDeprecated]  # get_origin(Optional[X]) is typing.Union
    cast,
    get_args,
    get_origin,
    get_type_hints,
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
from pydantic_core import CoreSchema, core_schema

from .field_kind import Kind, field_kind

if TYPE_CHECKING:
    from pydantic.fields import FieldInfo

CONTEXT_NOT_SET: object = object()  # sentinel for "use field's own default"


class ConfigContext(StrEnum):
    """The level a configuration is read or written at: an Edge's or a profile's."""

    EDGE = "edge"
    PROFILE = "profile"


type NormalizerFn = Callable[[object, ConfigContext | None], object]
"""Canonical normalizer signature: ``(value, active_config_level) -> normalized``."""


@dataclass(frozen=True)
class ContextDefaults:
    """Per-level default overrides.

    Each entry is one of: ``CONTEXT_NOT_SET`` (use the field's own default),
    ``MISSING`` (field is absent at that level), a zero-arg factory, or a value.
    """

    edge: object = CONTEXT_NOT_SET
    profile: object = CONTEXT_NOT_SET

    def for_level(self, level: ConfigContext) -> object:
        """The entry for *level*: ``edge`` for ``EDGE``, else ``profile``."""
        return self.edge if level is ConfigContext.EDGE else self.profile


def is_union(tp: object) -> bool:
    """Whether *tp* is a ``Union[...]`` or ``X | Y`` type."""
    return get_origin(tp) in (Union, UnionType)  # pyright: ignore[reportDeprecated]


def resolve_ctx_default(ctx_default: object) -> object:
    """Invoke callable context defaults (factories like list, dict) to make values."""
    if ctx_default is CONTEXT_NOT_SET or ctx_default is MISSING:
        return ctx_default
    if callable(ctx_default):
        return ctx_default()
    return ctx_default


def _wrap_normalizer(fn: Callable[..., Any]) -> NormalizerFn:
    """Wrap a 1-arg normalizer into the canonical 2-arg (value, ctx) form.

    Inspects the callable's parameter count at registration time so there is
    no runtime overhead per call.
    """
    try:
        sig = inspect.signature(fn)
        nparams = len(sig.parameters)
    except (ValueError, TypeError):
        nparams = 1
    if nparams > 1:
        return fn
    return lambda v, _: fn(v)


@dataclass(frozen=True, slots=True)
class _ProcessedNorm:
    """Stored in FieldInfo.metadata by _apply_vco_markers."""

    fn: NormalizerFn


@dataclass(frozen=True, slots=True)
class _ProcessedCtxDefaults:
    """Stored in FieldInfo.metadata by _apply_vco_markers."""

    defaults: ContextDefaults


def _markers(field_info: FieldInfo) -> tuple[object, ...]:
    """The markers of a field: its own, and those inside its kind (``field_kind``)."""
    return field_kind(field_info).metadata


def get_normalizer(field_info: FieldInfo) -> NormalizerFn | None:
    """Extract processed normalizer from FieldInfo.metadata."""
    for m in _markers(field_info):
        if isinstance(m, _ProcessedNorm):
            return m.fn
    return None


def get_context_defaults(field_info: FieldInfo) -> ContextDefaults | None:
    """Extract processed context defaults from FieldInfo.metadata."""
    for m in _markers(field_info):
        if isinstance(m, _ProcessedCtxDefaults):
            return m.defaults
    return None


def get_key_spec(field_info: FieldInfo) -> KeySpec | None:
    """The ``KeySpec`` of a field marked ``KeyField``, or None."""
    for m in _markers(field_info):
        if isinstance(m, KeySpec):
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


def is_new_item_id(field_info: FieldInfo) -> bool:
    """Check if a field is marked with ``NewItemId``."""
    return any(isinstance(m, NewItemId) for m in _markers(field_info))


def is_secret(field_info: FieldInfo) -> bool:
    """Check if a field is marked with ``Secret``."""
    return any(isinstance(m, Secret) for m in _markers(field_info))


def get_ref_only(field_info: FieldInfo) -> RefOnly | None:
    """The ``RefOnly`` a field is marked with, or None."""
    for m in _markers(field_info):
        if isinstance(m, RefOnly):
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


def Lenient(rewrite: Callable[[Any], Any]) -> BeforeValidator:  # noqa: N802 (an Annotated marker, named like the types it stands beside)
    """Annotated marker: *rewrite* a value on parse, to tolerate a bad one from the VCO.

    Usage: ``lease: Annotated[int, Lenient(lambda v: 86400 if v is None else v)]``
    """
    return BeforeValidator(rewrite)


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

    return BeforeValidator(_validator)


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

    return BeforeValidator(_validator)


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


class LevelMarker:
    """Base of the bare markers ``EdgeOnly`` and ``ProfileOnly`` of ``layers``."""

    kind: ClassVar[Kind]


class Normalizer:
    """Annotated marker: normalizer for compact serialization equivalence."""

    __slots__: ClassVar[tuple[str, ...]] = ("fn",)

    def __init__(self, fn: Callable[..., Any]) -> None:
        """*fn* takes the value, or the value and the active ``ConfigContext``."""
        self.fn: Callable[..., Any] = fn


class ContextDefault:
    """Annotated marker: context-specific defaults."""

    __slots__: ClassVar[tuple[str, ...]] = ("edge", "profile")

    def __init__(
        self, *, edge: Any = CONTEXT_NOT_SET, profile: Any = CONTEXT_NOT_SET
    ) -> None:
        """Each level not given uses the field's own default (``CONTEXT_NOT_SET``)."""
        self.edge: Any = edge
        self.profile: Any = profile


class KeyField:
    """Annotated marker: the items of a list field are named by a key.

    Usage: ``segments: Annotated[list[Segment], KeyField("segment.name",
    alt="segment.segment_id")]``

    Each path is a dotted path of python field names. The key is the value at
    the one path, or the tuple of the values at several (a composite key).
    *alt* names a second field that identifies an item on its own (a stable
    ID). Stored as a ``KeySpec`` (``get_key_spec``).
    """

    __slots__: ClassVar[tuple[str, ...]] = ("alt", "key_paths")

    def __init__(self, *key_paths: str, alt: str | None = None) -> None:
        """Raises ``TypeError`` when no key path is given."""
        if not key_paths:
            raise TypeError("KeyField needs at least one key path")
        self.key_paths: tuple[str, ...] = key_paths
        self.alt: str | None = alt


@dataclass(frozen=True, slots=True)
class KeySpec:
    """How the items of a ``KeyField`` list are named (``get_key_spec``).

    Stored in FieldInfo.metadata by _apply_vco_markers. *paths* are the key's
    paths, one per part; *alt* is the alt key's path, if the list has one. See
    ``KeyField``.
    """

    paths: tuple[str, ...]
    alt: str | None = None


class OverrideFlag:
    """Annotated marker: this boolean field is an override indicator.

    It is true when the edge overrides the containing object: its own values
    apply in place of the profile's.

    Self-contained: automatically implies EdgeOnly (override fields are
    inherently edge-only) and coerces None → False. Fields using this
    marker only need ``Annotated[bool, OverrideFlag]``.
    """


@dataclass(frozen=True, slots=True)
class _ProcessedOverrideFlag:
    """Stored in FieldInfo.metadata by _apply_vco_markers.

    It keeps a field that a subclass inherits from being processed again.
    """


class Resolvable[IdentityT]:
    """Annotated marker: field holds an ID of an identity, which a name can stand for.

    *accessor* reads the ID off an identity of *identity_type*, as the
    registered resolver of that type gives it.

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


def _probe_accessor(identity_type: type, accessor: object) -> str:
    """The name of the one field of *identity_type* that *accessor* reads and returns.

    Any other accessor raises ``TypeError``.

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
    raise TypeError(_probe_refusal(identity_type, accessor, read, problem))


def accessor_field(identity_type: type, accessor: object) -> str | None:
    """The one field of *identity_type* that *accessor* reads and returns, else None."""
    try:
        return _cached_accessor_field(identity_type, accessor)
    except TypeError:
        return _accessor_field(identity_type, accessor)


def _accessor_field(identity_type: type, accessor: object) -> str | None:
    read, problem = _probe_problem(identity_type, accessor)
    return read[0] if problem is None else None


_cached_accessor_field = functools.lru_cache(maxsize=1024)(_accessor_field)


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
    identity_type: type, accessor: object, read: list[str], problem: str
) -> str:
    """The refusal of an accessor that *problem* says is wrong, with one to write.

    The suggested accessor reads the field it read, or the field closest to it, or
    the first field of *identity_type*.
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
        f"Resolvable({name}, accessor) needs an accessor "
        f"that reads one field of {name} and returns it. {problem} An accessor that "
        "does anything else cannot be checked against the type of the field it goes "
        "on, so a name resolved through it could give a value the field refuses. "
        f"Write it as Resolvable({name}, lambda i: i.{suggested})."
    )


@dataclass(frozen=True, slots=True)
class Positional:
    """Annotated marker: order is the only identity of this list's items.

    No field of an item names it.

    Usage: ``nodes: Annotated[list[Node], Positional()]``
    """


@dataclass(frozen=True, slots=True)
class NewItemId:
    """Annotated marker: a UUID the library makes when it builds the item.

    The model's constructor makes it. A parse leaves the field as read: unset
    when the document lacks it.

    Usage: ``id: Annotated[uuid.UUID | MISSING, NewItemId()] = MISSING``
    """


@dataclass(frozen=True, slots=True)
class Secret:
    """Annotated marker: the field holds a configuration secret.

    A secret is a password, a key or a community string. The ``data`` of a
    ref row is marked too: it is the data of the object the row refers to,
    which can hold a service's credentials.

    ``hide_secrets`` shows ``***`` in its place; the value itself is read,
    compared and written like any other.

    Usage: ``password: Annotated[str, Secret()] = ""``
    """


def _ref_only_is_not_read(_value: object) -> object:
    """What a ``RefOnly`` field takes from validated input: the input is not read."""
    return MISSING


@dataclass(frozen=True, slots=True)
class RefOnly:
    """Annotated marker: this field stands for a ref row.

    It is never part of the wire data.

    A dump leaves it out, and validation does not read a key of its name: the
    field stays ``MISSING`` and the key is not kept as an extra. That holds
    for validated input (``model_validate``, a parent's validation of its
    data). A keyword of the constructor and an attribute assignment do set it.
    ``MISSING`` says the module was read without refs, ``None`` says there is
    no row. The ref name is the value of the sibling ``ref`` field of the same
    model; *default* is the name that a value given in one of those ways gives
    a model whose ``ref`` is ``MISSING``. A model with no ``ref`` field has
    nothing to fill, and *default* is not used.

    Code that fills the field from a module's refs does it with
    ``object.__setattr__(model, name, value)``: that sets neither the sibling
    ``ref`` nor ``model_fields_set``.

    Usage: ``service: Annotated[uuid.UUID | None | MISSING,
    RefOnly(default="deviceSettings:authentication")] = MISSING``
    """

    default: str | None = None

    def __get_pydantic_core_schema__(
        self, source: Any, handler: GetCoreSchemaHandler
    ) -> CoreSchema:
        """The field's schema, after a validator that leaves validated input unread."""
        return core_schema.no_info_before_validator_function(
            _ref_only_is_not_read, handler(source)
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


def _absent_at_other_level(field_info: FieldInfo) -> ContextDefaults | None:
    """What makes a field of one layer absent at the other level.

    A field of one layer is of the kind ``EdgeOnly`` or ``ProfileOnly``, and this makes
    it absent as the bare markers do; None for any other field.
    """
    return _absent_for(field_kind(field_info).kind)


def _absent_for(kind: Kind) -> ContextDefaults | None:
    """What makes a field of *kind* absent at the other level; None for other kinds."""
    if kind is Kind.EDGE_ONLY:
        return ContextDefaults(profile=MISSING)
    if kind is Kind.PROFILE_ONLY:
        return ContextDefaults(edge=MISSING)
    return None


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

    It would otherwise fail only when a name resolved to a value the field refuses.

    Each type the identity's attribute allows apart from ``None`` must fit the type
    held inside the field's kind, apart from ``None`` and ``MISSING`` (``Annotated``
    and ``type`` aliases taken apart): it fits when it is one of the field's types, or
    is a class that subclasses one, or is a ``Literal`` value that is an instance of
    one. A ``NewType`` counts as its supertype on both sides. A field that holds
    ``Any`` or ``object`` is not checked at all. An attribute that allows ``None``
    needs a field that allows it too (a field that holds only ``MISSING`` besides its
    type does not).
    """
    identity, attribute = marker.identity_type, marker.attribute
    held_type = field_kind(fi).inner_type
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
            f"Resolvable({identity.__name__}, lambda i: i.{name})" for name in fitting
        )
        if fitting
        else (
            f"No field of {identity.__name__} fits this field's type: change the "
            "field to hold what the identity gives, or read another identity."
        )
    )
    raise TypeError(
        f"{cls.__name__}.{field_name} holds {_atoms_text(held)}"
        f"{' or None' if holds_none else ''}, but its Resolvable reads "
        f"{identity.__name__}.{attribute}, which can be {_atoms_text(wanted)}"
        f"{' or None' if gives_none else ''}. A name resolved through it would give a "
        "value the field refuses, and that would show only when a name is resolved. "
        f"{advice}"
    )


def _process_level_marker(fi: FieldInfo, m: object, already: set[type]) -> bool:
    """Process *m* when it is ``EdgeOnly``, ``ProfileOnly``, a normalizer or a default.

    The normalizer is a ``Normalizer`` and the default a ``ContextDefault``.
    Whether *m* was processed: one of them is not when a marker of its kind was
    processed before it (the first marker of a kind wins).
    """
    if (
        isinstance(m, type)
        and issubclass(m, LevelMarker)
        and _ProcessedCtxDefaults not in already
        and (absent := _absent_for(m.kind)) is not None
    ):
        fi.metadata.append(_ProcessedCtxDefaults(absent))
        already.add(_ProcessedCtxDefaults)
        return True
    if isinstance(m, Normalizer) and _ProcessedNorm not in already:
        fi.metadata.append(_ProcessedNorm(_wrap_normalizer(m.fn)))
        already.add(_ProcessedNorm)
        return True
    if isinstance(m, ContextDefault) and _ProcessedCtxDefaults not in already:
        fi.metadata.append(
            _ProcessedCtxDefaults(ContextDefaults(edge=m.edge, profile=m.profile))
        )
        already.add(_ProcessedCtxDefaults)
        return True
    return False


def _process_flag_marker(fi: FieldInfo, m: object, already: set[type]) -> None:
    """Process *m* when it is the field's first ``KeyField`` or ``OverrideFlag``."""
    if isinstance(m, KeyField) and KeySpec not in already:
        fi.metadata.append(KeySpec(m.key_paths, alt=m.alt))
        already.add(KeySpec)
    elif (
        isinstance(m, OverrideFlag)
        or (isinstance(m, type) and issubclass(m, OverrideFlag))
    ) and _ProcessedOverrideFlag not in already:
        fi.metadata.append(_ProcessedOverrideFlag())
        already.add(_ProcessedOverrideFlag)
        if _ProcessedCtxDefaults not in already:
            fi.metadata.append(_ProcessedCtxDefaults(ContextDefaults(profile=MISSING)))
            already.add(_ProcessedCtxDefaults)
        fi.metadata.append(Lenient(_none_to_false))


def _process_resolvable(
    cls: type[BaseModel],
    field_name: str,
    fi: FieldInfo,
    marker: Resolvable[Any],
    already: set[type],
) -> None:
    """Check and process *marker* when it is the field's first ``Resolvable``."""
    if _ProcessedResolvable in already:
        return
    _check_resolvable(cls, field_name, fi, marker)
    fi.metadata.append(
        _ProcessedResolvable(
            identity_type=marker.identity_type,
            accessor=marker.accessor,
            attribute=marker.attribute,
        )
    )
    already.add(_ProcessedResolvable)


def apply_vco_markers(cls: type[BaseModel]) -> None:
    """Scan FieldInfo.metadata for VCO markers.

    The processed results are stored back in metadata.
    """
    needs_rebuild = False
    _processed_types = (
        _ProcessedNorm,
        _ProcessedCtxDefaults,
        KeySpec,
        _ProcessedOverrideFlag,
        _ProcessedResolvable,
    )
    for field_name, fi in cls.model_fields.items():
        if not fi.exclude and get_ref_only(fi) is not None:
            fi.exclude = True  # a dump leaves it out
            needs_rebuild = True
        # The markers inside a kind count as the field's own; what is processed
        # is appended to the field's metadata, outside the kind.
        markers = _markers(fi)
        already = {type(m) for m in markers if isinstance(m, _processed_types)}
        absent = _absent_at_other_level(fi)
        if absent is not None and _ProcessedCtxDefaults not in already:
            fi.metadata.append(_ProcessedCtxDefaults(absent))
            already.add(_ProcessedCtxDefaults)
        for m in markers:
            if isinstance(m, Alias):
                fi.validation_alias = m.key
                fi.serialization_alias = m.key
                needs_rebuild = True
            elif isinstance(m, Resolvable):
                resolvable = cast("Resolvable[Any]", m)
                _process_resolvable(cls, field_name, fi, resolvable, already)
            elif not _process_level_marker(fi, m, already):
                _process_flag_marker(fi, m, already)
    if needs_rebuild:
        cls.model_rebuild(force=True)
