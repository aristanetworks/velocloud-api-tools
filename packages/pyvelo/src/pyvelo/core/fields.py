"""Field declaration toolkit for VcoModel.

Provides:
- ConfigContext enum
- Annotated validators (NoneIsFalse, NoneIsTrue, NoneIsZero, NoneIsMissing, CoerceInt)
- DefaultingModel for fallback-to-default validation
- Composable Annotated markers (Alias, KeyField, Resolvable, Secret)
"""

from __future__ import annotations

import dataclasses
import difflib
import functools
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
    TypeAdapter,
    ValidationError,
    ValidationInfo,
)

from .field_kind import field_kind

if TYPE_CHECKING:
    from collections.abc import Callable

    from pydantic.fields import FieldInfo


class ConfigContext(StrEnum):
    """The level a configuration is read or written at: an Edge's or a profile's."""

    EDGE = "edge"
    PROFILE = "profile"


def is_union(tp: object) -> bool:
    """Whether *tp* is a ``Union[...]`` or ``X | Y`` type."""
    return get_origin(tp) in (Union, UnionType)  # pyright: ignore[reportDeprecated]


def _markers(field_info: FieldInfo) -> tuple[object, ...]:
    """The markers of a field: its own, and those inside its kind (``field_kind``)."""
    return field_kind(field_info).metadata


def get_key_field(field_info: FieldInfo) -> KeyField | None:
    """The ``KeyField`` a field is marked with, or None."""
    return next((m for m in _markers(field_info) if isinstance(m, KeyField)), None)


def get_resolvable(field_info: FieldInfo) -> _ProcessedResolvable | None:
    """Extract Resolvable info from FieldInfo.metadata, or None."""
    for m in _markers(field_info):
        if isinstance(m, _ProcessedResolvable):
            return m
    return None


def is_secret(field_info: FieldInfo) -> bool:
    """Check if a field is marked with ``Secret``."""
    return any(isinstance(m, Secret) for m in _markers(field_info))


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


class KeyField:
    """Annotated marker: the items of a list field are named by a key.

    Usage: ``segments: Annotated[list[Segment], KeyField("segment.name",
    alt="segment.segment_id")]``

    Each path is a dotted path of python field names. The key is the value at
    the one path, or the tuple of the values at several (a composite key).
    *alt* names a second field that identifies an item on its own (a stable
    ID).
    """

    __slots__: ClassVar[tuple[str, ...]] = ("alt", "key_paths")

    def __init__(self, *key_paths: str, alt: str | None = None) -> None:
        """Raises ``TypeError`` when no key path is given."""
        if not key_paths:
            raise TypeError("KeyField needs at least one key path")
        self.key_paths: tuple[str, ...] = key_paths
        self.alt: str | None = alt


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
class Secret:
    """Annotated marker: the field holds a configuration secret.

    A secret is a password, a key or a community string. The ``data`` of a
    ref row is marked too: it is the data of the object the row refers to,
    which can hold a service's credentials.

    ``hide_secrets`` shows ``***`` in its place; the value itself is read,
    compared and written like any other.

    Usage: ``password: Annotated[str, Secret()] = ""``
    """


@dataclass(frozen=True, slots=True)
class _ProcessedResolvable:
    """Stored in FieldInfo.metadata by apply_vco_markers."""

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


def _process_resolvable(
    cls: type[BaseModel],
    field_name: str,
    fi: FieldInfo,
    marker: Resolvable[Any],
) -> None:
    """Check *marker* and store what it says in the field's metadata."""
    _check_resolvable(cls, field_name, fi, marker)
    fi.metadata.append(
        _ProcessedResolvable(
            identity_type=marker.identity_type,
            accessor=marker.accessor,
            attribute=marker.attribute,
        )
    )


def apply_vco_markers(cls: type[BaseModel]) -> None:
    """Apply the ``Alias`` and ``Resolvable`` markers of the fields of *cls*.

    A field a subclass inherits holds what its base stored, and is not processed again.
    """
    needs_rebuild = False
    for field_name, fi in cls.model_fields.items():
        for m in _markers(fi):
            if isinstance(m, Alias):
                fi.validation_alias = m.key
                fi.serialization_alias = m.key
                needs_rebuild = True
            elif isinstance(m, Resolvable) and get_resolvable(fi) is None:
                _process_resolvable(cls, field_name, fi, cast("Resolvable[Any]", m))
    if needs_rebuild:
        cls.model_rebuild(force=True)
