"""``VcoModelBase``, the helpers that read a model's fields, and utility types.

Provides:
- ``VcoModelBase`` with compact and context-aware serialization
- ``walk_fields``: the one walk over the fields of a model and the models below it.
  It goes through sub-models, lists of models (an item of a keyed list is named by
  its ``Key``, any other by its position) and maps of models (by key). The fields
  below an item of the root's ``segments`` come with that item as their ``segment``
- ContextView / ContextFieldInfo for field metadata introspection
- Utility types

Terminology:

config level
    The active :class:`ConfigContext` (EDGE or PROFILE). It comes from a
    pydantic ``context={"config_level": ...}`` or from the model's own
    ``config_context`` (set by ``for_context`` / ``for_edge`` / ``for_profile``).
    Field markers (``EdgeOnly``, ``ContextDefault``, ...) make a field absent
    or change its default at a given level.

compact form
    A dump (``model_dump(context={"compact": True})``) that leaves out fields
    that are MISSING, absent at the config level, or equal to their default.
"""

from __future__ import annotations

import datetime as dt
import functools
import re
import sys
import types
import uuid
from collections.abc import (
    Callable,
    Collection,
    Iterable,
    Iterator,
    Mapping,
)
from contextvars import ContextVar
from dataclasses import dataclass
from enum import Enum, IntEnum, auto
from typing import (
    TYPE_CHECKING,
    Annotated,
    Any,
    ClassVar,
    Final,
    Literal,
    Protocol,
    Self,
    TypeIs,
    Union,  # pyright: ignore[reportDeprecated]
    cast,
    get_args,
    get_origin,
    override,
)

from pydantic import (
    MISSING,
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    PrivateAttr,
    SerializationInfo,
    SerializerFunctionWrapHandler,
    model_serializer,
)
from pydantic.alias_generators import to_camel
from pydantic_core import PydanticUndefined

from .field_kind import field_kind
from .fields import (
    CONTEXT_NOT_SET,
    ConfigContext,
    NormalizerFn,
    apply_vco_markers,
    get_context_defaults,
    get_key_spec,
    get_normalizer,
    is_new_item_id,
    is_positional,
    ref_only_defaults,
    resolve_ctx_default,
)
from .narrowing import is_dict, is_list, is_mapping
from .owned import Owned, unwrap
from .path import (
    Key,
    KeyScalar,
    KeyValue,
    Path,
)

if TYPE_CHECKING:
    from pydantic.fields import FieldInfo


_HEX_OCTET: Final = "[0-9A-Fa-f]{2}"
MAC_ADDRESS: Final = re.compile(rf"^{_HEX_OCTET}(:{_HEX_OCTET}){{5}}$")
"""A MAC address: six colon-separated hex octets, such as 00:00:5e:00:53:01."""
HEX_OCTETS: Final = re.compile(rf"{_HEX_OCTET}(:{_HEX_OCTET})*")
"""One or more colon-separated hex octets, such as 0a:0b:0c."""

type JsonObject = dict[str, object]
"""A JSON object: a dump, a pydantic context, ..."""


class IdentityLookup(Protocol):
    """What finds a loaded identity by one of its IDs.

    Satisfied by ``pyvelo.resolvers.base.ResolverRegistry``.
    """

    def lookup_by[T](
        self, identity_type: type[T], accessor: Callable[[T], object], value: object, /
    ) -> T:
        """The first loaded *identity_type* whose *accessor* gives *value*."""
        ...

    def identities[T](self, identity_type: type[T], /) -> Collection[T]:
        """The loaded identities of *identity_type*; empty when none are loaded."""
        ...


def aware_time(value: object) -> dt.datetime | None:
    """The time an ISO 8601 string with an offset names, else None."""
    if not isinstance(value, str):
        return None
    try:
        parsed = dt.datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _is_vco_model_type(tp: object) -> TypeIs[type[VcoModelBase]]:
    return isinstance(tp, type) and issubclass(tp, VcoModelBase)


def _field_value(obj: object, name: str) -> object:
    """``getattr`` typed ``object`` instead of ``Any``."""
    value: object = getattr(obj, name)
    return value


def _level_from_context(context: object) -> ConfigContext | None:
    """Read ``config_level`` from a pydantic validation or serialization context."""
    level = context.get("config_level") if is_mapping(context) else None
    return level if isinstance(level, ConfigContext) else None


def _field_alias(field_info: FieldInfo, python_name: str) -> str:
    """Get the field's serialization key.

    Falls back to the camelCase alias_generator.
    """
    if field_info.serialization_alias is not None:
        return field_info.serialization_alias
    if field_info.alias is not None:
        return field_info.alias
    return to_camel(python_name)


# ---------------------------------------------------------------------------
# Defaults at a config level
# ---------------------------------------------------------------------------


class _DefaultSource(Enum):
    ABSENT = auto()
    """The field does not exist at this config level."""
    CONTEXT = auto()
    """A ContextDefault for this level overrides the field's default."""
    FIELD = auto()
    """The field's own default applies."""


@dataclass(frozen=True, slots=True)
class _EffectiveDefault:
    source: _DefaultSource
    value: object
    """``MISSING`` for ABSENT, the resolved context default for CONTEXT, or
    ``FieldInfo.default`` for FIELD (``PydanticUndefined`` if the field has none,
    which includes fields that only have a default_factory)."""


def _context_default_entry(
    field_info: FieldInfo, level: ConfigContext | None
) -> object:
    """Get the field's raw ContextDefaults entry for *level*. Factories are not called.

    Returns ``MISSING`` (absent at this level), a value or factory, or
    ``CONTEXT_NOT_SET`` when there is no level, no marker, or no entry for it.
    """
    if level is None:
        return CONTEXT_NOT_SET
    ctx_defaults = get_context_defaults(field_info)
    if ctx_defaults is None:
        return CONTEXT_NOT_SET
    return ctx_defaults.for_level(level)


def _effective_default(
    field_info: FieldInfo, level: ConfigContext | None
) -> _EffectiveDefault:
    """Work out what the field defaults to at *level*."""
    entry = _context_default_entry(field_info, level)
    if entry is MISSING:
        return _EffectiveDefault(_DefaultSource.ABSENT, MISSING)
    if entry is not CONTEXT_NOT_SET:
        return _EffectiveDefault(_DefaultSource.CONTEXT, resolve_ctx_default(entry))
    field_default: object = field_info.default
    return _EffectiveDefault(_DefaultSource.FIELD, field_default)


def _is_context_absent(
    value: object, field_info: FieldInfo, level: ConfigContext | None
) -> bool:
    """True if the value is MISSING or the field does not exist at *level*."""
    return value is MISSING or _context_default_entry(field_info, level) is MISSING


def _field_default(field_info: FieldInfo) -> object:
    """Get the field's static default or a new default_factory value.

    Returns ``PydanticUndefined`` if the field has neither, or if its
    factory needs validated data.
    """
    static_default: object = field_info.default
    if static_default is not PydanticUndefined:
        return static_default
    if (
        field_info.default_factory is None
        or field_info.default_factory_takes_validated_data
    ):
        return PydanticUndefined
    produced: object = field_info.get_default(call_default_factory=True)
    return produced


def _equal_after_normalizing(
    a: object, b: object, norm: NormalizerFn | None, level: ConfigContext | None
) -> bool:
    """Compare two values, running the normalizer on both first if there is one.

    Values that cannot be normalized or compared count as not equal.
    """
    try:
        equal = norm(a, level) == norm(b, level) if norm is not None else a == b
    except (TypeError, ValueError):
        return False
    return equal


def _matches_field_default(value: object, field_info: FieldInfo) -> bool:
    """Check if value equals the field's own default (static or factory-produced).

    No config level is active on this path, so the normalizer gets ``None``.
    """
    default = _field_default(field_info)
    if default is PydanticUndefined:
        return False
    if _equal_after_normalizing(value, default, get_normalizer(field_info), None):
        return True
    # VcoModels that store the same state in different forms can compare
    # unequal. Their compact dumps remove those differences.
    if isinstance(value, VcoModelBase) and isinstance(default, VcoModelBase):
        return _compact_dump(
            value, by_alias=False, inherited_level=None
        ) == _compact_dump(default, by_alias=False, inherited_level=None)
    return False


def _should_omit_field(
    value: object, field_info: FieldInfo, level: ConfigContext | None
) -> bool:
    """Decide whether compact serialization leaves a field out.

    The field is left out if, checked in this order:
    1. the value is MISSING
    2. the field is absent at *level*
    3. the value equals the effective default at *level* (normalizer applied
       when present)
    """
    if value is MISSING:
        return True
    default = _effective_default(field_info, level)
    match default.source:
        case _DefaultSource.ABSENT:
            return True
        case _DefaultSource.CONTEXT:
            norm = get_normalizer(field_info)
            return _equal_after_normalizing(value, default.value, norm, level)
        case _DefaultSource.FIELD:
            return _matches_field_default(value, field_info)


# ---------------------------------------------------------------------------
# Compact serialization
# ---------------------------------------------------------------------------


def _compact_dump(
    model: VcoModelBase, *, by_alias: bool, inherited_level: ConfigContext | None
) -> JsonObject:
    """Dump *model* in compact form.

    The config level is *inherited_level* (from the caller's context or an
    enclosing model) if given, else the model's own. Nested models use the
    same level.
    """
    level = inherited_level if inherited_level is not None else model.config_context

    result: JsonObject = {}
    ref_only = type(model)._ref_only_fields  # pyright: ignore[reportPrivateUsage]
    for name, field_info in type(model).model_fields.items():
        if ref_only and name in ref_only:
            continue  # it stands for a ref row, not for data
        value = unwrap(_field_value(model, name))
        if _should_omit_field(value, field_info, level):
            continue
        key = _field_alias(field_info, name) if by_alias else name
        result[key] = _compact_value(value, by_alias=by_alias, level=level)

    extra: Mapping[str, object] = model.model_extra or {}
    for key, value in extra.items():
        result[key] = _compact_value(value, by_alias=by_alias, level=level)
    return model._finish_dump(  # pyright: ignore[reportPrivateUsage]
        result,
        by_alias=by_alias,
        compact_value=lambda value: _compact_value(
            value, by_alias=by_alias, level=level
        ),
    )


def _compact_value(
    value: object, *, by_alias: bool, level: ConfigContext | None
) -> object:
    """Compact a field value, recursing into VcoModels, lists and dicts."""
    if isinstance(value, VcoModelBase):
        return _compact_dump(value, by_alias=by_alias, inherited_level=level)
    if isinstance(value, BaseModel):
        return value.model_dump(by_alias=by_alias)
    if is_list(value):
        return [_compact_value(v, by_alias=by_alias, level=level) for v in value]
    if is_dict(value):
        return {
            k: _compact_value(v, by_alias=by_alias, level=level)
            for k, v in value.items()
        }
    return value


def same_state(a: object, b: object) -> bool:
    """Whether *a* and *b* hold the same state: equal, or equal once compacted.

    Models compare unequal by their private state, the config level among it
    (``for_profile()`` sets it on a model and every model inside), and by the
    form they hold the same state in; the compact dump removes those.
    """
    return a == b or _compact_value(a, by_alias=False, level=None) == _compact_value(
        b, by_alias=False, level=None
    )


def _propagate_context(value: object, level: ConfigContext) -> None:
    """Set the config level on every VcoModel inside *value*, at any depth."""
    if isinstance(value, VcoModelBase):
        _ = value.for_context(level)
    elif isinstance(value, Owned):
        _propagate_context(value.stored, level)  # pyright: ignore[reportUnknownMemberType]
    elif is_list(value):
        for item in value:
            _propagate_context(item, level)
    elif is_dict(value):
        for item in value.values():
            _propagate_context(item, level)


# ---------------------------------------------------------------------------
# RefOnly fields
# ---------------------------------------------------------------------------

_REF_FIELD: Final = "ref"
"""The field that holds the ref name of its model's ``RefOnly`` field."""

_REF_FILLING_HOOKS: set[Callable[..., object]] = set()
"""The hooks ``_install_ref_filling`` put on classes.

They are kept to tell them from a class's own.
"""


def _fill_ref(model: VcoModelBase, name: str) -> None:
    """Give *model* the default ref name of its ``RefOnly`` field *name*.

    It does so if the field holds a value and *model* has no ``ref``.

    A value is anything but ``None`` and ``MISSING``. The ref name is that of
    the sibling field ``ref``; a model with none, and a marker with no default,
    have nothing to fill.
    """
    default = type(model)._ref_only_fields[name]  # pyright: ignore[reportPrivateUsage]
    if default is None or _REF_FIELD not in type(model).model_fields:
        return
    value = _field_value(model, name)
    if (
        value is None
        or value is MISSING
        or _field_value(model, _REF_FIELD) is not MISSING
    ):
        return
    setattr(model, _REF_FIELD, default)


def _install_ref_filling(cls: type[VcoModelBase]) -> None:  # noqa: C901 (existing: split it when it next changes)
    """Make the ways to set a ``RefOnly`` field fill the ``ref``.

    Assignment and a constructor keyword each set the field and fill the ``ref``.

    Each is a hook put on *cls* itself, and only on a class that has such a field: the
    base class pays nothing, for the instances of every other class. A keyword of the
    constructor (``__init__``) sets it as an assignment does; validated input
    (``model_validate``, a parent's validation of its data) does not read it.
    """
    previous_setattr = cls.__setattr__
    if previous_setattr not in _REF_FILLING_HOOKS:

        def setattr_filling_ref(self: VcoModelBase, name: str, value: object) -> None:
            previous_setattr(self, name, value)
            if name in type(self)._ref_only_fields:  # pyright: ignore[reportPrivateUsage]
                _fill_ref(self, name)

        _REF_FILLING_HOOKS.add(setattr_filling_ref)
        cls.__setattr__ = setattr_filling_ref

    previous_post_init = cls.model_post_init
    if previous_post_init not in _REF_FILLING_HOOKS:

        def post_init_unsetting_ref_only(
            self: VcoModelBase, validation_context: object, /
        ) -> None:
            previous_post_init(self, validation_context)
            for name in type(self)._ref_only_fields:  # pyright: ignore[reportPrivateUsage]
                # The key was not read, so it did not set the field.
                self.__pydantic_fields_set__.discard(name)

        _REF_FILLING_HOOKS.add(post_init_unsetting_ref_only)
        cls.model_post_init = post_init_unsetting_ref_only

    previous_init = cls.__init__
    if previous_init not in _REF_FILLING_HOOKS:

        def init_taking_ref_only(self: VcoModelBase, /, **data: object) -> None:
            ref_only = type(self)._ref_only_fields  # pyright: ignore[reportPrivateUsage]
            keys = type(self)._ref_only_keys  # pyright: ignore[reportPrivateUsage]
            given = {name: data.pop(key) for key, name in keys.items() if key in data}
            previous_init(self, **data)
            for name in ref_only:
                if name in given:
                    setattr(self, name, given[name])

        # A subclass inherits this hook. Pydantic validates through an
        # ``__init__`` that is not its own base one (``__pydantic_custom_init__``),
        # and that call would read the keys of validated input. The hook
        # keeps the base mark of the init it wraps, as ``BaseModel.__init__`` has it.
        init_taking_ref_only.__pydantic_base_init__ = getattr(  # pyright: ignore[reportFunctionMemberAccess]
            previous_init, "__pydantic_base_init__", False
        )
        _REF_FILLING_HOOKS.add(init_taking_ref_only)
        cls.__init__ = init_taking_ref_only  # pyright: ignore[reportAttributeAccessIssue]


# ---------------------------------------------------------------------------
# VcoModelBase
# ---------------------------------------------------------------------------


def _register_parametrization(cls: type[BaseModel]) -> None:
    """Make a parametrized generic model findable by pickle.

    ``Data[Edge]`` is a class made when it is first written, named
    ``Data[Edge]`` and found nowhere, so an instance of it, or a plan or an
    error that holds the class, cannot be pickled. It is put in the module of
    the generic class under that name, which is where pickle looks.
    """
    metadata = cls.__pydantic_generic_metadata__
    if metadata["origin"] is None or metadata["parameters"]:
        return
    module = sys.modules.get(cls.__module__)
    if module is not None:
        _ = module.__dict__.setdefault(cls.__qualname__, cls)


def _models_in(values: Iterable[object]) -> Iterator[VcoModelBase]:
    """Each model in *values*, through lists and dict values."""
    for value in values:
        if isinstance(value, VcoModelBase):
            yield value
        elif isinstance(value, list):
            yield from _models_in(cast("Iterable[object]", value))
        elif isinstance(value, dict):
            yield from _models_in(cast("Iterable[object]", value.values()))


_READ_COPIES: ContextVar[list[VcoModelBase] | None] = ContextVar(
    "_READ_COPIES", default=None
)
"""The copies a constructor's validation made of models its data holds."""


def note_read_copy(value: object) -> None:
    """Say that *value* is the copy of a model, or of a list of them, the caller read.

    An ``Owned`` given to a constructor is stored as a copy, so the model it
    holds is not the one in the data. The constructor leaves the models in a
    noted copy as they are, as it does the models it was given. It does nothing
    outside a constructor of a model that holds a ``NewItemId`` field.
    """
    noted = _READ_COPIES.get()
    if noted is not None:
        noted.extend(_models_in((value,)))


class VcoModelBase(BaseModel):
    """The base of every VCO model: python field names, camelCase on the wire.

    A model validates by either name and dumps by alias. A dump leaves out the
    fields absent at the config level (the pydantic context's ``config_level``, or
    the model's own from ``for_context``), and a compact dump
    (``context={"compact": True}``) leaves out MISSING and default values too.
    Models derive from ``model.VcoModel``.
    """

    model_config: ClassVar[ConfigDict] = ConfigDict(
        alias_generator=to_camel,
        use_enum_values=True,
        serialize_by_alias=True,
        validate_by_alias=True,
        validate_by_name=True,
        hide_input_in_errors=True,
    )

    _config_context: ConfigContext | None = PrivateAttr(default=None)
    _ref_only_fields: ClassVar[Mapping[str, str | None]] = types.MappingProxyType({})
    _ref_only_keys: ClassVar[Mapping[str, str]] = types.MappingProxyType({})
    """The keys that name a ``RefOnly`` field, each with the field.

    A field is named by its python name and by its alias.
    """

    def __init__(self, /, **data: Any) -> None:
        """Build the model from *data*.

        It makes the ID of each ``NewItemId`` field. A model passed in *data*
        (in a list or a dict, or in an ``Owned``) is kept as it is. Validation
        of a document does not come through here.
        """
        if not _holds_new_item_id(type(self)):
            super().__init__(**data)
            return

        copies: list[VcoModelBase] = []
        token = _READ_COPIES.set(copies)
        try:
            super().__init__(**data)
        finally:
            _READ_COPIES.reset(token)
        read = [*_models_in(data.values()), *copies]
        fill_new_item_ids(self, keep=new_item_id_models(read))

    # A parse (model_validate, and the validation of a nested dict) must not run the
    # constructor's fill; pydantic skips an __init__ it knows as the base one.
    __init__.__pydantic_base_init__ = True  # pyright: ignore[reportFunctionMemberAccess]

    @override
    def model_post_init(self, validation_context: object, /) -> None:
        level = _level_from_context(validation_context)
        if level is not None:
            self._config_context = level

    @override
    @classmethod
    def __pydantic_on_complete__(cls) -> None:
        super().__pydantic_on_complete__()
        _register_parametrization(cls)
        cls._alias_map.cache_clear()
        apply_vco_markers(cls)
        cls._ref_only_fields = types.MappingProxyType(ref_only_defaults(cls))
        cls._ref_only_keys = types.MappingProxyType(
            {
                key: name
                for name in cls._ref_only_fields
                for key in {name, _field_alias(cls.model_fields[name], name)}
            }
        )
        if cls._ref_only_fields:
            _install_ref_filling(cls)

    @property
    def config_context(self) -> ConfigContext | None:
        """The config level set on this instance, if any."""
        return self._config_context

    def for_context(self, ctx: ConfigContext) -> Self:
        """Set config context on this model and all nested VcoModel instances."""
        self._config_context = ctx
        for name in type(self).model_fields:
            _propagate_context(_field_value(self, name), ctx)
        extra: Mapping[str, object] = self.model_extra or {}
        for value in extra.values():
            _propagate_context(value, ctx)
        return self

    def for_edge(self) -> Self:
        """Shorthand for ``for_context(ConfigContext.EDGE)``."""
        return self.for_context(ConfigContext.EDGE)

    def for_profile(self) -> Self:
        """Shorthand for ``for_context(ConfigContext.PROFILE)``."""
        return self.for_context(ConfigContext.PROFILE)

    @model_serializer(mode="wrap")
    def _serialize(
        self, handler: SerializerFunctionWrapHandler, info: SerializationInfo
    ) -> JsonObject:
        context: object = info.context
        context_level = _level_from_context(context)
        # info.by_alias is typed bool, but pydantic passes None when the caller
        # didn't set by_alias. The two modes treat None differently (see below).
        if is_mapping(context) and "compact" in context:
            # Compact dumps use python names unless by_alias=True is passed.
            return _compact_dump(
                self,
                by_alias=info.by_alias is True,
                inherited_level=context_level,
            )

        dumped: JsonObject = handler(self)

        # Full dump: drop fields that are absent at the active level, but keep
        # every other value, defaults included. Unlike compact mode, nested
        # models don't inherit this model's level; pydantic serializes them
        # with the same context, and each one falls back to its own level.
        level = context_level if context_level is not None else self.config_context
        # Full dumps follow model_config (serialize_by_alias=True) unless
        # by_alias=False is passed.
        by_alias = info.by_alias is not False
        dumped = self._finish_dump(dumped, by_alias=by_alias, compact_value=None)
        if level is None:
            return dumped

        for name, field_info in type(self).model_fields.items():
            if _is_context_absent(unwrap(_field_value(self, name)), field_info, level):
                key = _field_alias(field_info, name) if by_alias else name
                _ = dumped.pop(key, None)
        return dumped

    def _finish_dump(
        self,
        dumped: JsonObject,
        *,
        by_alias: bool,
        compact_value: Callable[[object], object] | None,
    ) -> JsonObject:
        """The last step of a dump of this model, full or compact.

        A subclass changes *dumped* here.

        *dumped* has the keys of the fields as ``by_alias`` says. A full dump
        holds each field as pydantic serialized it. A compact one holds each
        field as the model has it; *compact_value* compacts a value (nested
        models, lists and dicts included) as the dump does, and is ``None``
        for a full dump.
        """
        del by_alias, compact_value
        return dumped

    @classmethod
    def compact_load(cls, data: Mapping[str, object]) -> Self:
        """Hydrate a model from compact form, filling defaults."""
        return cls.model_validate(data)

    @classmethod
    def context(cls, config_context: ConfigContext) -> ContextView:
        """Get a context-specific view of field metadata."""
        return ContextView(cls, config_context)

    @classmethod
    @functools.cache
    def _alias_map(cls) -> dict[str, str]:
        """Map each accepted input key to its python field name. Cached per class.

        Accepted keys: the python name, its aliases, and its camelCase form.
        """
        return _field_names_by_key(cls.model_fields)


# ---------------------------------------------------------------------------
# Annotation introspection
# ---------------------------------------------------------------------------

_UNION_ORIGINS = (Union, types.UnionType)  # pyright: ignore[reportDeprecated]


def _union_members(annotation: object) -> tuple[object, ...]:
    """Get the members of a Union annotation, or ``(annotation,)`` if it isn't one."""
    # On Python < 3.14, ``typing.Union[...]`` and PEP 604 ``X | Y`` have
    # distinct origins. ``T | MISSING`` produces a ``typing.Union`` because
    # MISSING is a sentinel instance rather than a class.
    if get_origin(annotation) in _UNION_ORIGINS:
        return get_args(annotation)
    return (annotation,)


def _unwrap_annotated(tp: object) -> object:
    """Strip ``Annotated[...]`` wrappers, returning the underlying type."""
    while get_origin(tp) is Annotated:
        tp = get_args(tp)[0]
    return tp


def _held_type(fi: FieldInfo) -> object:
    """The type a field holds: its annotation, or the type inside its kind.

    The kind is the one ``field_kind`` finds.

    ``FieldInfo.annotation`` of a converted field is the carrier, so every
    reader of a field's type reads it here.
    """
    return field_kind(fi).inner_type


def _field_names_by_key(fields: Mapping[str, FieldInfo]) -> dict[str, str]:
    """Map each input key that names one of *fields* to its python name.

    The keys: the python name, its aliases, and its camelCase form.
    """
    names: dict[str, str] = {}
    for python_name, fi in fields.items():
        names[python_name] = python_name
        if fi.serialization_alias:
            names[fi.serialization_alias] = python_name
        if isinstance(fi.validation_alias, str):
            names[fi.validation_alias] = python_name
        names[to_camel(python_name)] = python_name
    return names


type ListKind = Literal["keyed", "value", "positional", "undeclared", "untyped", "map"]
"""How the items of a list field are told apart (``list_kind``).

``"undeclared"`` is a list of models with neither ``KeyField`` nor
``Positional()``.
"""


def _is_model_members(members: Iterable[object]) -> bool:
    """True if *members* is non-empty and every one is a VcoModel class."""
    kept = list(members)
    return bool(kept) and all(_is_vco_model_type(m) for m in kept)


def _members_without_missing_and_none(annotation: object) -> list[object]:
    """The union members of *annotation* as written.

    ``MISSING`` and ``None`` are left out.
    """
    return [
        inner
        for member in _union_members(_unwrap_annotated(annotation))
        for inner in [_unwrap_annotated(member)]
        if inner is not MISSING and inner is not type(None)
    ]


def wire_name(model: type[VcoModelBase], name: str) -> str:
    """The JSON key field *name* of *model* is written under.

    Raises ``ValueError`` if *model* has no field of that name.
    """
    field_info = model.model_fields.get(name)
    if field_info is None:
        raise ValueError(f"{model.__name__} has no field '{name}'")
    return _field_alias(field_info, name)


def python_name(model: type[VcoModelBase], key: str) -> str | None:
    """The python name of the field of *model* that *key* names, or None.

    *key* is any key a model accepts for a field: its python name, an alias,
    or its camelCase form. This is the mapping *model* has (``_alias_map``).
    """
    return model._alias_map().get(key)  # pyright: ignore[reportPrivateUsage]


def field_models(field_info: FieldInfo) -> tuple[type[VcoModelBase], ...]:
    """Every ``VcoModel`` class the value of a field can hold, in the order written.

    The field's own class, the classes of the items of a list, the classes of
    the values of a map and the variants of a union, each once. ``MISSING``,
    ``None`` and plain types add nothing, so a field of plain values gives an
    empty tuple.
    """
    found: dict[type[VcoModelBase], None] = {}
    _collect_models(_held_type(field_info), found)
    return tuple(found)


def _collect_models(annotation: object, found: dict[type[VcoModelBase], None]) -> None:
    """Add to *found* the ``VcoModel`` classes *annotation* is made of, in order."""
    annotation = _unwrap_annotated(annotation)
    if _is_vco_model_type(annotation):
        _ = found.setdefault(annotation)
    elif get_origin(annotation) in (*_UNION_ORIGINS, list, dict, tuple):
        for member in get_args(annotation):
            _collect_models(member, found)


def list_kind(field_info: FieldInfo) -> ListKind | None:  # noqa: C901 (existing: split it when it next changes)
    """How a list field's items are told apart, or None if it is not a list.

    A ``dict`` of models is ``"map"``. Of lists: ``"keyed"`` has a
    ``KeyField``, ``"positional"`` has ``Positional()``, ``"undeclared"`` is a
    list of models with neither, ``"value"`` is a list of ``str`` or ``int``,
    ``"untyped"`` is any other list. ``MISSING`` and ``None`` in a union are
    set aside.
    """
    is_dict_of_models = False
    has_list = False
    element_kind: Literal["model", "value", "other"] = "other"
    for member in _members_without_missing_and_none(_held_type(field_info)):
        origin = get_origin(member)
        args = get_args(member)
        if origin is dict and len(args) == 2:  # noqa: PLR2004  # dict[K, V] has two type arguments
            value_members = _members_without_missing_and_none(args[1])
            is_dict_of_models = is_dict_of_models or _is_model_members(value_members)
        elif member is list or origin is list:
            has_list = True
            element_members = _members_without_missing_and_none(args[0]) if args else []
            if _is_model_members(element_members):
                element_kind = "model"
            elif element_members and all(m is str or m is int for m in element_members):
                element_kind = "value"
    if is_dict_of_models and not has_list:
        return "map"
    if not has_list:
        return None
    if get_key_spec(field_info) is not None:
        return "keyed"
    if is_positional(field_info):
        return "positional"
    if element_kind == "model":
        return "undeclared"
    return "value" if element_kind == "value" else "untyped"


# ---------------------------------------------------------------------------
# Context introspection
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ContextFieldInfo:
    """Context-specific metadata for a single field."""

    name: str
    is_present: bool
    default: object
    """The context default, the field's own static default (``PydanticUndefined``
    if it has none), or ``MISSING`` when the field is absent at this level."""
    field_info: FieldInfo


class ContextView:
    """Attribute-access proxy for context-specific field metadata."""

    def __init__(
        self, model_cls: type[VcoModelBase], config_context: ConfigContext
    ) -> None:
        """A view of the fields of *model_cls* at *config_context*, read as asked."""
        self._model_cls: type[VcoModelBase] = model_cls
        self._context: ConfigContext = config_context
        self._cache: dict[str, ContextFieldInfo] = {}

    def _resolve(self, name: str) -> ContextFieldInfo:
        if name in self._cache:
            return self._cache[name]
        fields = self._model_cls.model_fields
        if name not in fields:
            raise AttributeError(f"{self._model_cls.__name__} has no field '{name}'")
        fi = fields[name]
        default = _effective_default(fi, self._context)
        info = ContextFieldInfo(
            name=name,
            is_present=default.source is not _DefaultSource.ABSENT,
            default=default.value,
            field_info=fi,
        )
        self._cache[name] = info
        return info

    def __getattr__(self, name: str) -> ContextFieldInfo:
        """The field *name* at this view's level; a name starting ``_`` raises."""
        if name.startswith("_"):
            raise AttributeError(name)
        return self._resolve(name)

    def __iter__(self) -> Iterator[tuple[str, ContextFieldInfo]]:
        """Each field's name and its metadata at this level, in field order."""
        for name in self._model_cls.model_fields:
            yield name, self._resolve(name)


# ---------------------------------------------------------------------------
# Utility types
# ---------------------------------------------------------------------------


class Tinyint(IntEnum):
    """A VCO flag sent as 0 or 1."""

    ZERO = 0
    ONE = 1


EPOCH: Final[dt.datetime] = dt.datetime.fromtimestamp(0, dt.UTC)


def check_time_is_never(timestamp: object) -> object:
    """Map VCO's "never" timestamp (``0000-00-00 00:00:00``) to the Unix epoch."""
    if isinstance(timestamp, str) and timestamp.startswith("0000-00-00 00:00:00"):
        return EPOCH

    # VCO's shared js_date_formats schema also accepts the JavaScript/HTTP
    # representation, for example "Thu Sep 10 2026 21:40:51 GMT+0000 (UTC)".
    # Convert it to the same aware datetime representation used for ISO input.
    if isinstance(timestamp, str):
        date_part, separator, timezone_label = timestamp.rpartition(" (")
        timezone_name = timezone_label[:-1] if timezone_label.endswith(")") else ""
        if separator and timezone_name.replace("_", "").isalnum():
            try:
                return dt.datetime.strptime(date_part, "%a %b %d %Y %H:%M:%S GMT%z")
            except ValueError:
                pass

    return timestamp


type VcoTimestamp = Annotated[AwareDatetime, BeforeValidator(check_time_is_never)]


def missing_or[T, D](value: T | MISSING, default: D) -> T | D:  # ty: ignore[invalid-type-form]
    """Return *value* unless it is MISSING, in which case return *default*."""
    return default if value is MISSING else value


value_or = missing_or
"""Alias of :func:`missing_or`."""


def missing_if_none[T](value: T | None) -> T | MISSING:  # ty: ignore[invalid-type-form]
    """Return *value* unless it is None, in which case return MISSING."""
    return MISSING if value is None else value


def key_part(value: object) -> KeyScalar:
    """One part of a key: a scalar as it is.

    Anything else (a ``UUID``) is in string form.
    """
    return value if isinstance(value, (str, int, float)) else str(value)


def item_key(item: object, paths: tuple[str, ...]) -> KeyValue | None:
    """The key of *item*, a model item of a keyed list, at the ``KeyField`` *paths*.

    The value at the one dotted path, or the tuple of the values at several (a
    composite key), each part as ``key_part`` gives it. ``""`` is a part. None
    when there are no paths, or a part, or a step to it, is absent, null or
    ``MISSING``: the item has no key.
    """
    parts: list[KeyScalar] = []
    for path in paths:
        value: object = item
        for name in path.split("."):
            if value is None or value is MISSING:
                return None
            value = unwrap(getattr(value, name, None))
        if value is None or value is MISSING:
            return None
        parts.append(key_part(value))
    if not parts:
        return None
    return parts[0] if len(parts) == 1 else tuple(parts)


@functools.cache
def models_below(model_cls: type[VcoModelBase]) -> tuple[type[VcoModelBase], ...]:
    """*model_cls* and every model class a model of it can hold, at any depth.

    *model_cls* comes first, and each class once. The classes are read from
    the declared field types (``field_models``: through ``Annotated``, unions,
    ``list``, ``dict`` and ``tuple``), so a subclass that adds a field below a
    field declared with a class that has none is not found. Computed once per
    class.
    """
    found: dict[type[VcoModelBase], None] = {}
    pending = [model_cls]
    while pending:
        current = pending.pop()
        if current in found:
            continue
        found[current] = None
        for field_info in current.model_fields.values():
            pending.extend(field_models(field_info))
    return tuple(found)


def can_hold_field(
    model_cls: type[VcoModelBase], marked: Callable[[FieldInfo], bool]
) -> bool:
    """Whether a model of *model_cls*, or one below it, has a field *marked* accepts.

    The model below may be at any depth.
    """
    return any(
        marked(field_info)
        for below in models_below(model_cls)
        for field_info in below.model_fields.values()
    )


@dataclass(frozen=True)
class FieldSite:
    """A field of a model, where ``walk_fields`` found it."""

    model: VcoModelBase
    """The model that holds the field."""
    name: str
    """The field's python name."""
    field_info: FieldInfo
    path: Path
    """The field's path in python names.

    For example, ``segments["Global Segment"].dns.primary_provider``.
    """
    segment: VcoModelBase | None
    """The item of the root's ``segments`` list that holds the field, else ``None``."""


def walk_fields(  # noqa: C901 (existing: split it when it next changes)
    data: VcoModelBase,
    *,
    holds: Callable[[type[VcoModelBase]], bool],
    fields: Callable[[FieldInfo], bool] | None = None,
) -> Iterator[FieldSite]:
    """Every field of *data* and of the models below it, in field order.

    *holds* says whether a class is worth walking: a model of a class it
    rejects gives no field and is not looked into. It is asked once per class.

    *fields* says which fields are wanted as sites, and is asked once per
    field of a class; without it every field is. A field that is not wanted
    gives no site and no path: only the models, lists and maps below it are
    looked into, so a walk for a few marked fields among thousands of scalars
    builds a path for the marked ones and for the containers that lead to them.
    """
    answers: dict[type[VcoModelBase], bool] = {}
    layouts: dict[type[VcoModelBase], tuple[tuple[str, FieldInfo, bool], ...]] = {}

    def wanted(model: VcoModelBase) -> bool:
        model_cls = type(model)
        if model_cls not in answers:
            answers[model_cls] = holds(model_cls)
        return answers[model_cls]

    def layout(model: VcoModelBase) -> tuple[tuple[str, FieldInfo, bool], ...]:
        model_cls = type(model)
        if model_cls not in layouts:
            layouts[model_cls] = tuple(
                (name, field_info, fields is None or fields(field_info))
                for name, field_info in model_cls.model_fields.items()
            )
        return layouts[model_cls]

    def walk(  # noqa: C901 (existing: split it when it next changes)
        model: VcoModelBase, path: Path, segment: VcoModelBase | None, *, root: bool
    ) -> Iterator[FieldSite]:
        if not wanted(model):
            return
        for name, field_info, asked in layout(model):
            held: object = getattr(model, name)
            value = unwrap(held)
            below_model = isinstance(value, VcoModelBase)
            listed = not below_model and is_list(value)
            mapped = not below_model and not listed and is_dict(value)
            if not (asked or below_model or listed or mapped):
                continue
            here = path.child(name)
            if asked:
                yield FieldSite(model, name, field_info, here, segment)
            if below_model:
                yield from walk(value, here, segment, root=False)
            elif listed:
                spec = get_key_spec(field_info)
                for position, item in enumerate(cast("list[object]", value)):
                    if not isinstance(item, VcoModelBase) or not wanted(item):
                        continue
                    key = item_key(item, spec.paths) if spec is not None else None
                    part = Key(key) if key is not None else position
                    inside = item if root and name == "segments" else segment
                    yield from walk(item, here.child(part), inside, root=False)
            elif mapped:
                for key, item in cast("dict[object, object]", value).items():
                    if isinstance(item, VcoModelBase) and wanted(item):
                        yield from walk(item, here.child(str(key)), segment, root=False)

    yield from walk(data, Path(()), None, root=True)


def new_item_id_models(models: Iterable[VcoModelBase]) -> frozenset[int]:
    """The ``id()`` of each of *models* and of each model below them with an ID field.

    It is what ``fill_new_item_ids`` takes as *keep* for models that are to be
    left as they are with everything below them.
    """
    found: set[int] = set()
    for model in models:
        if id(model) in found:
            continue
        found.add(id(model))
        found.update(
            id(site.model)
            for site in walk_fields(
                model,
                holds=lambda cls: can_hold_field(cls, is_new_item_id),
                fields=is_new_item_id,
            )
        )
    return frozenset(found)


def fill_new_item_ids(
    model: VcoModelBase,
    *,
    keep: frozenset[int] = frozenset(),  # pyright: ignore[reportCallInDefaultInitializer]
) -> None:
    """Give *model* and every model below it the ID of each ``NewItemId`` field.

    A marked field that is ``MISSING`` is set to a new ``uuid.uuid4()``, with
    ``setattr``, so it joins ``model_fields_set``; a field that holds a value is
    left alone, so a second call changes nothing. A model whose ``id()`` is in
    *keep* is left as it is: it was read, and a read model has no ID the library
    made. *keep* names each such model, the ones below a read model too
    (``new_item_id_models`` gives them). Models are found through fields, lists and
    dict values, not tuples.
    """
    sites = walk_fields(
        model,
        holds=lambda cls: can_hold_field(cls, is_new_item_id),
        fields=is_new_item_id,
    )
    for site in sites:
        if id(site.model) not in keep and getattr(site.model, site.name) is MISSING:
            setattr(site.model, site.name, uuid.uuid4())


@functools.cache
def _holds_new_item_id(model_cls: type[VcoModelBase]) -> bool:
    """Whether a model of *model_cls*, or one below it, has a ``NewItemId`` field."""
    return can_hold_field(model_cls, is_new_item_id)
