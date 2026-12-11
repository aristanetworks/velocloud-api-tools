"""VcoModel base class, serialization helpers, and API types.

Provides:
- VcoModel base class with compact and context-aware serialization
- ``VcoModel.merge_patch``: recursive merge of a partial dict into a model
- ``VcoModel.mark_detached``: a model a write replaced refuses edits
- ``VcoModel.named_dump`` and ``VcoModel.named_validate``: the document a
  caller sees (attribute names, secrets masked) and the way back from it
- ContextView / ContextFieldInfo for field metadata introspection
- JsonRpc request/response/error models
- Pagination, API filters, and utility types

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

patch
    A JSON-like ``dict[str, object]`` merged into a model by ``merge_patch``.
    Keys that start with ``_`` are merge directives (e.g. ``_position``).
"""

# merge_patch imports merge.py inside the method; merge.py imports this module.
# So do the methods of the named pair with names.py, secrets.py and documents.py.
# _raise_detached imports pyvelo.client.exceptions, which imports pyvelo.core.
# pyright: reportImportCycles=false

from __future__ import annotations

import datetime as dt
import functools
import sys
import types
from collections.abc import (
    Callable,
    Collection,
    Hashable,
    Iterable,
    Iterator,
    Mapping,
    Sequence,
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
    Never,
    Protocol,
    Self,
    TypeIs,
    Union,  # pyright: ignore[reportDeprecated]
    cast,
    get_args,
    get_origin,
    override,
)

import annotated_types
from pydantic import (
    MISSING,
    AliasChoices,
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Discriminator,
    Field,
    PrivateAttr,
    SerializationInfo,
    SerializerFunctionWrapHandler,
    StrictFloat,
    StrictInt,
    StrictStr,
    Tag,
    TypeAdapter,
    ValidationError,
    model_serializer,
    model_validator,
)
from pydantic.alias_generators import to_camel
from pydantic.fields import FieldInfo
from pydantic_core import PydanticUndefined

from .fields import (
    CONTEXT_NOT_SET,
    Alias,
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
from .owned import Owned, unwrap

if TYPE_CHECKING:
    from .rebase import Path

type JsonObject = dict[str, object]
"""A JSON object: a merge patch, a compact dump, a pydantic context, ..."""


class IdentityResolver(Protocol):
    """What ``merge_patch`` needs to turn names into IDs.

    Satisfied by ``pyvelo.resolvers.base.ResolverRegistry``.
    """

    def lookup[T](self, key: type[T], name: str, /) -> T:
        """The loaded identity of type *key* named *name*."""
        ...

    def lookup_by[T](
        self, identity_type: type[T], accessor: Callable[[T], object], value: object, /
    ) -> T:
        """The first loaded *identity_type* whose *accessor* gives *value*."""
        ...

    def resolver_for(self, identity_type: type[object], /) -> object | None:
        """The resolver registered for *identity_type*, or None when there is none."""
        ...

    def identities[T](self, identity_type: type[T], /) -> Collection[T]:
        """The loaded identities of *identity_type*; empty when none are loaded."""
        ...


class IdentityLookup(Protocol):
    """What a derived ref needs to find a loaded identity by one of its IDs.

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


# ---------------------------------------------------------------------------
# Runtime narrowing helpers
# ---------------------------------------------------------------------------
# Patches, pydantic contexts and field values reach this module untyped. A
# bare ``isinstance(x, dict)`` narrows to ``dict[Unknown, Unknown]``; these
# helpers narrow to ``object`` elements instead, so code that uses the
# elements still has to check their types.


def is_list(value: object) -> TypeIs[list[object]]:
    """Whether *value* is a list, narrowed to a list of ``object``."""
    return isinstance(value, list)


def is_dict(value: object) -> TypeIs[dict[object, object]]:
    """Whether *value* is a dict, narrowed to a dict of ``object`` keys and values."""
    return isinstance(value, dict)


def is_int(value: object) -> TypeIs[int]:
    """Whether *value* is an int and not a bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def is_number(value: object) -> TypeIs[int | float]:
    """Whether *value* is an int or float and not a bool."""
    return isinstance(value, int | float) and not isinstance(value, bool)


def aware_time(value: object) -> dt.datetime | None:
    """The time an ISO 8601 string with an offset names, else None."""
    if not isinstance(value, str):
        return None
    try:
        parsed = dt.datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def same_json(a: object, b: object) -> bool:
    """Whether *a* and *b* are the same JSON value: how a save compares two values.

    A boolean is the same only as an equal boolean: ``false`` is not ``0`` and
    ``true`` is not ``1``, as for the VCO, which converts neither into the
    other. Two numbers are the same when their values are (``1`` and ``1.0``):
    the VCO stores one number for both. Two lists are the same item by item,
    two objects key by key (any ``dict`` is an object, whatever its class);
    anything else is compared by ``==``. An object is the same as itself, as
    in Python's own equality of containers.
    """
    if a is b:
        return True
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if is_list(a) and is_list(b):
        return len(a) == len(b) and all(
            same_json(x, y) for x, y in zip(a, b, strict=True)
        )
    if is_dict(a) and is_dict(b):
        return a.keys() == b.keys() and all(same_json(a[k], b[k]) for k in a)
    return a == b


def _is_mapping(value: object) -> TypeIs[Mapping[object, object]]:
    return isinstance(value, Mapping)


_NOT_JSON: Final = (
    "a named document is JSON (an object, a list, text, a number, true, false or "
    "null), and this holds a {what} of type {type}. Only JSON is read: an "
    "attribute name or a mask inside anything else would not be found, and would "
    "reach the VCO as it is given. Write the value as JSON has it: a UUID or a "
    "date as its text, a model as its named_dump(), the key of an object as text. "
    "A document that went through json.loads(json.dumps(...)) is plain JSON."
)
"""What refuses a named document that holds what JSON does not have."""

_INVALID_DOCUMENT: Final = (
    "this document is not a valid {model}: {lines}. No model is made of it: a "
    "value the model does not take would be kept as given, and a save would send "
    "it to the VCO. Each place is named by its attribute names, as the document "
    "has them; correct the value there and read the document again."
)
"""What refuses a named document that does not validate."""


def _not_json(what: str, value: object, parts: tuple[str | int, ...]) -> TypeError:
    """The refusal of *value*, a *what* (key or value) at *parts* of a document.

    It names the place and the type, and quotes no value.
    """
    from .rebase import Path  # noqa: PLC0415 (rebase imports this module)

    message = _NOT_JSON.format(what=what, type=type(value).__name__)
    return TypeError(f"{Path(parts)}: {message}" if parts else message)


def plain_json(
    value: object,
    parts: tuple[str | int, ...] = (),
    *,
    loaded: Callable[[object], TypeError] | None = None,
) -> object:
    """*value*, a named document or what it holds at *parts*, as plain JSON.

    The one check of what JSON has. A mapping becomes a ``dict`` and a list or
    a tuple a ``list``, at every depth, so the containers of the result are
    those ``json.loads`` gives, and none is shared with *value*. ``TypeError``
    for a key that is no text and for a value JSON does not have (a set, a
    UUID, a model, ``MISSING``).

    *loaded* is for a value that must be what ``json.loads`` gives already
    (``restore_secrets`` takes one): nothing is then read as something else.
    A tuple and a mapping that is no ``dict`` are refused as any other value
    JSON does not have is, with the error *loaded* makes of the value, and
    the keys of a ``dict`` are kept as they are.
    """
    exact = loaded is not None
    if is_dict(value) or (not exact and _is_mapping(value)):
        plain: dict[object, object] = {}
        for key, item in value.items():
            if isinstance(key, str):
                below = (*parts, key)
            elif exact:
                below = parts
            else:
                raise _not_json("key", key, parts)
            plain[key] = plain_json(item, below, loaded=loaded)
        return plain
    if isinstance(value, list) or (not exact and isinstance(value, tuple)):
        items = cast("list[object] | tuple[object, ...]", value)
        return [
            plain_json(item, (*parts, n), loaded=loaded) for n, item in enumerate(items)
        ]
    if value is None or isinstance(value, (str, int, float)):
        return value
    raise _not_json("value", value, parts) if loaded is None else loaded(value)


def _is_vco_model_type(tp: object) -> TypeIs[type[VcoModel]]:
    return isinstance(tp, type) and issubclass(tp, VcoModel)


def _field_value(obj: object, name: str) -> object:
    """``getattr`` typed ``object`` instead of ``Any``."""
    value: object = getattr(obj, name)
    return value


def _level_from_context(context: object) -> ConfigContext | None:
    """Read ``config_level`` from a pydantic validation or serialization context."""
    level = context.get("config_level") if _is_mapping(context) else None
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
    if isinstance(value, VcoModel) and isinstance(default, VcoModel):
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
    model: VcoModel, *, by_alias: bool, inherited_level: ConfigContext | None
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
    if isinstance(value, VcoModel):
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


def same_held(a: object, b: object) -> bool:
    """Whether *a* and *b*, values models hold, are the same as a save compares them.

    That is ``same_json`` of what they hold, whatever a dump leaves out. Two
    models are the same when they are of one class and each field holds the
    same, a field the config level or the layer leaves out of a dump
    included; their private state and ``model_fields_set`` are not compared.
    An ``Owned`` is what it stores, and a tuple is a list, as JSON has them.
    """
    a, b = unwrap(a), unwrap(b)
    if a is b:
        return True
    if isinstance(a, VcoModel) and isinstance(b, VcoModel):
        return (
            type(a) is type(b)
            and same_held(a.model_extra or {}, b.model_extra or {})
            and all(
                same_held(_field_value(a, name), _field_value(b, name))
                for name in type(a).model_fields
            )
        )
    if isinstance(a, list | tuple) and isinstance(b, list | tuple):
        a_items = cast("Sequence[object]", a)
        b_items = cast("Sequence[object]", b)
        return len(a_items) == len(b_items) and all(
            same_held(x, y) for x, y in zip(a_items, b_items, strict=True)
        )
    if is_dict(a) and is_dict(b):
        return a.keys() == b.keys() and all(same_held(a[k], b[k]) for k in a)
    return same_json(a, b)


def _propagate_context(value: object, level: ConfigContext) -> None:
    """Set the config level on every VcoModel inside *value*, at any depth."""
    if isinstance(value, VcoModel):
        _ = value.for_context(level)
    elif isinstance(value, Owned):
        _propagate_context(value.stored, level)  # pyright: ignore[reportUnknownMemberType]
    elif is_list(value):
        for item in value:
            _propagate_context(item, level)
    elif is_dict(value):
        for item in value.values():
            _propagate_context(item, level)


type _Place = tuple[str | int, ...]
"""Where a model is from another: dump keys (``str``) and list positions (``int``)."""


def _models_inside(value: object, place: _Place) -> Iterator[tuple[_Place, BaseModel]]:
    """Every pydantic model in *value*, at any depth, with its place.

    *value* is at *place*.

    Walks as ``_propagate_context`` does: fields, extra values, lists and
    dicts. A model comes before the models inside it. A field is named by its
    dump key (its alias), a dict entry by its key as text, as in a JSON dump.
    A pydantic model that is not a ``VcoModel`` is yielded and not entered.
    """
    if isinstance(value, BaseModel) and not isinstance(value, VcoModel):
        yield place, value
    elif isinstance(value, VcoModel):
        yield place, value
        for name, field_info in type(value).model_fields.items():
            key = _field_alias(field_info, name)
            yield from _models_inside(_field_value(value, name), (*place, key))
        extra: Mapping[str, object] = value.model_extra or {}
        for key, item in extra.items():
            yield from _models_inside(item, (*place, key))
    elif isinstance(value, Owned):
        yield from _models_inside(value.stored, place)  # pyright: ignore[reportUnknownMemberType]
    elif is_list(value):
        for index, item in enumerate(value):
            yield from _models_inside(item, (*place, index))
    elif is_dict(value):
        for key, item in value.items():
            text = key if isinstance(key, str) else str(key)
            yield from _models_inside(item, (*place, text))


_ADDED = "__pyvelo_added__"
"""The ``__dict__`` entry of a model an ``add`` built (``VcoModel.mark_added``).

No field or alias is named so.
"""


def _raise_detached(model: VcoModel, name: str) -> Never:
    """Raise ``DetachedObjectError`` for an edit of *name* through *model*."""
    from pyvelo.client.exceptions import DetachedObjectError  # noqa: PLC0415 (it imports pyvelo.core)

    raise DetachedObjectError(
        f"{type(model).__name__}.{name}: this object was replaced by a write "
        "or a revert; take it again from the module the state holds now "
        "(after a save or a revert: state.edge.<module> or state.profile.<module>; "
        "after update_module: the module it returned, "
        "or error.module after a write error), "
        "or put a deep copy of it there (copy.deepcopy)"
    )


# ---------------------------------------------------------------------------
# RefOnly fields
# ---------------------------------------------------------------------------

_REF_FILLING_HOOKS: set[Callable[..., object]] = set()
"""The hooks ``_install_ref_filling`` put on classes.

They are kept to tell them from a class's own.
"""


def ref_only_fields(model_cls: type[VcoModel]) -> Mapping[str, str | None]:
    """The ``RefOnly`` fields of *model_cls*.

    Each comes with the default ref name of its marker.

    Computed once, when the class is complete. Empty for a class with none.
    """
    return model_cls._ref_only_fields  # pyright: ignore[reportPrivateUsage]


def _fill_ref(model: VcoModel, name: str) -> None:
    """Give *model* the default ref name of its ``RefOnly`` field *name*.

    It does so if the field holds a value and *model* has no ``ref``.

    A value is anything but ``None`` and ``MISSING``. The ref name is that of
    the sibling field ``ref``; a model with none, and a marker with no default,
    have nothing to fill.
    """
    default = type(model)._ref_only_fields[name]  # pyright: ignore[reportPrivateUsage]
    if default is None or "ref" not in type(model).model_fields:
        return
    value = _field_value(model, name)
    if value is None or value is MISSING or _field_value(model, "ref") is not MISSING:
        return
    model.ref = default


def _install_ref_filling(cls: type[VcoModel]) -> None:  # noqa: C901 (existing: split it when it next changes)
    """Make the ways to set a ``RefOnly`` field fill the ``ref``.

    Assignment, a constructor keyword and a patch each set the field and fill the
    ``ref``.

    Each is a hook put on *cls* itself, and only on a class that has such a
    field: the base class pays nothing, for the instances of every other
    class. A patch sets the field through attribute assignment or builds a
    model from it, which ``model_post_init`` sees. A keyword of the
    constructor (``__init__``) sets it as an assignment does; validated input
    (``model_validate``, a parent's validation of its data) does not read it.
    """
    previous_setattr = cls.__setattr__
    if previous_setattr not in _REF_FILLING_HOOKS:

        def setattr_filling_ref(self: VcoModel, name: str, value: object) -> None:
            previous_setattr(self, name, value)
            if name in type(self)._ref_only_fields:  # pyright: ignore[reportPrivateUsage]
                _fill_ref(self, name)

        _REF_FILLING_HOOKS.add(setattr_filling_ref)
        cls.__setattr__ = setattr_filling_ref

    previous_post_init = cls.model_post_init
    if previous_post_init not in _REF_FILLING_HOOKS:

        def post_init_filling_ref(
            self: VcoModel, validation_context: object, /
        ) -> None:
            previous_post_init(self, validation_context)
            in_patch = _is_mapping(validation_context) and bool(
                validation_context.get("patch")
            )
            for name in type(self)._ref_only_fields:  # pyright: ignore[reportPrivateUsage]
                if in_patch:
                    _fill_ref(self, name)
                else:
                    # The key was not read, so it did not set the field.
                    self.__pydantic_fields_set__.discard(name)

        _REF_FILLING_HOOKS.add(post_init_filling_ref)
        cls.model_post_init = post_init_filling_ref

    previous_init = cls.__init__
    if previous_init not in _REF_FILLING_HOOKS:

        def init_taking_ref_only(self: VcoModel, /, **data: object) -> None:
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
# VcoModel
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


@functools.cache
def _holds_new_item_id(model_cls: type[VcoModel]) -> bool:
    """Whether a model of *model_cls*, or one below it, has a ``NewItemId`` field."""
    from .walk import can_hold_field  # noqa: PLC0415 (walk imports this module)

    return can_hold_field(model_cls, is_new_item_id)


def _models_in(values: Iterable[object]) -> Iterator[VcoModel]:
    """Each model in *values*, through lists and dict values."""
    for value in values:
        if isinstance(value, VcoModel):
            yield value
        elif isinstance(value, list):
            yield from _models_in(cast("Iterable[object]", value))
        elif isinstance(value, dict):
            yield from _models_in(cast("Iterable[object]", value.values()))


_READ_COPIES: ContextVar[list[VcoModel] | None] = ContextVar(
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


class VcoModel(BaseModel):
    """The base of every VCO model: python field names, camelCase on the wire.

    A model validates by either name and dumps by alias. A dump leaves out the
    fields absent at the config level (the pydantic context's ``config_level``, or
    the model's own from ``for_context``), and a compact dump
    (``context={"compact": True}``) leaves out MISSING and default values too.
    ``merge_patch`` merges a patch into the model in place, and a model a write
    replaced (``mark_detached``) refuses edits.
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
    _detached: bool = PrivateAttr(default=False)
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
        from .walk import (  # noqa: PLC0415 (walk imports this module)
            fill_new_item_ids,
            new_item_id_models,
        )

        copies: list[VcoModel] = []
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
    def __setattr__(self, name: str, value: object) -> None:
        # Every assignment to every model runs through here, also while it is
        # built: one read of the private attributes, which may not be set yet.
        if not name.startswith("_") and self.is_detached:
            _raise_detached(self, name)
        super().__setattr__(name, value)

    @override
    def __deepcopy__(self, memo: dict[int, Any] | None = None) -> Self:
        # A deep copy shares nothing with the module a write replaced, so it is
        # a new object. Each nested model is copied through here too.
        copied = super().__deepcopy__(memo)
        if copied.is_detached:
            copied._detached = False
        return copied

    @property
    def is_detached(self) -> bool:
        """Whether a write replaced this object (``mark_detached``).

        An object a write replaced takes no edit.

        A save marks the modules it replaces, and so does ``update_module``.
        """
        try:
            private = self.__pydantic_private__
        except AttributeError:  # not set yet: in __new__, or while unpickling
            return False
        return private is not None and private.get("_detached") is True

    def check_not_detached(self, name: str) -> None:
        """Raise ``DetachedObjectError`` naming *name* if a write replaced this object.

        That is what ``is_detached`` says.

        For an edit that is not an assignment to a field of this model, such
        as an ``Owned`` intent, which has to refuse as an assignment does.
        """
        if self.is_detached:
            _raise_detached(self, name)

    def check_nothing_detached(self, name: str) -> None:
        """Raise ``DetachedObjectError`` naming *name* if this holds a detached model.

        This object itself is refused as ``check_not_detached`` refuses it. A
        ``VcoModel`` inside it that a write replaced (one put back as it is,
        not as a deep copy) is refused too, at the first place it sits, in
        ``mark_detached`` order: the error's ``paths`` are that place. An
        edit that reached such an object would stop half-way, with the
        changes before it applied, so an edit checks this before it changes
        anything, also when it would not reach the object.
        """
        from pyvelo.client.exceptions import DetachedObjectError  # noqa: PLC0415 (it imports pyvelo.core)

        from .names import named_path  # noqa: PLC0415 (names imports this module)
        from .rebase import Path  # noqa: PLC0415 (rebase imports this module)

        for place, model in _models_inside(self, ()):
            if not isinstance(model, VcoModel) or not model.is_detached:
                continue
            if not place:
                _raise_detached(self, name)
            # Shown as every path is: fields by attribute, the item by its name.
            where = named_path(Path(place), self)
            raise DetachedObjectError(
                f"{type(self).__name__}.{name}: the {type(model).__name__} at "
                f"{where} is a detached object (it belongs to a module the state "
                "no longer holds) that was put back here as it is, so an edit "
                "that reached it would stop half-way, with the changes before "
                "it applied. Nothing was changed. Put a deep copy of it there "
                "instead (copy.deepcopy), take the object again from the "
                "module the state holds, or take the module's edits back with "
                'revert (pipeline.revert(state, module="<module>"))',
                [where],
            )

    def mark_detached(self) -> list[tuple[tuple[str | int, ...], BaseModel]]:
        """Mark this model and every VcoModel inside it as replaced by a write.

        Returns each of them with where it is from here: the dump key of each
        field on the way, and the position of each list item. It also returns
        each pydantic model inside that is not a ``VcoModel`` (a segment's
        ``vrrp``), without marking it: it has no guard, so an assignment to it
        does not raise, and a change through it is found by comparing dumps.

        A marked model raises ``DetachedObjectError`` on assignment to an
        attribute whose name does not start with ``_``, and on
        ``merge_patch``; reading it is fine. A change in place of a plain
        ``list`` or ``dict`` it holds passes no attribute guard: such changes
        are found by comparing dumps, at the places returned. A deep copy of a
        marked model is not marked: it shares nothing with the module that was
        replaced. A shallow copy is, because it holds the same lists and nested
        models. A marked model put back as it is into a model that is not
        marked makes that model refuse ``merge_patch`` the same way, whole,
        before anything changes (``check_nothing_detached``).
        """
        marked = list(_models_inside(self, ()))
        for _, model in marked:
            if isinstance(model, VcoModel):
                model._detached = True
        return marked

    def mark_added(self) -> None:
        """Record that an ``add`` built this item.

        A save then treats it as new and pairs it with no item as read of the
        same key. The mark stays through a deep copy and a later change; it
        ends when a save puts the stored module in the state. It is kept in the
        instance ``__dict__`` under a name no field has, not as a private
        attribute, because it records how the item came to be, not what it
        holds, so it is kept out of what equality, ``model_dump`` and ``repr``
        read. A keyed list that holds several kinds of item must dump each item
        as its own class (``SerializeAsAny`` on its items), so that the entry
        cannot change which member of the union pydantic dumps a marked item as.
        """
        object.__setattr__(self, _ADDED, True)

    @property
    def is_added(self) -> bool:
        """Whether an ``add`` built this item (``mark_added``)."""
        return vars(self).get(_ADDED) is True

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
        if _is_mapping(context) and "compact" in context:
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

    def named_dump(self) -> JsonObject:
        """What a caller sees: each declared key by attribute name, every secret masked.

        ``model_dump`` is the VCO's form: its keys, with complete values. This
        is the same document as pyvelo shows it (``shown_value``): it has the
        fields ``model_dump(mode="json")`` writes at the model's level, each
        key a class declares is the attribute name, and the mask ``"***"``
        stands in place of the value of every field marked ``Secret``. The
        keys of a map, a key no class declares and all below a field that
        ``named_value`` does not read are kept as the VCO has them.

        ``named_validate`` reads the document back, edited or not, with this
        model as its ``stored``.
        """
        from .names import shown_value  # noqa: PLC0415 (names imports this module)

        wire = self.model_dump(mode="json", by_alias=True)
        return cast("JsonObject", shown_value(wire, type(self)))

    @classmethod
    def vco_document(
        cls, data: Mapping[str, object], *, stored: Self | None = None
    ) -> JsonObject:
        """*data*, a document in attribute names, in the VCO's keys, its masks restored.

        The document ``named_validate`` validates: what ``model_dump`` of the
        model would be. Each attribute name is the key the VCO has for it
        (``vco_keys``, which refuses a key of the VCO's form), and each mask
        is replaced by the value *stored* holds at the same place
        (``restore_secrets``, with the wire dump of *stored*; it says what the
        same place is). A secret given in full is taken as given. A key of
        the VCO's form and a mask with no stored value at its place raise
        ``NamedDocumentError``. Nothing is validated.

        *data* is JSON: a mapping is read as an object and a tuple as a list,
        and anything else JSON does not have raises ``TypeError``, which names
        the place and quotes no value. The result is made of ``dict`` and
        ``list`` alone, shares none with *data* or with *stored*, and neither
        is changed.
        """
        from .names import vco_keys  # noqa: PLC0415 (names imports this module)
        from .secrets import restore_secrets  # noqa: PLC0415 (secrets imports this module)

        kept: object = MISSING
        if stored is not None:
            kept = stored.model_dump(mode="json", by_alias=True)
        document = vco_keys(plain_json(data), cls)
        return cast("JsonObject", restore_secrets(cls, document, kept))

    @classmethod
    def named_validate(
        cls,
        data: Mapping[str, object],
        *,
        stored: Self | None = None,
        context: Mapping[str, object] | None = None,
    ) -> Self:
        """The model of *data*, a document in attribute names (``named_dump``'s form).

        ``model_validate`` of ``vco_document(data, stored=stored)``, with
        *context* as its validation context. The keys are converted and the
        masks restored before anything is validated, so what a model keeps of
        its input (the ``raw_data`` and ``raw_refs`` of a module row, which a
        save sends) is in the VCO's keys with the complete secrets, as when
        the row is validated from the VCO's own JSON.

        A row rebuilt this way, as one rebuilt from its ``model_dump``, holds
        only the keys the models declare: a save from it does not send a
        stored key the models do not know, which a save from the state as
        read does send.

        *stored* is the model *data* was dumped from: each mask in *data*
        keeps the value *stored* has at the same place. Without it a document
        that holds a mask is refused. Raises ``NamedDocumentError``: of kind
        ``vco_key`` or ``masked_secret`` as ``vco_document`` does, and of kind
        ``invalid_value`` for a document that does not validate, each place as
        *data* has it (``named_place``). No pydantic error is chained to that
        one: its ``errors()`` hold the input, which after the restore holds
        the stored secrets.
        """
        from .documents import NamedDocumentError  # noqa: PLC0415 (documents imports this module, through rebase)
        from .merge import placed_lines  # noqa: PLC0415 (merge imports this module)
        from .rebase import Path  # noqa: PLC0415 (rebase imports this module)

        document = cls.vco_document(data, stored=stored)
        try:
            return cls.model_validate(document, context=context)
        except ValidationError as exc:
            # Where each error is and what it says; its input is left behind.
            errors = [
                (error["loc"], error["msg"]) for error in exc.errors(include_url=False)
            ]
        # The places are named and the refusal raised outside the ``except``
        # block, so the pydantic error is neither the cause nor the context of
        # this one, nor of anything ``named_place`` raises.
        lines = placed_lines((cls.named_place(loc), text) for loc, text in errors)
        message = _INVALID_DOCUMENT.format(model=cls.__name__, lines=lines)
        raise NamedDocumentError(message, Path(()), "invalid_value")

    @classmethod
    def named_place(cls, loc: Sequence[int | str]) -> Path:
        """Where a named document of this class has what validation places at *loc*.

        *loc* is the ``loc`` of one error of the ``ValidationError`` that
        ``model_validate`` raises for a document of this class: a place in the
        VCO's form. The result is the same place as ``named_dump`` writes it
        and ``named_validate`` reads it, which is how ``named_validate`` names
        each value it refuses: every field by its attribute name, an item by
        its position (``python_place``).

        A class whose named document is not its ``model_dump`` renamed field
        by field overrides this beside ``named_dump`` and ``vco_document``, so
        that the three agree: a configuration does, for the rows of its
        ``modules``.
        """
        from .merge import python_place  # noqa: PLC0415 (merge imports this module)

        return python_place(loc, (cls,))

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

    def merge_patch(
        self,
        patch: Mapping[str, object],
        *,
        resolvers: IdentityResolver | None = None,
    ) -> Self:
        """Merge *patch*, a JSON object, into this model in place; return self.

        **JSON.** *patch* is a ``dict`` (``TypeError`` otherwise) that holds what
        ``json.loads`` returns: dicts, lists, strings, finite numbers, booleans and
        ``None``, nested at most 64 levels deep (``patch.MAX_PATCH_DEPTH``). A
        selector may also be an ``int``, a ``UUID`` or the tuple of a composite
        key's parts. Anything else raises ``PatchError`` where it sits: a tuple, a
        set or a generator for a list, another mapping type for a dict, an object
        for its text, ``NaN`` or an infinity. This holds from Python too:
        ``None`` unsets a field, not ``MISSING``, and a model is given as its
        JSON-mode dump (``model_dump(mode="json")``). The patch is copied before
        it is merged (``patch.checked_patch``): the model shares no object with
        it, and a member of an ``IntEnum`` or ``StrEnum`` is copied as its plain
        ``int`` or ``str``.

        **Fields.** A key names a field by its python name, an alias or its
        camelCase form. Absent keys leave their fields as they are. For a key
        that names a field:

        - an object, on a field that holds a sub-model: merged into it, or
          built from the patch when the field is unset;
        - an object or a list, on a list field: see *Lists*;
        - an object, on a field that takes one sub-model or a list of them
          (``Model | list[Model]``): the sub-model, merged or built as
          above, unless the field holds a list, when it is item operations.
          A list value makes the field a list;
        - an object, on a map of models (``dict[K, Model]``): item
          operations by map key;
        - ``null``: unsets the field if its type includes ``MISSING``, sets
          ``None`` if it includes ``None`` and not ``MISSING``, and raises
          otherwise. The same holds in an item or sub-model the patch builds,
          except that a field whose type includes both is ``None`` there:
          leaving the key out leaves it unset, and the item's own JSON dump
          writes ``null`` for ``None``;
        - the mask ``"***"`` (``HIDDEN``), on a field marked ``Secret``: keeps
          the stored value, as it does in a named document. The field is left
          as it is and nothing is planned for it. Where nothing is stored to
          keep (the field is unset, or the patch builds the model: an
          ``add``, an item of a list value that pairs with no stored item, a
          sub-model that was unset) it
          raises ``PatchError`` of kind ``masked_secret``, since the mask
          would be written to the VCO as the secret: give the secret in
          full, or leave the key out;
        - anything else: replaces the value.

        **Equal values.** A value equal to what the field holds is no change,
        in a model the patch does not build: the field is left as it was, not
        marked set, and turns on no override flag. Equal is as a save
        compares values (``same_held``), once the value is merged, so a part
        of an object given equal to what it holds is no change either. So a
        document this model gave (``model_dump(mode="json")``,
        ``named_dump()``) given back plans nothing, though it holds the
        model's default for each key the data as read lacks. A value that
        differs is merged as below and above.

        **Inheritable fields.** On an edge layer (``Data[Edge]``) an
        ``Inheritable`` field holds an ``Owned``, and a patch changes who owns
        the value:

        - ``null``: inherits (``Owned.inherit``), whatever the inner type
          takes; the edge stores nothing, or the reset object of a ``ByFlag``
          field that declares one. It is no change where the edge stores
          ``null`` (as a dump gives it back) or what inheriting stores;
        - a value that is not an object: sets the value local
          (``Owned.set_local``), validated as above;
        - an object, on a field that is local: merged into the local value;
        - a value equal to the one a field that is not local runs with: no
          change, and the field stays inherited (see *Equal values*; the
          ``ServerOwned`` fields, which the edge's copy does not hold, are
          not compared). An empty object gives no value and is not one;
        - an object, on a field that is not local: ``Owned.localize`` makes
          the value the edge's own first, and the object is merged into it.
          That is a copy of the profile's value, or of the field's display
          default where the profile stores none, with no ``ServerOwned``
          field once merged, whatever the object gives; or, on a ``presence_wins``
          field where the edge stores an object with its flag off, that
          object, kept (nothing is copied). ``UnboundError`` on a model
          that was not read from a loaded state, which does not know its
          profile, when a copy is needed;
        - a member of a coupled group: ``null`` inherits the whole group,
          and any other value first makes the group local (``localize``:
          each member that is not local, copied from the profile), then
          applies as above to that member. A member that gets ``null`` from
          the profile and from its default raises ``GroupOwnershipError``
          unless the same patch gives it a value, and the anchor raises all
          the same;
        - the flag of a ``ByFlag`` field (``override``) is not patchable: it
          follows the value, set when an object is given, and ``null``
          inherits. A flag key equal to the stored object's flag is no change.

        The profile layer (``Data[Profile]``) holds a plain value: the rows
        above this one apply, with ``null`` as its inner type takes it. A
        patch that gives it a value, in place or not, marks it stored, so a
        value equal to the display default is written all the same where the
        profile stores none.

        Every value assigned is first validated as pydantic validates the
        field when it parses a response: the same coercions and constraints,
        the field's validators and the model's config. The one difference: a
        field that tolerates a bad value from the VCO (``DefaultingScalar``,
        ``DefaultingModel``, ``Lenient``, ``NoneIsFalse`` and its siblings)
        does not in a patch, so the bad value raises. A boolean is taken only
        where the field holds one: ``true`` for a number raises. After the
        merge, every model the patch changed is checked as the parser would
        check it: its ``after`` and ``wrap`` model validators
        (``@model_validator``; a ``before`` one takes raw input, not a model)
        run, and where it sits in a union of several models (a field, or the
        items of a list) it must still be the member its fields select. A
        change that fails raises ``PatchError`` at the model's path: a patch
        that deletes every netflow collector while ``enabled`` stays true
        raises at the netflow block, so set ``enabled`` in the same patch. The
        check runs on a copy: a validator that rewrites values does not change
        what the patch wrote. An item or sub-model built whole from the patch is
        validated whole, its model validators included. A key that names no
        field raises, at every depth, items and sub-models built from the
        patch included, and so do two keys that name one field (``rule_id``
        and ``ruleId``). Keys that start with ``_`` are directives: only
        ``_op`` and ``_position``, and only on a list item's value.
        ``OverrideFlag`` fields are set to True when a sibling that is not
        ``EdgeLocal`` changes. On an edge layer the layer's own section then
        applies in place of the profile's, with nothing copied from the
        profile. A ``Resolvable`` field given a name resolves it to an ID with
        *resolvers*.

        **Lists.** Each list field has a kind (``list_kind``):

        - keyed (``KeyField``): items are named by key, alt key, label or
          position;
        - value (``list[str]`` or ``list[int]`` without ``Positional()``): by
          the value or a position;
        - positional (``Positional()``, or a list of models that declares
          nothing, which ``list_kind`` reports as ``"undeclared"``): by
          position;
        - untyped (``list[Any]``, ``list[dict]``): not at all; it takes a
          list value only;
        - map (``dict[K, Model]``): by map key. It takes an object only and
          has no order: no positions, no ``move`` and no ``_position``. An
          ``add`` validates its key as the map's key type and keeps that type
          (``"2"`` adds the key ``2`` of a ``dict[int, ...]``). A ``dict`` of
          anything else is a plain value.

        A list value for a keyed or positional list of models, its items
        objects, is paired with the list item by item. In a keyed list an
        item that gives an alt key pairs with the item that has it, and any
        other item with an item of its key (the n-th of a key with the n-th);
        in a positional list item *i* pairs with item *i*. A paired item is a
        change of that item, so a field it leaves out keeps its value. An
        item that pairs with none is built as an ``add`` builds one, and an
        item that none pairs with is deleted; the list is then in the order
        of the value. An item the value adds must not repeat the key of
        another of its items, and no two items may give one alt key. In a
        list keyed by a ``NameOf`` field an item takes the resolver's name,
        and an added one takes its IDs: one that gets them from neither a
        resolver nor its own fields raises ``LookupError``. Any other list
        value replaces the list, its items validated. An object is item
        operations, keyed by selector.

        **Selectors.** In a keyed list, tried in this order:

        1. the key, compared in string form (``"10"`` names VLAN 10). For a
           composite key (``KeyField`` with several fields): its parts joined by
           commas (``10.0.0.0,24,192.168.1.1,GE3``), the parts compared in
           string form; a part that holds a comma or a quote needs the form
           ``rebase.key_text`` writes (``"a,b",24,...``), which is tried first;
           in Python also a tuple of the parts;
        2. ``at(n)``, which is ``"#n"``: the item at position ``n``, counted
           from 0 in the list as it was before the patch (any kind of list);
        3. ``"+"`` or ``"+tag"``: a new item, for ``add`` only; the tag only
           keeps two such selectors apart;
        4. the alt key (``KeyField(alt=...)``), in string form;
        5. the label (``KeyField(label=...)``);
        6. where the key is a ``NameOf`` field and *resolvers* are given, the
           name the resolver has for the selector (matched ignoring case),
           as the key again. A name it does not know raises
           ``ResolutionError``.

        In a value list: the value, then ``"#n"``. In a positional list only
        ``"#n"`` names an item, and ``"+"`` adds one. A selector that names no
        item, or several, raises; for several, the message lists each match
        with its position and key. Two selectors that name one item raise. An
        item whose key, or a part of it, is null or absent has no key.

        **Item operations.** The value under a selector:

        - a plain object: a change, merged into the item. It may change the
          key (a rename) to one no other item has. It may change the alt key
          to one no other item has. A list of values takes none. An empty
          object changes nothing; it must still name one item.
        - ``add(body, **place)``, which is ``{"_op": "add", ...}``: a new
          item built from *body*, validated whole. In a keyed list the
          selector is the key and is written into the item; a body that gives
          another key raises, and so does a key that is already in the list,
          as a key or as another item's alt key. A body that gives an alt
          key another item has raises too. Under ``"+"`` the key is whatever
          the body gives; in a list keyed by a ``NameOf`` field a name in the
          body is an ``add`` under that name. In a value list the selector
          is the value and ``add`` takes no body; in a map it is the new key.
          Neither takes ``"+"``, and a map takes no ``"#n"``. A positional
          list of models takes ``add`` under ``"+"`` only, one of values none
          (give a list value), and ``at(n)`` never takes one. An item an
          ``add`` builds is a new item: deleting a rule and then adding one
          under the same name plans a removal and an addition, and nothing of
          the old rule is kept, neither its logical ID (the VCO issues a new
          one for a firewall rule) nor keys of it that pyvelo does not model.
          To change a rule and keep it the same rule, change it:
          ``{"a": {...}}``. One patch cannot delete an item and add one under
          its key; send the delete, then the add.
        - ``delete()``, which is ``{"_op": "delete"}``: the item is removed.
          It carries nothing else.
        - ``move(**place)``, which is ``{"_position": P}``: the item moves.

        ``null`` (write ``delete()``), a scalar or a list raises. ``P`` is
        ``"first"``, ``"last"``, ``{"before": S}`` or ``{"after": S}``, ``S`` a
        selector of another item of the list (a composite key also as a JSON
        array of its parts); *place* is one of ``first=True``, ``last=True``,
        ``before=S``, ``after=S``. A ``_position`` may go with a change or an
        ``add``; an ``add`` without one goes last. An anchor that names no
        item, several, the item itself or an item the patch deletes raises.
        Every selector and anchor is resolved against the list as it was;
        then come changes, then deletes, then adds and moves in the order
        written (in a map: changes, deletes, adds). In an item or sub-model
        the patch builds, a field that takes only a list takes a list value
        or an object of ``add`` entries only.

        **Errors.** A patch that cannot be applied raises ``PatchError`` (a
        ``ValueError``) whose ``path`` is where in the patch it failed, with
        each item self has named as pyvelo shows it whatever selector the
        patch used (``names.named_error``: ``rules[#0].bogus`` is
        ``rules[Web].bogus`` where the first rule is ``Web``; an item of a
        list value keeps its part, and so does the selector a ``duplicate``
        gives a second time), and whose ``kind`` says which sort of refusal
        it is (``patch.PatchErrorKind``); a pydantic
        ``ValidationError`` behind it is its ``__cause__``. Resolver errors
        keep their types. A name on a field whose resolver is not registered
        raises ``PatchError`` at the field, unless the text can be the ID.
        All or nothing: a patch that raises, ``PatchError``,
        ``ResolutionError`` or ``LookupError``, leaves self as it was, the
        same dump and the same ``model_fields_set``. On an object a write
        replaced (``is_detached``: a save or ``update_module`` did it) it
        raises ``DetachedObjectError`` before anything else, and so it does on
        a model that holds such an object anywhere inside (one put back as it
        is, not as a deep copy), naming where it sits, also for a patch that
        would not reach it (``check_nothing_detached``).
        """
        self.check_nothing_detached("merge_patch")
        from .merge import apply_patch  # noqa: PLC0415 (merge imports this module)
        from .names import named_error  # noqa: PLC0415 (names imports this module)
        from .patch import PatchError  # noqa: PLC0415 (patch imports this module, through rebase)

        try:
            _ = apply_patch(self, patch, resolvers)
        except PatchError as error:
            # Self is as it was, so the selectors the patch wrote name its items.
            named = named_error(error, self, resolvers, patch=patch)
            # The frames below this one: the raise adds this one again.
            below = None if error.__traceback__ is None else error.__traceback__.tb_next
        else:
            return self
        # Raised outside the handler: the error is one, with the cause and the
        # frames of the error it names, and nothing else as its context. The
        # locals go, so this frame, which the traceback holds, holds no error.
        try:
            raise named.with_traceback(below)
        finally:
            del named, below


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
    from .layers import field_kind  # noqa: PLC0415 (layers imports this module)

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


def _field_accepts_missing(fi: FieldInfo) -> bool:  # pyright: ignore[reportUnusedFunction]  # imported by core.changes and core.merge
    """Check if a field's type annotation includes MISSING."""
    return MISSING in _union_members(_held_type(fi))


def _field_accepts_none(fi: FieldInfo) -> bool:  # pyright: ignore[reportUnusedFunction]  # imported by core.changes and core.merge
    """Check if a field's type annotation includes None."""
    return type(None) in _union_members(_held_type(fi))


def _held_members(fi: FieldInfo) -> list[object]:
    """The union members of the type field *fi* holds, without ``Annotated``."""
    return [
        _unwrap_annotated(m) for m in _union_members(_unwrap_annotated(_held_type(fi)))
    ]


def _is_empty_text_literal(tp: object) -> bool:
    return get_origin(tp) is Literal and get_args(tp) == ("",)


def _holds_empty_text(fi: FieldInfo) -> bool:  # pyright: ignore[reportUnusedFunction]  # imported by core.merge
    """True if a member of the type field *fi* holds is exactly ``Literal[""]``."""
    return any(_is_empty_text_literal(m) for m in _held_members(fi))


def _id_type(fi: FieldInfo) -> object | None:  # pyright: ignore[reportUnusedFunction]  # imported by core.merge
    """The ID type of a Resolvable field.

    It is the field's annotation without ``MISSING``, ``None``, ``Annotated``
    and the empty-text literal, which is the field's value for no identity.

    None unless exactly one type is left.
    """
    kept = [
        m
        for m in _held_members(fi)
        if m is not MISSING and m is not type(None) and not _is_empty_text_literal(m)
    ]
    return kept[0] if len(kept) == 1 else None


@functools.cache
def _id_adapter(id_type: object) -> TypeAdapter[object]:
    return TypeAdapter[object](id_type)  # pyright: ignore[reportArgumentType]


def _field_model_type(fi: FieldInfo) -> type[VcoModel] | None:  # pyright: ignore[reportUnusedFunction]  # imported by core.merge and core.rebase
    """Get the VcoModel class from an annotation.

    The annotation is like ``T`` or ``T | MISSING | None``.
    """
    return next(
        (m for m in _union_members(_held_type(fi)) if _is_vco_model_type(m)), None
    )


def _field_model_types(fi: FieldInfo) -> tuple[type[VcoModel], ...]:  # pyright: ignore[reportUnusedFunction]  # imported by core.changes and core.merge
    """Every VcoModel class a field's value can be, in the order written.

    Handles ``T | MISSING | None`` and (discriminated) unions of models, also
    inside ``Annotated``: ``Annotated[A | B, Discriminator(...)] | None``.
    """
    found: list[type[VcoModel]] = []
    for member in _union_members(_held_type(fi)):
        for inner in _union_members(_unwrap_annotated(member)):
            model = _unwrap_annotated(inner)
            if _is_vco_model_type(model) and model not in found:
                found.append(model)
    return tuple(found)


def _merged_fields(variants: Iterable[type[VcoModel]]) -> dict[str, FieldInfo]:
    """The fields of every one of *variants*; for a name two have, the first's."""
    fields: dict[str, FieldInfo] = {}
    for variant in variants:
        for name, fi in variant.model_fields.items():
            _ = fields.setdefault(name, fi)
    return fields


def _variant_names(variants: Iterable[type[VcoModel]]) -> str:
    """The class names of *variants*, joined with `` | ``."""
    return " | ".join(variant.__name__ for variant in variants)


def _discriminator_of(annotation: object) -> object | None:
    """The discriminator of the union *annotation* is, or None if it has none.

    It is read from the ``Annotated`` layers around the union: a
    ``Discriminator``'s, or a ``Field(discriminator=...)``'s. It is a callable
    or the name of a field.
    """
    while get_origin(annotation) is Annotated:
        args = get_args(annotation)
        for meta in args[1:]:
            found = (
                meta.discriminator
                if isinstance(meta, (Discriminator, FieldInfo))
                else None
            )
            if isinstance(found, Discriminator):
                found = found.discriminator
            if found is not None:
                return found
        annotation = args[0]
    return None


def _literal_values(annotation: object) -> tuple[object, ...]:
    """The values of the ``Literal`` members of *annotation*."""
    return tuple(
        value
        for member in _union_members(_unwrap_annotated(annotation))
        if get_origin(inner := _unwrap_annotated(member)) is Literal
        for value in get_args(inner)
    )


type _KindReader = Callable[[object], type[VcoModel] | None]


def _kind_reader(
    annotation: object, variants: Sequence[type[VcoModel]]
) -> _KindReader | None:
    """What gives the variant of a value of the union *annotation*, or None.

    None when the union has no discriminator. A callable discriminator gives
    a tag, and the variant is the one with that ``Tag``. A discriminator that
    names a field gives the variant whose ``Literal`` holds the value of that
    field (``_field_kind_reader``). The reader gives None for a value whose
    tag no variant has.
    """
    discriminator = _discriminator_of(annotation)
    if isinstance(discriminator, str):
        return _field_kind_reader(discriminator, variants)
    if not callable(discriminator):
        return None
    by_tag: dict[Hashable, type[VcoModel]] = {}
    for member in _union_members(_unwrap_annotated(annotation)):
        variant = _unwrap_annotated(member)
        if get_origin(member) is not Annotated or not _is_vco_model_type(variant):
            continue
        for meta in get_args(member)[1:]:
            if isinstance(meta, Tag):
                _ = by_tag.setdefault(meta.tag, variant)
    tagged = cast("Callable[[object], Hashable]", discriminator)
    return lambda value: by_tag.get(tagged(value))


def _field_kind_reader(name: str, variants: Sequence[type[VcoModel]]) -> _KindReader:
    """The variant whose ``Literal`` field *name* holds a value's, else None.

    The value of the field is read from an object under the field's key or
    its python name, and from a model as its attribute.
    """
    by_value: dict[object, type[VcoModel]] = {}
    keys: list[str] = []
    for variant in variants:
        field_info = variant.model_fields.get(name)
        if field_info is None:
            continue
        keys.append(_field_alias(field_info, name))
        for value in _literal_values(_held_type(field_info)):
            _ = by_value.setdefault(value, variant)
    keys.append(name)

    def read(value: object) -> type[VcoModel] | None:
        if is_dict(value):
            tag = next((value[k] for k in keys if k in value), None)
        else:
            tag = cast("object", getattr(value, name, None))
        try:
            return by_value.get(tag)
        except TypeError:  # a value no Literal holds, and not hashable
            return None

    return read


@dataclass(frozen=True)
class ListItemType:
    """The VcoModel element type of a ``list[...]`` field.

    It is either a single model class or a discriminated union of them. In
    the union case ``validate`` lets pydantic's discriminator pick the
    variant. ``fields`` are the fields of every variant; where two variants
    have a field of one name, the first variant's wins. Variants are expected
    to share the Resolvable / KeyField fields that ``_build_input`` looks at.

    A field that holds one of several models, not in a list, has one too
    (``field_model_union``).
    """

    annotation: object
    """The element annotation as written, kept so the discriminator applies."""
    variants: tuple[type[VcoModel], ...]

    @functools.cached_property
    def _union_adapter(self) -> TypeAdapter[VcoModel]:
        return TypeAdapter[VcoModel](
            self.annotation,  # pyright: ignore[reportArgumentType]
            config=ConfigDict(hide_input_in_errors=True),
        )

    @functools.cached_property
    def _reader(self) -> _KindReader | None:
        return (
            None
            if len(self.variants) == 1
            else _kind_reader(self.annotation, self.variants)
        )

    @property
    def discriminated(self) -> bool:
        """Whether a union whose discriminator picks the variant (``kind_of``)."""
        return self._reader is not None

    def kind_of(self, value: object) -> type[VcoModel] | None:
        """The variant the union's discriminator gives for *value*, JSON or a model.

        It reads only what the discriminator reads, so the rest of *value*
        need not be valid. None for a union without a discriminator, and for
        a value whose tag no variant has. The one variant of a single type.
        """
        if len(self.variants) == 1:
            return self.variants[0]
        reader = self._reader
        return None if reader is None else reader(value)

    def read_kind(self, value: object) -> type[VcoModel] | None:
        """The variant *value*, a JSON item, is read as; None if none reads it.

        The discriminator's (``kind_of``), or for a union without one the
        variant validation reads it as.
        """
        if self.discriminated or len(self.variants) == 1:
            return self.kind_of(value)
        try:
            read = self._union_adapter.validate_python(value)
        except ValidationError:
            return None
        return type(read)

    def variant_of(self, value: object) -> type[VcoModel]:
        """The variant *value*, a JSON item or a model, is.

        The variant the discriminator gives (``kind_of``); the first variant
        with one variant, with no discriminator, or for a tag that no variant
        carries.
        """
        return self.kind_of(value) or self.variants[0]

    def validate(self, value: object, *, context: JsonObject | None = None) -> VcoModel:
        """*value* as the element type; for a union, the discriminator picks one."""
        if len(self.variants) == 1:
            return self.variants[0].model_validate(value, context=context)
        return self._union_adapter.validate_python(value, context=context)

    @property
    def name(self) -> str:
        """The class name, or for a union the variants' names joined with `` | ``."""
        return _variant_names(self.variants)

    @functools.cached_property
    def fields(self) -> dict[str, FieldInfo]:
        """The fields of every variant; for a name two variants have, the first's."""
        return _merged_fields(self.variants)


def field_model_union(fi: FieldInfo) -> ListItemType | None:
    """The union of models a field holds, not in a list; None for any other field.

    ``MISSING`` and ``None`` are set aside. The union is taken as written, with
    the discriminator of the field (``Field(discriminator=...)`` or a
    ``Discriminator`` in its markers) or of an ``Annotated`` around it.
    """
    variants = _field_model_types(fi)
    if len(variants) < 2:  # noqa: PLR2004  # a union has two members or more
        return None
    members = [
        member
        for member in _union_members(_held_type(fi))
        if _unwrap_annotated(member) is not MISSING
        and _unwrap_annotated(member) is not type(None)
    ]
    annotation: object = (
        members[0] if len(members) == 1 else Union[tuple(members)]  # pyright: ignore[reportDeprecated]  # noqa: UP007
    )
    markers = [m for m in (fi.discriminator, *fi.metadata) if m is not None]
    found = next((m for m in markers if isinstance(m, (str, Discriminator))), None)
    if found is not None and _discriminator_of(annotation) is None:
        annotation = Annotated[
            annotation,
            found if isinstance(found, Discriminator) else Discriminator(found),
        ]
    return ListItemType(annotation, variants)


def list_item_type(fi: FieldInfo) -> ListItemType | None:
    """Get the VcoModel element type of a ``list[T]`` field, or None.

    Handles plain ``list[Model]`` and
    ``list[Annotated[A | B, Discriminator(...)]]``.
    """
    for member in _union_members(_held_type(fi)):
        if get_origin(member) is not list or not (args := get_args(member)):
            continue
        element: object = args[0]
        inner = _unwrap_annotated(element)
        if _is_vco_model_type(inner):
            return ListItemType(inner, (inner,))

        variants = tuple(
            v
            for v in map(_unwrap_annotated, _union_members(inner))
            if _is_vco_model_type(v)
        )
        if len(variants) > 1:
            return ListItemType(element, variants)
        if len(variants) == 1:
            return ListItemType(variants[0], variants)
    return None


type ListKind = Literal["keyed", "value", "positional", "undeclared", "untyped", "map"]
"""How the items of a list field are told apart (``list_kind``).

``"undeclared"`` is a list of models with neither ``KeyField`` nor
``Positional()``. A patch names its items as it names those of a
``"positional"`` list, by position; the value is kept apart so that such
lists can be counted and declared.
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


def wire_name(model: type[VcoModel], name: str) -> str:
    """The JSON key field *name* of *model* is written under.

    Raises ``ValueError`` if *model* has no field of that name.
    """
    field_info = model.model_fields.get(name)
    if field_info is None:
        raise ValueError(f"{model.__name__} has no field '{name}'")
    return _field_alias(field_info, name)


def python_name(model: type[VcoModel], key: str) -> str | None:
    """The python name of the field of *model* that *key* names, or None.

    *key* is any key a patch accepts for a field: its python name, an alias,
    or its camelCase form. This is the mapping *model* has (``_alias_map``).
    """
    return model._alias_map().get(key)  # pyright: ignore[reportPrivateUsage]


def field_models(field_info: FieldInfo) -> tuple[type[VcoModel], ...]:
    """Every ``VcoModel`` class the value of a field can hold, in the order written.

    The field's own class, the classes of the items of a list, the classes of
    the values of a map and the variants of a union, each once. ``MISSING``,
    ``None`` and plain types add nothing, so a field of plain values gives an
    empty tuple.
    """
    found: dict[type[VcoModel], None] = {}
    _collect_models(_held_type(field_info), found)
    return tuple(found)


def _collect_models(annotation: object, found: dict[type[VcoModel], None]) -> None:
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
        self, model_cls: type[VcoModel], config_context: ConfigContext
    ) -> None:
        """A view of the fields of *model_cls* at *config_context*, read as asked."""
        self._model_cls: type[VcoModel] = model_cls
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
# Paginated model
# ---------------------------------------------------------------------------


class PaginatedVcoModel(VcoModel):
    """A request of a paginated VCO method; ``next_page_link`` is the page to read."""

    next_page_link: str | MISSING = Field(default=MISSING)  # ty: ignore[invalid-type-form]
    max_page_size: ClassVar[int] = 2000
    """The largest page the VCO serves for this method."""

    @classmethod
    def page_size_for(cls, max_items: int | None) -> int:
        """The page size for a read of at most *max_items* items; None for no cap."""
        if max_items is None:
            return cls.max_page_size
        return max(1, min(max_items, cls.max_page_size))


# ---------------------------------------------------------------------------
# JSON-RPC types
# ---------------------------------------------------------------------------


class JsonRpcRequest[ParamsT](VcoModel):
    """A JSON-RPC 2.0 request of *method* with *params*; its ``id`` is a time in ms."""

    jsonrpc: Literal["2.0"] = Field(default="2.0")
    id_: Annotated[int | str | None, Alias("id")] = Field(
        default_factory=lambda: int(1000 * dt.datetime.now(dt.UTC).timestamp())
    )
    method: str
    params: ParamsT | None = Field(default=None)


class JsonRpcError(VcoModel):
    """The error of a JSON-RPC response: its code, its message and the VCO's data."""

    code: int
    message: str
    data: dict[str, object] | str | list[object] | None = Field(default=None)


class JsonRpcResponse[ResultT](VcoModel):
    """A JSON-RPC 2.0 response, with its ``result`` or its ``error``."""

    jsonrpc: Literal["2.0"] = Field(default="2.0")
    id_: Annotated[int | str | None, Alias("id")] = None
    result: ResultT | None = Field(default=None)
    error: JsonRpcError | None = Field(default=None)


# ---------------------------------------------------------------------------
# Pagination
# ---------------------------------------------------------------------------


class PaginationMetadata(VcoModel):
    """The ``metaData`` of a page: whether ``more`` pages follow, and their cursors."""

    limit: int | None = None
    more: bool
    next_page_link: str | None = Field(default=None)
    prev_page_link: str | None = Field(default=None)


class PaginatedResult[ItemT: BaseModel](VcoModel):
    """One page of a paginated VCO method: its ``data`` and its ``metaData``."""

    metadata: Annotated[PaginationMetadata, Alias("metaData")]
    data: list[ItemT]


class RowsModifiedConfirmation(VcoModel):
    """The answer of a VCO write: the count of rows it changed, or an error."""

    error: str | None = None
    rows: int | None = None


class InsertionConfirmation(VcoModel):
    """The answer of a VCO insert: the new row's ``id``."""

    id_: Annotated[int, Alias("id")]


# ---------------------------------------------------------------------------
# API filters
# ---------------------------------------------------------------------------


class ApiFilter(VcoModel):
    """One condition of a VCO filter: a ``field``, an ``operator`` and a ``value``.

    ``fieldName`` and ``op`` are read as ``field`` and ``operator``.
    """

    field: str = Field(validation_alias=AliasChoices("field", "fieldName"))
    operator: str = Field(validation_alias=AliasChoices("operator", "op"))
    value: str | float | list[str | float]


type ApiFiltersList = Annotated[list[ApiFilter], annotated_types.Len(min_length=1)]


class ApiFiltersOr(VcoModel):
    """A filter group that holds when any one of its conditions does."""

    or_: Annotated[ApiFiltersList, Alias("or")]


class ApiFiltersAnd(VcoModel):
    """A filter group that holds when all of its conditions do."""

    and_: Annotated[ApiFiltersList, Alias("and")]


_BARE_FILTER_FIELD_KEYS = ("field", "fieldName")
_BARE_FILTER_OP_KEYS = ("operator", "op")
_GROUP_KEYS = ("and", "and_", "or", "or_")


def _looks_like_bare_filter(v: Mapping[object, object]) -> bool:
    """True if dict has a field-name key and an operator key but no group key."""
    return (
        any(k in v for k in _BARE_FILTER_FIELD_KEYS)
        and any(k in v for k in _BARE_FILTER_OP_KEYS)
        and not any(k in v for k in _GROUP_KEYS)
    )


def _api_filters_discriminator(v: object) -> str | None:  # noqa: PLR0911 (existing: split it when it next changes)
    if is_dict(v):
        if "and_" in v or "and" in v:
            return "and"
        if "or_" in v or "or" in v:
            return "or"
        if any(k in v for k in _BARE_FILTER_FIELD_KEYS):
            return "filter"
    if isinstance(v, ApiFilter):
        return "filter"
    if isinstance(v, ApiFiltersAnd):
        return "and"
    if isinstance(v, ApiFiltersOr):
        return "or"
    return None


type ApiFilters = Annotated[
    (
        Annotated[ApiFilter, Tag("filter")]
        | Annotated[ApiFiltersAnd, Tag("and")]
        | Annotated[ApiFiltersOr, Tag("or")]
    ),
    Discriminator(_api_filters_discriminator),
]


def _wrap_bare_filter(v: object) -> object:
    """Wrap a bare single filter into an ApiFiltersAnd group.

    Some VCO endpoints reject bare single-filter payloads — they require an
    and/or group even for a single condition.  Also normalises JSON-Schema
    keywords that LLMs confuse with filter operator keys.
    """
    if isinstance(v, ApiFilter):
        return ApiFiltersAnd(and_=[v])
    if is_dict(v):
        if "anyOf" in v or "oneOf" in v:
            return {"or": v.get("anyOf") or v.get("oneOf")}
        if "allOf" in v:
            return {"and": v["allOf"]}
        if _looks_like_bare_filter(v):
            return {"and": [v]}
    return v


type ApiGroupFilters = Annotated[
    ApiFiltersAnd | ApiFiltersOr,
    BeforeValidator(_wrap_bare_filter),
]


TREE_MAX_DEPTH: Final = 20

type TreeOperator = Literal[
    "is",
    "isNot",
    "in",
    "notIn",
    "contains",
    "notContains",
    "greaterThan",
    "greaterOrEquals",
    "lesserThan",
    "lesserOrEquals",
    "startsWith",
    "notStartsWith",
    "endsWith",
    "notEndsWith",
    "isNull",
    "isNotNull",
]
"""The operators a tree filter leaf takes."""

NULL_TREE_OPERATORS: Final[frozenset[TreeOperator]] = frozenset({"isNull", "isNotNull"})


class ApiTreeFilter(VcoModel):
    """A leaf of a tree filter; a null test carries no ``value``."""

    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")

    field: str
    operator: TreeOperator
    value: (
        StrictStr
        | StrictInt
        | StrictFloat
        | list[StrictStr | StrictInt | StrictFloat]
        | MISSING  # ty: ignore[invalid-type-form]
    ) = MISSING

    @model_validator(mode="after")
    def _check_value(self) -> Self:
        if self.operator in NULL_TREE_OPERATORS:
            if self.value is not MISSING:
                raise ValueError(
                    f"{self.operator} takes no value: the VCO refuses a leaf that "
                    f"tests for null and also carries one, so leave the value out"
                )
        elif self.value is MISSING:
            raise ValueError(
                f"{self.operator} needs a value: a leaf without one is refused by "
                f"the VCO, so give the value to compare or use isNull or isNotNull"
            )
        return self


def tree_depth(node: ApiFilterTree) -> int:
    """The levels of *node*: 1 for a leaf, one more per enclosing group."""
    if isinstance(node, ApiTreeAnd):
        children = node.and_
    elif isinstance(node, ApiTreeOr):
        children = node.or_
    else:
        return 1
    return 1 + max(tree_depth(child) for child in children)


def _check_tree_depth(node: ApiTreeAnd | ApiTreeOr) -> None:
    if tree_depth(node) > TREE_MAX_DEPTH:
        raise ValueError(
            f"a tree filter nests at most {TREE_MAX_DEPTH} levels: the VCO refuses "
            f"a deeper one, so split the conditions into fewer nested groups"
        )


class ApiTreeAnd(VcoModel):
    """A tree filter group that holds when all of its children do."""

    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")

    and_: Annotated[
        list[ApiFilterTree], annotated_types.Len(min_length=1), Alias("and")
    ]

    @model_validator(mode="after")
    def _check_depth(self) -> Self:
        _check_tree_depth(self)
        return self


class ApiTreeOr(VcoModel):
    """A tree filter group that holds when any one of its children does."""

    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")

    or_: Annotated[list[ApiFilterTree], annotated_types.Len(min_length=1), Alias("or")]

    @model_validator(mode="after")
    def _check_depth(self) -> Self:
        _check_tree_depth(self)
        return self


def _tree_discriminator(v: object) -> str | None:
    if is_dict(v):
        if "and" in v or "and_" in v:
            return "and"
        return "or" if "or" in v or "or_" in v else "leaf"
    if isinstance(v, ApiTreeAnd):
        return "and"
    if isinstance(v, ApiTreeOr):
        return "or"
    return "leaf" if isinstance(v, ApiTreeFilter) else None


type ApiFilterTree = Annotated[
    (
        Annotated[ApiTreeFilter, Tag("leaf")]
        | Annotated[ApiTreeAnd, Tag("and")]
        | Annotated[ApiTreeOr, Tag("or")]
    ),
    Discriminator(_tree_discriminator),
]
"""A link insights filter: one leaf or an ``and``/``or`` group, nested to 20 levels."""

ApiTreeAnd.model_rebuild()
ApiTreeOr.model_rebuild()
# Each group embeds the other's schema; a second pass carries the aliases set late.
ApiTreeAnd.model_rebuild(force=True)
ApiTreeOr.model_rebuild(force=True)


# ---------------------------------------------------------------------------
# Utility types
# ---------------------------------------------------------------------------


class Tinyint(IntEnum):
    """A VCO flag sent as 0 or 1."""

    ZERO = 0
    ONE = 1


_EPOCH = dt.datetime.fromtimestamp(0, dt.UTC)


def check_time_is_never(timestamp: object) -> object:
    """Map VCO's "never" timestamp (``0000-00-00 00:00:00``) to the Unix epoch."""
    if isinstance(timestamp, str) and timestamp.startswith("0000-00-00 00:00:00"):
        return _EPOCH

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


class ApiInterval(VcoModel):
    """The time interval of a VCO request: its ``start``, and its ``end`` when given."""

    start: VcoTimestamp
    end: VcoTimestamp | MISSING = MISSING  # ty: ignore[invalid-type-form]


def missing_or[T, D](value: T | MISSING, default: D) -> T | D:  # ty: ignore[invalid-type-form]
    """Return *value* unless it is MISSING, in which case return *default*."""
    return default if value is MISSING else value


value_or = missing_or
"""Alias of :func:`missing_or`."""
