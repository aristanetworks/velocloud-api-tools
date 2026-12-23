"""``VcoModelBase``, the helpers that read a model's fields, and utility types.

Provides:
- ``VcoModelBase`` with compact and context-aware serialization; ``model.VcoModel``
  adds ``merge_patch`` and the named documents
- ``VcoModelBase.mark_detached``: a model a write replaced refuses edits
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

patch
    A JSON-like ``dict[str, object]`` merged into a model by ``merge_patch``.
    Keys that start with ``_`` are merge directives (e.g. ``_position``).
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

from pydantic import (
    MISSING,
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Discriminator,
    PrivateAttr,
    SerializationInfo,
    SerializerFunctionWrapHandler,
    Tag,
    TypeAdapter,
    ValidationError,
    model_serializer,
)
from pydantic.alias_generators import to_camel
from pydantic.fields import FieldInfo
from pydantic_core import PydanticUndefined

from pyvelo.core.errors import DetachedObjectError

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
from .narrowing import is_dict, is_list
from .owned import Owned, unwrap
from .path import (
    Key,
    KeyScalar,
    KeyValue,
    Path,
)

if TYPE_CHECKING:
    from collections.abc import (
        Sequence,
    )


_HEX_OCTET: Final = "[0-9A-Fa-f]{2}"
MAC_ADDRESS: Final = re.compile(rf"^{_HEX_OCTET}(:{_HEX_OCTET}){{5}}$")
"""A MAC address: six colon-separated hex octets, such as 00:00:5e:00:53:01."""
HEX_OCTETS: Final = re.compile(rf"{_HEX_OCTET}(:{_HEX_OCTET})*")
"""One or more colon-separated hex octets, such as 0a:0b:0c."""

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


def _not_json(what: str, value: object, parts: tuple[str | int, ...]) -> TypeError:
    """The refusal of *value*, a *what* (key or value) at *parts* of a document.

    It names the place and the type, and quotes no value.
    """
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


def _is_vco_model_type(tp: object) -> TypeIs[type[VcoModelBase]]:
    return isinstance(tp, type) and issubclass(tp, VcoModelBase)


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
    if isinstance(a, VcoModelBase) and isinstance(b, VcoModelBase):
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


type _Place = tuple[str | int, ...]
"""Where a model is from another: dump keys (``str``) and list positions (``int``)."""


def models_inside(value: object, place: _Place) -> Iterator[tuple[_Place, BaseModel]]:
    """Every pydantic model in *value*, at any depth, with its place.

    *value* is at *place*.

    Walks as ``_propagate_context`` does: fields, extra values, lists and
    dicts. A model comes before the models inside it. A field is named by its
    dump key (its alias), a dict entry by its key as text, as in a JSON dump.
    A pydantic model that is not a ``VcoModel`` is yielded and not entered.
    """
    if isinstance(value, BaseModel) and not isinstance(value, VcoModelBase):
        yield place, value
    elif isinstance(value, VcoModelBase):
        yield place, value
        for name, field_info in type(value).model_fields.items():
            key = _field_alias(field_info, name)
            yield from models_inside(_field_value(value, name), (*place, key))
        extra: Mapping[str, object] = value.model_extra or {}
        for key, item in extra.items():
            yield from models_inside(item, (*place, key))
    elif isinstance(value, Owned):
        yield from models_inside(value.stored, place)  # pyright: ignore[reportUnknownMemberType]
    elif is_list(value):
        for index, item in enumerate(value):
            yield from models_inside(item, (*place, index))
    elif is_dict(value):
        for key, item in value.items():
            text = key if isinstance(key, str) else str(key)
            yield from models_inside(item, (*place, text))


_ADDED = "__pyvelo_added__"
"""The ``__dict__`` entry of a model an ``add`` built (``VcoModel.mark_added``).

No field or alias is named so.
"""


def raise_detached(model: VcoModelBase, name: str) -> Never:
    """Raise ``DetachedObjectError`` for an edit of *name* through *model*."""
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


def ref_only_fields(model_cls: type[VcoModelBase]) -> Mapping[str, str | None]:
    """The ``RefOnly`` fields of *model_cls*.

    Each comes with the default ref name of its marker.

    Computed once, when the class is complete. Empty for a class with none.
    """
    return model_cls._ref_only_fields  # pyright: ignore[reportPrivateUsage]


def _fill_ref(model: VcoModelBase, name: str) -> None:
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


def _install_ref_filling(cls: type[VcoModelBase]) -> None:  # noqa: C901 (existing: split it when it next changes)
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

        def setattr_filling_ref(self: VcoModelBase, name: str, value: object) -> None:
            previous_setattr(self, name, value)
            if name in type(self)._ref_only_fields:  # pyright: ignore[reportPrivateUsage]
                _fill_ref(self, name)

        _REF_FILLING_HOOKS.add(setattr_filling_ref)
        cls.__setattr__ = setattr_filling_ref

    previous_post_init = cls.model_post_init
    if previous_post_init not in _REF_FILLING_HOOKS:

        def post_init_filling_ref(
            self: VcoModelBase, validation_context: object, /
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
    A model a write replaced (``mark_detached``) refuses edits. ``model.VcoModel``
    is this class with the operations built on it (``merge_patch``, the named
    documents): models derive from that one, and the modules those operations
    are made of work on this one.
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
    def __setattr__(self, name: str, value: object) -> None:
        # Every assignment to every model runs through here, also while it is
        # built: one read of the private attributes, which may not be set yet.
        if not name.startswith("_") and self.is_detached:
            raise_detached(self, name)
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
            raise_detached(self, name)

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
        marked = list(models_inside(self, ()))
        for _, model in marked:
            if isinstance(model, VcoModelBase):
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


def _field_model_type(fi: FieldInfo) -> type[VcoModelBase] | None:  # pyright: ignore[reportUnusedFunction]  # imported by core.merge and core.rebase
    """Get the VcoModel class from an annotation.

    The annotation is like ``T`` or ``T | MISSING | None``.
    """
    return next(
        (m for m in _union_members(_held_type(fi)) if _is_vco_model_type(m)), None
    )


def _field_model_types(fi: FieldInfo) -> tuple[type[VcoModelBase], ...]:  # pyright: ignore[reportUnusedFunction]  # imported by core.changes and core.merge
    """Every VcoModel class a field's value can be, in the order written.

    Handles ``T | MISSING | None`` and (discriminated) unions of models, also
    inside ``Annotated``: ``Annotated[A | B, Discriminator(...)] | None``.
    """
    found: list[type[VcoModelBase]] = []
    for member in _union_members(_held_type(fi)):
        for inner in _union_members(_unwrap_annotated(member)):
            model = _unwrap_annotated(inner)
            if _is_vco_model_type(model) and model not in found:
                found.append(model)
    return tuple(found)


def _merged_fields(variants: Iterable[type[VcoModelBase]]) -> dict[str, FieldInfo]:
    """The fields of every one of *variants*; for a name two have, the first's."""
    fields: dict[str, FieldInfo] = {}
    for variant in variants:
        for name, fi in variant.model_fields.items():
            _ = fields.setdefault(name, fi)
    return fields


def _variant_names(variants: Iterable[type[VcoModelBase]]) -> str:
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


type _KindReader = Callable[[object], type[VcoModelBase] | None]


def _kind_reader(
    annotation: object, variants: Sequence[type[VcoModelBase]]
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
    by_tag: dict[Hashable, type[VcoModelBase]] = {}
    for member in _union_members(_unwrap_annotated(annotation)):
        variant = _unwrap_annotated(member)
        if get_origin(member) is not Annotated or not _is_vco_model_type(variant):
            continue
        for meta in get_args(member)[1:]:
            if isinstance(meta, Tag):
                _ = by_tag.setdefault(meta.tag, variant)
    tagged = cast("Callable[[object], Hashable]", discriminator)
    return lambda value: by_tag.get(tagged(value))


def _field_kind_reader(
    name: str, variants: Sequence[type[VcoModelBase]]
) -> _KindReader:
    """The variant whose ``Literal`` field *name* holds a value's, else None.

    The value of the field is read from an object under the field's key or
    its python name, and from a model as its attribute.
    """
    by_value: dict[object, type[VcoModelBase]] = {}
    keys: list[str] = []
    for variant in variants:
        field_info = variant.model_fields.get(name)
        if field_info is None:
            continue
        keys.append(_field_alias(field_info, name))
        for value in _literal_values(_held_type(field_info)):
            _ = by_value.setdefault(value, variant)
    keys.append(name)

    def read(value: object) -> type[VcoModelBase] | None:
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
    variants: tuple[type[VcoModelBase], ...]

    @functools.cached_property
    def _union_adapter(self) -> TypeAdapter[VcoModelBase]:
        return TypeAdapter[VcoModelBase](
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

    def kind_of(self, value: object) -> type[VcoModelBase] | None:
        """The variant the union's discriminator gives for *value*, JSON or a model.

        It reads only what the discriminator reads, so the rest of *value*
        need not be valid. None for a union without a discriminator, and for
        a value whose tag no variant has. The one variant of a single type.
        """
        if len(self.variants) == 1:
            return self.variants[0]
        reader = self._reader
        return None if reader is None else reader(value)

    def read_kind(self, value: object) -> type[VcoModelBase] | None:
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

    def variant_of(self, value: object) -> type[VcoModelBase]:
        """The variant *value*, a JSON item or a model, is.

        The variant the discriminator gives (``kind_of``); the first variant
        with one variant, with no discriminator, or for a tag that no variant
        carries.
        """
        return self.kind_of(value) or self.variants[0]

    def validate(
        self, value: object, *, context: JsonObject | None = None
    ) -> VcoModelBase:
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

    *key* is any key a patch accepts for a field: its python name, an alias,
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


def can_hold(model_cls: type[VcoModelBase], target: type[VcoModelBase]) -> bool:
    """Whether a model of *model_cls* is a *target* or can hold one, at any depth."""
    return target in models_below(model_cls)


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
