"""How a patched value is validated, and where a validation error is in python names."""

from __future__ import annotations

import functools
from dataclasses import dataclass
from typing import (
    TYPE_CHECKING,
    LiteralString,
    cast,
    get_args,
    get_origin,
)

from pydantic import (
    ConfigDict,
    TypeAdapter,
    ValidationError,
)
from pydantic_core import InitErrorDetails, PydanticCustomError

from .base import (
    ListItemType,
    ListKind,
    VcoModelBase,
    _field_model_type,  # pyright: ignore[reportPrivateUsage]
    _field_model_types,  # pyright: ignore[reportPrivateUsage]
    _held_type,  # pyright: ignore[reportPrivateUsage]
    _is_vco_model_type,  # pyright: ignore[reportPrivateUsage]
    _union_members,  # pyright: ignore[reportPrivateUsage]
    _unwrap_annotated,  # pyright: ignore[reportPrivateUsage]
    field_models,
    list_item_type,
    list_kind,
    python_name,
)
from .fields import (
    FixedList,
    get_fixed_list,
    get_key_spec,
    get_name_of,
)
from .patch import (
    PatchError,
)
from .path import (
    Path,
    PathPart,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping, Sequence

    from pydantic.fields import FieldInfo


def validate_patched_value(
    adapter: TypeAdapter[object],
    value: object,
    models: Sequence[type[VcoModelBase]],
    path: Path,
) -> object:
    """*value* validated by *adapter* the way a patched value is.

    This is the one place that does it.

    The patch context (``{"patch": True}``) stops ``DefaultingScalar`` and
    ``DefaultingModel`` from turning a bad value into the default. A value that
    fails raises ``PatchError`` at *path* (a path in python names), from the
    ``ValidationError``, which is its cause without the input; the places in its
    message are in python names of the classes in *models*, the ones the value
    is made of. A boolean given for a value that is not one raises as well
    (``refuse_bool_as_number``). ``Owned.set_local`` validates through this.
    """
    validated = patch_validated(adapter.validate_python, value, models, path)
    refuse_bool_as_number(value, validated, path)
    return validated


def refuse_bool_as_number(given: object, stored: object, path: Path) -> None:
    """Raise ``PatchError`` at *path* for a boolean *given* where *stored* is none.

    *stored* is what validation made of *given*. Pydantic reads ``True`` as
    the integer 1, so ``{"vlan_id": true}`` would otherwise be VLAN 1. A
    boolean is taken only where the field holds one.
    """
    # Only *given* itself is compared: a boolean nested in a ``dict[str, int]``
    # value or a list of lists is not (no configuration model has such a field).
    if isinstance(given, bool) and not isinstance(stored, bool):
        word = "true" if given else "false"
        raise PatchError(
            f"{word} is a boolean, which this value does not take: "
            f"it would be read as {stored!r}; send a number",
            path,
            "invalid_value",
        )


def python_place(
    loc: Sequence[int | str], models: Sequence[type[VcoModelBase]]
) -> Path:
    """Where in the value an error is, in python names.

    *loc* is the ``loc`` of one error of a ``ValidationError``, and *models*
    are the classes the validated value is made of.

    A part that names a field of the model classes in hand, by any name
    ``merge_patch`` accepts, becomes its python name, and the walk goes on
    in the classes that field's value is made of. Any other part is kept
    as it is: a list position, a map key, the tag or the name of a union
    member. The part after a map field is the key, and the part after a
    union (or after the position in a list of a union) is its tag, even
    when that text is also the name of a field below: it is kept, and the
    walk goes on in the value's classes.
    """
    parts: list[PathPart] = []
    current = tuple(models)
    keep = 0  # the parts that follow a field and are not fields
    for part in loc:
        if keep:
            keep -= 1
            parts.append(part)
            continue
        if isinstance(part, str) and current:
            found = _field_named(current, part)
            if found is not None:
                owner, name = found
                parts.append(name)
                current = field_models(owner.model_fields[name])
                keep = _parts_before_fields(owner.model_fields[name])
                continue
        parts.append(part)
    return Path(parts)


def _field_named(
    models: Sequence[type[VcoModelBase]], key: str
) -> tuple[type[VcoModelBase], str] | None:
    """The first of *models* with a field *key* names, and that field's python name."""
    for model in models:
        if (name := python_name(model, key)) is not None:
            return model, name
    return None


def _parts_before_fields(field_info: FieldInfo) -> int:
    """How many parts of an error's location follow *field_info*'s name.

    They come before the fields of its models.

    A map gives its key; a list gives the position of the item (and, for a
    union of models, the tag of the member); a union of models gives the tag.
    """
    spec = list_spec(field_info)
    if spec is not None:
        if spec.kind == "map":
            return 1
        if spec.item_type is not None:
            return 1 + (len(spec.item_type.variants) > 1)
        return 0
    return int(len(_field_model_types(field_info)) > 1)


def validation_lines(exc: ValidationError, models: Sequence[type[VcoModelBase]]) -> str:
    """What a ``ValidationError`` says, one ``place: message`` per error.

    The errors are joined by ``"; "``.

    The place is in python names (``python_place``), where *models* are the
    classes the validated value is made of; it is left out for an error of
    the value itself.
    """
    return placed_lines(
        (python_place(error["loc"], models), error["msg"])
        for error in exc.errors(include_url=False)
    )


def placed_lines(errors: Iterable[tuple[Path, str]]) -> str:
    """One ``place: message`` for each of *errors*, a place with what is wrong there.

    The lines are joined by ``"; "``. An empty place, that of the value
    itself, is left out of its line.
    """
    return "; ".join(f"{place}: {text}" if place else text for place, text in errors)


def without_input(exc: ValidationError) -> ValidationError:
    """*exc* as an error whose text quotes no input value.

    ``errors()`` still holds them.

    Pydantic reads ``hide_input_in_errors`` from the outermost validator, which
    for a field typed as one model is a validator without the model's config. An
    error chained under a ``PatchError`` is rebuilt here, so no place that
    validates a patch value has to get that right.
    """
    details: list[InitErrorDetails] = []
    for error in exc.errors(include_url=False):
        detail = InitErrorDetails(
            type=error["type"], loc=error["loc"], input=error["input"]
        )
        if "ctx" in error:
            detail["ctx"] = error["ctx"]
        try:
            _ = ValidationError.from_exception_data("", [detail])
        except KeyError:  # an error type of a validator of ours, not pydantic's
            detail["type"] = PydanticCustomError(
                cast("LiteralString", error["type"]),
                cast("LiteralString", error["msg"]),
            )
        details.append(detail)
    return ValidationError.from_exception_data(exc.title, details, hide_input=True)


def patch_validated[T](
    validate: Callable[..., T],
    value: object,
    models: Sequence[type[VcoModelBase]],
    path: Path,
) -> T:
    """*value* as ``validate(value, context={"patch": True})`` gives it.

    ``PatchError`` at *path* if it is refused.

    The error's cause is the ``ValidationError`` without its input, and the
    error is raised outside the ``except`` block: raised inside, it would
    also hold the original as its ``__context__``, and that text quotes the
    patch value.
    """
    try:
        return validate(value, context={"patch": True})
    except ValidationError as exc:
        refusal = PatchError(
            "invalid value: " + validation_lines(exc, models), path, "invalid_value"
        )
        refusal.__cause__ = without_input(exc)
    raise refusal


def _key_name_of(item_type: ListItemType | None, key_path: str) -> type[object] | None:
    """The identity type the field at *key_path* of the list's items names, or None.

    The field names it with ``NameOf``.
    """
    if item_type is None:
        return None
    fields: Mapping[str, FieldInfo] = item_type.fields
    *parents, leaf = key_path.split(".")
    for part in parents:
        parent_info = fields.get(part)
        sub_type = None if parent_info is None else _field_model_type(parent_info)
        if sub_type is None:
            return None
        fields = sub_type.model_fields
    leaf_info = fields.get(leaf)
    identity_type: type[object] | None = (
        None if leaf_info is None else get_name_of(leaf_info)
    )
    return identity_type


@dataclass(frozen=True, eq=False)
class ListSpec:
    """How a list field's items, or a map field's values, are named and built."""

    kind: ListKind
    key_paths: tuple[str, ...]
    """The ``KeyField`` paths of a keyed list, one per part of its key.

    Empty for any other list.
    """
    alt_path: str | None
    """The ``KeyField`` alt key path of a keyed list that has one."""
    label_path: str | None
    """The ``KeyField`` label path of a keyed list that has one."""
    item_type: ListItemType | None
    """The model type of the items of a list of models."""
    element: TypeAdapter[object] | None
    """Validates one entry of a list that is not of models."""
    map_type: type[VcoModelBase] | None
    """The model type of the values of a map, when it has one."""
    map_key: TypeAdapter[object] | None
    """Validates the key of a new entry of a map."""
    name_identity: type[object] | None
    """What the one-part key of a keyed list is the ``NameOf``, if it is one."""
    fixed: FixedList | None
    """The ``FixedList`` of a keyed list of models whose entries are fixed."""
    fold_case: bool
    """Whether the keys of a keyed list are compared ignoring letter case."""


@functools.cache
def list_spec(field_info: FieldInfo) -> ListSpec | None:
    """The ``ListSpec`` of a list or map field (``list_kind``); None for any other."""
    kind = list_kind(field_info)
    if kind is None:
        return None
    key_spec = get_key_spec(field_info) if kind == "keyed" else None
    key_paths = () if key_spec is None else key_spec.paths
    item_type = list_item_type(field_info)
    element: TypeAdapter[object] | None = None
    map_type: type[VcoModelBase] | None = None
    map_key: TypeAdapter[object] | None = None
    if kind == "map":
        key_type, value_type = _type_args(field_info, dict)
        value_types = [m for m in _members_of(value_type) if _is_vco_model_type(m)]
        map_type = value_types[0] if len(value_types) == 1 else None
        map_key = TypeAdapter[object](
            key_type,  # pyright: ignore[reportArgumentType]
            config=ConfigDict(hide_input_in_errors=True),
        )
    elif item_type is None:
        element = TypeAdapter[object](
            _type_args(field_info, list)[0],  # pyright: ignore[reportArgumentType]
            config=ConfigDict(hide_input_in_errors=True),
        )
    return ListSpec(
        kind,
        key_paths,
        None if key_spec is None else key_spec.alt,
        None if key_spec is None else key_spec.label,
        item_type,
        element,
        map_type,
        map_key,
        _key_name_of(item_type, key_paths[0]) if len(key_paths) == 1 else None,
        get_fixed_list(field_info) if kind == "keyed" and item_type else None,
        key_spec is not None and key_spec.fold_case,
    )


def _type_args(field_info: FieldInfo, origin: type) -> tuple[object, ...]:
    """The arguments of the ``origin[...]`` member of the field's annotation.

    *origin* is ``list`` or ``dict``.
    """
    for member in _members_of(_held_type(field_info)):
        if get_origin(member) is origin and (args := get_args(member)):
            return args
    return (object, object)


def _members_of(annotation: object) -> list[object]:
    """The members of a union annotation, each without ``Annotated``."""
    return [_unwrap_annotated(m) for m in _union_members(_unwrap_annotated(annotation))]
