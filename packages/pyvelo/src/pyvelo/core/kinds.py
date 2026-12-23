"""What two kinds of an item share, read from the class hierarchy.

The members of a union of models (the kinds of a routed interface, of an NSD
route) are subclasses of one base where they hold the same thing. A field the
nearest common base declares means the same in both kinds, so an item that
changes kind keeps it (``changed_kind``). A field each member declares for
itself is not shared, whatever its name: it may take other values. The item
keeps its value only when the new kind's field takes it (``carried_fields``).
"""

from collections.abc import Mapping

from pydantic import ValidationError
from pydantic.fields import FieldInfo

from .base import VcoModelBase
from .fields import is_new_item_id
from .layers import inner_adapter


def common_base(a: type[VcoModelBase], b: type[VcoModelBase]) -> type[VcoModelBase]:
    """The nearest model class in the MROs of both *a* and *b*.

    It is the first class of *a*'s MRO that is in *b*'s too: *a* itself when
    *b* is a subclass of it. It is ``VcoModelBase`` when they share nothing closer.
    """
    for cls in a.__mro__:
        if issubclass(cls, VcoModelBase) and cls in b.__mro__:
            return cls
    return VcoModelBase


def _aliases(field_info: FieldInfo) -> tuple[object, object, object]:
    """The keys a field is read and dumped under, as its declaration gives them."""
    return (
        field_info.alias,
        field_info.validation_alias,
        field_info.serialization_alias,
    )


def shared_fields(a: type[VcoModelBase], b: type[VcoModelBase]) -> tuple[str, ...]:
    """The python names of the fields ``common_base(a, b)`` declares, in field order.

    A field the base declares and *a* or *b* declares again counts only if its
    aliases are those of the base: under another key it is another field of
    the stored data.
    """
    base = common_base(a, b)
    return tuple(
        name
        for name, field_info in base.model_fields.items()
        if _aliases(a.model_fields[name])
        == _aliases(field_info)
        == _aliases(b.model_fields[name])
    )


def carried_fields(
    item: VcoModelBase, new_cls: type[VcoModelBase]
) -> dict[str, object]:
    """What *item* holds that a *new_cls* made from it keeps, by python name.

    The fields the two kinds share (``shared_fields``) that the item had set
    (``model_fields_set``), as the item holds them. Then each field both
    kinds declare that they do not share, when the value the item holds is
    one the new kind's field takes: validated alone, as a patch value is
    (``inner_adapter``). A value it refuses (another kind's tag, a model of
    another class) is not kept, and the field takes its default. An item ID
    (``NewItemId``) each kind declares for itself is the old kind's own, and
    is not kept.
    """
    held = type(item)
    shared = shared_fields(held, new_cls)
    carried: dict[str, object] = {
        name: getattr(item, name) for name in shared if name in item.model_fields_set
    }
    for name in held.model_fields:
        if name in shared or name not in new_cls.model_fields:
            continue
        if name not in item.model_fields_set or is_new_item_id(
            new_cls.model_fields[name]
        ):
            continue
        value: object = getattr(item, name)
        try:
            _ = inner_adapter(new_cls, name).validate_python(
                value, context={"patch": True}
            )
        except ValidationError:
            continue
        carried[name] = value
    return carried


def changed_kind[M: VcoModelBase](
    item: VcoModelBase,
    new_cls: type[M],
    given: Mapping[str, object] | None = None,
) -> M:
    """A *new_cls* that holds what *item* holds and the new kind keeps.

    It is built with ``model_validate`` from what the new kind keeps of the
    item (``carried_fields``), in python names: the fields the two kinds
    share, and those both declare where the new kind takes the value held.
    A field the item never read stays unset, and a field only *new_cls* has
    takes its default. *given* holds the input of the fields *new_cls*
    requires and the item cannot give, under the keys its validation reads;
    it is validated with the rest, and a required field neither gives raises
    ``ValidationError``.

    The new model takes the item's config context (``for_context``). It holds
    no ``model_extra``: stored keys no model declares are dropped. A parse
    makes no ``NewItemId``: an ID the base declares is carried, and one that
    is not shared stays unset. It is not marked added.
    """
    data = carried_fields(item, new_cls)
    if given is not None:
        data.update(given)
    context = item.config_context
    new = new_cls.model_validate(
        data, context=None if context is None else {"config_level": context}
    )
    if context is not None:
        _ = new.for_context(context)
    return new
