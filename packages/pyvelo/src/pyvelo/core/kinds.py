"""What two kinds of an item share, read from the class hierarchy.

The members of a union of models (the kinds of a routed interface, of an NSD
route) are subclasses of one base where they hold the same thing. A field the
nearest common base declares means the same in both kinds, so an item that
changes kind keeps it (``changed_kind``). A field each member declares for
itself does not count, whatever its name: it may mean another thing, or take
other values.
"""

from collections.abc import Mapping

from pydantic.fields import FieldInfo

from .base import VcoModel


def common_base(a: type[VcoModel], b: type[VcoModel]) -> type[VcoModel]:
    """The nearest ``VcoModel`` class in the MROs of both *a* and *b*.

    It is the first class of *a*'s MRO that is in *b*'s too: *a* itself when
    *b* is a subclass of it. It is ``VcoModel`` when they share nothing closer.
    """
    for cls in a.__mro__:
        if issubclass(cls, VcoModel) and cls in b.__mro__:
            return cls
    return VcoModel


def _aliases(field_info: FieldInfo) -> tuple[object, object, object]:
    """The keys a field is read and dumped under, as its declaration gives them."""
    return (
        field_info.alias,
        field_info.validation_alias,
        field_info.serialization_alias,
    )


def shared_fields(a: type[VcoModel], b: type[VcoModel]) -> tuple[str, ...]:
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


def changed_kind[M: VcoModel](
    item: VcoModel,
    new_cls: type[M],
    given: Mapping[str, object] | None = None,
) -> M:
    """A *new_cls* that holds what *item* holds in the fields the two kinds share.

    It is built with ``model_validate`` from the item's shared fields
    (``shared_fields``), as the item holds them, in python names. Only the
    fields the item had set (``model_fields_set``) are given, so a field the
    item never read stays unset, and a field only *new_cls* has takes its
    default. *given* holds the input of the fields *new_cls* requires and the
    item cannot give, under the keys its validation reads; it is validated
    with the rest, and a required field neither gives raises
    ``ValidationError``.

    The new model takes the item's config context (``for_context``). It holds
    no ``model_extra``: stored keys no model declares are dropped. A parse
    makes no ``NewItemId``: an ID the base declares is carried, and one that
    is not shared stays unset. It is not marked added.
    """
    data: dict[str, object] = {
        name: getattr(item, name)
        for name in shared_fields(type(item), new_cls)
        if name in item.model_fields_set
    }
    if given is not None:
        data.update(given)
    context = item.config_context
    new = new_cls.model_validate(
        data, context=None if context is None else {"config_level": context}
    )
    if context is not None:
        _ = new.for_context(context)
    return new
