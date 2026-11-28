"""What two kinds of an item share, read from the class hierarchy.

The members of a union of models (the kinds of a routed interface, of an NSD
route) are subclasses of one base where they hold the same thing. A field the
nearest common base declares means the same in both kinds. A field each member
declares for itself does not count, whatever its name: it may mean another
thing, or take other values.
"""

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
