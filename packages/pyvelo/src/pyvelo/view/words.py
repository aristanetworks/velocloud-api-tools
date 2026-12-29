"""Settings in words: the fields of a model that are not what they usually are."""

from collections.abc import Collection, Iterator, Mapping
from typing import Final

from pydantic import BaseModel

from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.view.answer import shown_name
from pyvelo.wire.routed_rows import PortRole

_MODE: Final = "mode"


def _scalar(value: str | float) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return shown_name(value) if isinstance(value, str) else str(value)


def _leaves(at: str, value: Json) -> Iterator[str]:
    if is_dict(value):
        for key, item in value.items():
            step = "" if key == _MODE else shown_name(key)
            yield from _leaves(f"{at} {step}".strip(), item)
    elif is_list(value):
        if value:
            listed = " ".join(_item(item) for item in value)
            yield f"{at} {listed}".strip()
    elif value not in (None, ""):
        yield f"{at} {_scalar(value)}".strip()


def _item(value: Json) -> str:
    if is_dict(value) or is_list(value):
        return f"({', '.join(_leaves('', value))})"
    return "null" if value is None else _scalar(value)


def words(value: BaseModel, *, without: Collection[str] = ()) -> str:
    """*value*'s fields that differ from their defaults, less *without*, on one line."""
    stated: Json = value.model_dump(
        mode="json", exclude_defaults=True, exclude=set(without)
    )
    return ", ".join(_leaves("", stated))


def _defaults(kind: type[BaseModel], *, without: Collection[str] = ()) -> str:
    defaults: Mapping[str, object] = {
        name: info.get_default(call_default_factory=True)
        for name, info in kind.model_fields.items()
        if name not in without and not info.is_required()
    }
    whole = kind.model_construct(None, **defaults)
    stated: Json = whole.model_dump(mode="json", include=set(defaults), warnings=False)
    return ", ".join(_leaves("", stated))


def usual(
    kind: type[BaseModel], by_side: Mapping[PortRole, type[BaseModel]] | None = None
) -> str:
    """The defaults `words` leaves out for a *kind*, then what each side adds."""
    added = "".join(
        f"; on a {side} port, {_defaults(own, without=kind.model_fields)}"
        for side, own in (by_side or {}).items()
    )
    return f"left out where usual: {_defaults(kind)}{added}"
