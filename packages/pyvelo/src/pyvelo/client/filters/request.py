"""The base of every request a ``FilterSpec`` read sends."""

from collections.abc import Mapping
from typing import Any, ClassVar, Final, NamedTuple, override

from pydantic import AliasChoices, ConfigDict, model_validator
from pydantic.fields import FieldInfo

from pyvelo.client.filters.spec import FilterSpec
from pyvelo.core.model import VcoModel

_RAW_FILTERS = (
    "a filter set on the request skips pyvelo's field, operator and ID checks and "
    "the read's defaults, so a misnamed field or a bare condition reaches the VCO "
    "unchecked and the read comes back silently wrong. Pass the filter to the "
    "operation as filters="
)
_UNKNOWN_KEYS = (
    "the request does not declare them, so they would never reach the VCO and the "
    "read would come back silently as if they were never set: unfiltered, unsorted "
    "or over another span. Check each against the request's fields"
)
_RAW_SORT = (
    "a sort set on the request skips pyvelo's sort checks, its tie key and its "
    "ordering of the keys the VCO cannot sort by, so the rows come back silently "
    "in another order. Pass the sort to the operation as sort="
)
_RAW_QUICK_SEARCH = (
    "quick_search set on the request skips pyvelo's escaping and its filter report, "
    "so the search is matched other than as written and goes unreported. Pass it "
    "to the operation as quick_search="
)
_REFUSED: Final[Mapping[str, str]] = {
    "filters": _RAW_FILTERS,
    "sort_by": _RAW_SORT,
    "sort": _RAW_SORT,
    "quick_search": _RAW_QUICK_SEARCH,
}
"""Why a caller may not set each field pyvelo fills; one with no entry is accepted."""


class _Refused(NamedTuple):
    keys: frozenset[str]
    default: object
    reason: str


class FilterableRequest(VcoModel):
    """A request whose filters and sort reach the VCO only through the operation."""

    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")
    filterable: ClassVar[FilterSpec[Any]]
    _refused: ClassVar[tuple[_Refused, ...]] = ()

    @model_validator(mode="before")
    @classmethod
    def _refuse_unknown_keys(cls, data: object) -> object:
        if isinstance(data, dict):
            keys = _keys(cls)
            unknown = sorted(str(key) for key in data if key not in keys)
            if unknown:
                raise ValueError(f"{', '.join(unknown)}: {_UNKNOWN_KEYS}")
        return data

    @model_validator(mode="before")
    @classmethod
    def _refuse_fields_pyvelo_fills(cls, data: object) -> object:
        if isinstance(data, Mapping):
            for keys, default, reason in cls._refused:
                given = [data[key] for key in keys if key in data]  # pyright: ignore[reportUnknownVariableType]  # validator input is untyped JSON or keywords
                if any(value != default for value in given):  # pyright: ignore[reportUnknownVariableType]  # validator input is untyped JSON or keywords
                    raise ValueError(reason)
        return data

    @classmethod
    @override
    def __pydantic_init_subclass__(cls, **kwargs: Any) -> None:
        super().__pydantic_init_subclass__(**kwargs)
        cls._refused = tuple(
            _Refused(frozenset(_field_keys(name, info)), info.default, reason)
            for name, info in cls.model_fields.items()
            if info.init is False and (reason := _REFUSED.get(name)) is not None
        )
        spec = cls.__dict__.get("filterable")
        if spec is None:
            return
        if not spec.ranks_only and "filters" not in cls.model_fields:
            raise TypeError(
                f"{cls.__name__} declares filterable but has no filters field: the "
                f"read's filter would have no request field to travel in and would "
                f"never reach the VCO. Declare a filters field that defaults to MISSING"
            )
        if spec.ranks and "sort" not in cls.model_fields:
            raise TypeError(
                f"{cls.__name__} declares ranks but has no sort field: its rank would "
                f"never reach the VCO, which would keep other top rows. Declare a "
                f"sort field that defaults to MISSING"
            )
        if spec.sort_item is not None and "sort_by" not in cls.model_fields:
            raise TypeError(
                f"{cls.__name__} declares a sort_item but has no sort_by field: its "
                f"sort keys would never reach the VCO and rows would come back in "
                f"another order. Declare a sort_by field that defaults to MISSING"
            )


def _field_keys(name: str, info: FieldInfo) -> set[str]:
    keys = {name, info.alias or name}
    alias = info.validation_alias
    if isinstance(alias, str):
        keys.add(alias)
    elif isinstance(alias, AliasChoices):
        keys |= {choice for choice in alias.choices if isinstance(choice, str)}
    return keys


def _keys(cls: type[FilterableRequest]) -> set[str]:
    return {
        key
        for name, info in cls.model_fields.items()
        for key in _field_keys(name, info)
    }
