"""The base of every request a ``FilterSpec`` read sends."""

from typing import Any, ClassVar, override

from pydantic import MISSING, AliasChoices, ConfigDict, field_validator, model_validator

from pyvelo.client.filters.spec import FilterSpec
from pyvelo.core.base import VcoModel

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


class FilterableRequest(VcoModel):
    """A request whose filters and sort reach the VCO only through the operation."""

    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")
    filterable: ClassVar[FilterSpec[Any]]

    @model_validator(mode="before")
    @classmethod
    def _refuse_unknown_keys(cls, data: object) -> object:
        if isinstance(data, dict):
            keys = _keys(cls)
            unknown = sorted(str(key) for key in data if key not in keys)
            if unknown:
                raise ValueError(f"{', '.join(unknown)}: {_UNKNOWN_KEYS}")
        return data

    @field_validator("filters", mode="before", check_fields=False)
    @classmethod
    def _refuse_raw_filters(cls, value: object) -> object:
        if value is not MISSING:
            raise ValueError(_RAW_FILTERS)
        return value

    @field_validator("sort_by", mode="before", check_fields=False)
    @classmethod
    def _refuse_raw_sort_by(cls, value: object) -> object:
        if value is not MISSING:
            raise ValueError(_RAW_SORT)
        return value

    @field_validator("sort", mode="before", check_fields=False)
    @classmethod
    def _refuse_raw_rank(cls, value: object) -> object:
        spec: FilterSpec[Any] | None = getattr(cls, "filterable", None)
        if value is not MISSING and spec is not None and spec.ranks:
            raise ValueError(_RAW_SORT)
        return value

    @classmethod
    @override
    def __pydantic_init_subclass__(cls, **kwargs: Any) -> None:
        super().__pydantic_init_subclass__(**kwargs)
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


def _keys(cls: type[FilterableRequest]) -> set[str]:
    keys: set[str] = set()
    for name, info in cls.model_fields.items():
        keys |= {name, info.alias or name}
        alias = info.validation_alias
        if isinstance(alias, str):
            keys.add(alias)
        elif isinstance(alias, AliasChoices):
            keys |= {choice for choice in alias.choices if isinstance(choice, str)}
    return keys
