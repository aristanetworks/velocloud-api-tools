"""The models API calls share: envelopes, pages, confirmations and filter trees."""

from __future__ import annotations

import datetime as dt
from collections.abc import (
    Mapping,
)
from typing import (
    Annotated,
    ClassVar,
    Final,
    Literal,
    Self,
)

import annotated_types
from pydantic import (
    MISSING,
    BaseModel,
    ConfigDict,
    Discriminator,
    Field,
    StrictFloat,
    StrictInt,
    StrictStr,
    Tag,
    field_validator,
    model_validator,
)
from pydantic.json_schema import SkipJsonSchema

from .base import VcoTimestamp
from .fields import (
    Alias,
)
from .model import VcoModel
from .narrowing import is_dict


class PaginatedVcoModel(VcoModel):
    """A request of a paginated VCO method; ``next_page_link`` is the page to read."""

    next_page_link: SkipJsonSchema[str | MISSING] = Field(default=MISSING, init=False)
    max_page_size: ClassVar[int] = 2000
    """The largest page the VCO serves for this method."""

    @model_validator(mode="before")
    @classmethod
    def _refuse_previous_page(cls, data: object) -> object:
        if isinstance(data, Mapping) and any(
            data[key] is not MISSING
            for key in ("prev_page_link", "prevPageLink")
            if key in data
        ):
            raise ValueError("prev_page_link is unsupported because reads page forward")
        return data

    @field_validator("next_page_link", mode="before")
    @classmethod
    def _refuse_page_link(cls, value: object) -> object:
        if value is not MISSING:
            raise ValueError(
                "Pass the page link to the operation as .resume(next_page_link)"
            )
        return value

    @classmethod
    def page_size_for(cls, max_items: int | None) -> int:
        """The page size for a read of at most *max_items* items; None for no cap."""
        if max_items is None:
            return cls.max_page_size
        return max(1, min(max_items, cls.max_page_size))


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


class CountResult(VcoModel):
    """A paged read's answer when sent with ``_count``: the rows it would give."""

    count: int


class RowsModifiedConfirmation(VcoModel):
    """The answer of a VCO write: the count of rows it changed, or an error."""

    error: str | None = None
    rows: int | None = None


class InsertionConfirmation(VcoModel):
    """The answer of a VCO insert: the new row's ``id``."""

    id_: Annotated[int, Alias("id")]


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


class ApiInterval(VcoModel):
    """The time interval of a VCO request: its ``start``, and its ``end`` when given."""

    start: VcoTimestamp
    end: VcoTimestamp | MISSING = MISSING  # ty: ignore[invalid-type-form]
