"""Internal operation index built from unbound declarations."""

import inspect
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from functools import cache
from types import MappingProxyType
from typing import Literal, cast, get_args, get_origin, get_type_hints

from typing_extensions import TypeForm

from pyvelo.client.attributes import (
    Anchor,
    Effect,
    Helper,
    OperationAttributes,
    Time,
    Topic,
)
from pyvelo.client.endpoints import (
    Call,
    CountedRead,
    Declared,
    ExpandedRead,
    FilteredCall,
    FilteredList,
    HandledCall,
    ListCall,
    PagedRead,
    RootCall,
    SearchCall,
    SortedList,
)
from pyvelo.client.filters.request import FilterableRequest
from pyvelo.client.paged import Paged
from pyvelo.client.protocol import VcoClientProtocol, group_types
from pyvelo.client.schemas.search import SearchReply, search_method
from pyvelo.client.tags import DomainTag
from pyvelo.core import VcoModel
from pyvelo.core.entities import Entity, Relationship, relationship
from pyvelo.core.versions import EVERY_VERSION, Availability, VcoVersionError

type Shape = Literal["model", "root", "list", "paged", "reported", "helper"]
type Layer = Literal["wire", "shaped", "composite"]
type Mode = Literal["awaited", "lazy", "streaming", "sync"]
type Cardinality = Literal["summary", "many", "one"]
type Transport = Literal["portal", "search"]


@dataclass(frozen=True, slots=True, kw_only=True)
class Capabilities:
    """Choices available through a bound operation."""

    paged: bool = False
    countable: bool = False
    expanded: bool = False
    filterable: bool = False
    sortable: bool = False
    quick_search: bool = False
    reported: bool = False
    resumable: bool = False


@dataclass(frozen=True, slots=True, kw_only=True)
class Operation:
    """One qualified name and its wire and public contracts."""

    name: str
    method: str | None
    request: type[VcoModel] | Mapping[str, inspect.Parameter]
    result: TypeForm[object]
    attributes: OperationAttributes
    anchor: Anchor
    time: Time | None
    availability: Availability | None
    tags: frozenset[DomainTag]
    capabilities: Capabilities
    shape: Shape
    layer: Layer
    transport: Transport | None
    helper: bool = False
    mode: Mode

    @property
    def relationship(self) -> Relationship:
        """Verified facts about the subject of this operation."""
        return relationship(self.attributes.entity)

    @property
    def public(self) -> bool:
        """Whether this operation is part of the public API."""
        return not self.name.split(".")[-1].startswith("_")

    @property
    def cardinality(self) -> Cardinality:
        """Describe the public rows independently of pagination."""
        if self.attributes.summary:
            return "summary"
        return (
            "many"
            if self.mode == "streaming"
            or self.shape in ("list", "paged", "reported")
            or get_origin(self.result) in (list, Sequence)
            else "one"
        )


def _anchor(fields: set[str]) -> Anchor:
    if fields.intersection({"edge_id", "edge_logical_id"}):
        return "edge"
    if "gateway_id" in fields:
        return "gateway"
    if "profile_id" in fields or "configuration_id" in fields:
        return "profile"
    if "enterprise_id" in fields:
        return "enterprise"
    if "enterprise_proxy_id" in fields:
        return "partner"
    return "operator"


def _operation(name: str, endpoint: Declared[..., VcoModel, object]) -> Operation:
    request = endpoint.model
    fields = set(request.model_fields)
    attrs = endpoint.attributes
    paged = isinstance(endpoint, (PagedRead, ExpandedRead, CountedRead))
    ranked = isinstance(endpoint, (FilteredList, SortedList))
    filtered_pages = paged and (
        endpoint.spec is not None or issubclass(request, FilterableRequest)
    )
    caps = Capabilities(
        paged=paged,
        resumable=paged,
        countable=isinstance(endpoint, CountedRead),
        expanded=isinstance(endpoint, ExpandedRead),
        filterable=filtered_pages or isinstance(endpoint, (FilteredList, FilteredCall)),
        sortable=filtered_pages or ranked,
        quick_search=filtered_pages and "quick_search" in fields,
        reported=ranked or filtered_pages or isinstance(endpoint, FilteredCall),
    )
    result: TypeForm[object]
    if isinstance(endpoint, ExpandedRead):
        result = get_args(get_type_hints(endpoint.expand)["return"])[0]
    elif isinstance(endpoint, RootCall):
        result = endpoint.result.model_fields["root"].annotation or type(None)
    elif isinstance(endpoint, HandledCall):
        result = get_type_hints(endpoint.handle)["return"]
    elif isinstance(endpoint, Call) and endpoint.empty is not None:
        result = endpoint.result | get_type_hints(endpoint.empty)["return"]
    elif isinstance(endpoint, (Call, FilteredCall)):
        result = endpoint.result
    elif isinstance(
        endpoint, (ListCall, FilteredList, SortedList, PagedRead, CountedRead)
    ):
        result = endpoint.item
    else:
        raise TypeError(name)
    time = attrs.time
    if time is None and attrs.effect == "read":
        time = (
            "bucketed"
            if attrs.kind == "series"
            else "interval"
            if "interval" in fields
            else "now"
        )
    return Operation(
        name=name,
        method=endpoint.method,
        request=request,
        result=result,
        attributes=attrs,
        anchor=attrs.anchor or _anchor(fields),
        time=time,
        availability=endpoint.availability,
        tags=endpoint.tags,
        capabilities=caps,
        shape="paged"
        if paged
        else "reported"
        if ranked or isinstance(endpoint, FilteredCall)
        else "list"
        if isinstance(endpoint, ListCall)
        else "root"
        if isinstance(endpoint, RootCall)
        else "model",
        layer="shaped"
        if caps.expanded
        or ranked
        or isinstance(endpoint, (RootCall, HandledCall, FilteredCall))
        else "wire",
        transport="portal",
        mode="lazy" if paged else "awaited",
    )


def _validate(operations: Iterable[Operation]) -> None:
    """Reject conflicting facts about a single VCO method."""
    seen: dict[str, Operation] = {}
    for op in operations:
        if op.method is None:
            continue
        old = seen.setdefault(op.method, op)
        if old.availability != op.availability:
            raise VcoVersionError(f"operations sending {op.method} differ in versions")
        a, b = old.attributes, op.attributes
        if (a.effect, a.destructive, a.idempotent, a.audience) != (
            b.effect,
            b.destructive,
            b.idempotent,
            b.audience,
        ):
            raise ValueError(
                f"operations sending {op.method} disagree on effect or access"
            )


def _members(prefix: str, group: type) -> Iterable[Operation]:
    for name, value in vars(group).items():
        qualified = prefix + name
        if isinstance(value, Declared):
            # Reflection loses the constructor parameters and model type.
            yield _operation(qualified, cast("Declared[...,VcoModel,object]", value))
        elif isinstance(value, SearchCall):
            yield Operation(
                name=qualified,
                method=search_method(value.resource),
                request=inspect.signature(value.send).parameters,
                result=SearchReply,
                attributes=value.attributes,
                anchor=value.attributes.anchor or "enterprise",
                time=value.attributes.time,
                availability=EVERY_VERSION,
                tags=frozenset(),
                capabilities=Capabilities(),
                shape="model",
                layer="wire",
                transport="search",
                mode="awaited",
            )
        elif inspect.isfunction(value):
            endpoint: object = vars(value).get("__pyvelo_endpoint__")
            if isinstance(endpoint, Declared):
                # Decorator metadata erases the descriptor parameters.
                wire = _operation(
                    qualified, cast("Declared[...,VcoModel,object]", endpoint)
                )
                signature = inspect.signature(value)
                result = get_type_hints(value)["return"]
                filtered = "filters" in signature.parameters
                yield replace(
                    wire,
                    layer="shaped",
                    helper=True,
                    result=result,
                    capabilities=replace(
                        wire.capabilities, filterable=filtered, reported=filtered
                    ),
                    shape="reported"
                    if filtered
                    else "list"
                    if get_origin(result) in (list, Sequence)
                    else wire.shape,
                )
                continue
            info: object = vars(value).get("__pyvelo_helper__")
            if isinstance(info, Helper):
                attrs = info.attributes
                result = get_type_hints(value)["return"]
                sig = inspect.signature(value)
                lazy = get_origin(result) is Paged
                streaming = inspect.isasyncgenfunction(value)
                yield Operation(
                    name=qualified,
                    helper=True,
                    method=None,
                    request=sig.parameters,
                    result=result,
                    attributes=attrs,
                    anchor=attrs.anchor or "operator",
                    time=attrs.time,
                    availability=None,
                    tags=info.tags,
                    capabilities=Capabilities(
                        paged=lazy,
                        filterable="filters" in sig.parameters,
                        sortable="sort" in sig.parameters,
                    ),
                    shape="paged" if lazy else "helper",
                    layer="composite",
                    transport=None,
                    mode="streaming"
                    if streaming
                    else "lazy"
                    if lazy
                    else "awaited"
                    if inspect.iscoroutinefunction(value)
                    else "sync",
                )
            elif prefix and not name.startswith("_"):
                raise ValueError(f"missing operation attributes for {qualified}")


@cache
def catalog() -> Mapping[str, Operation]:
    """Index all public and private operations without constructing a client."""
    entries = {op.name: op for op in _members("", VcoClientProtocol)}
    for name, group in group_types():
        entries.update((op.name, op) for op in _members(name + ".", group))
    _validate(entries.values())
    return MappingProxyType(entries)


def find(  # noqa: PLR0913 (independent keyword filters)
    *,
    method: str | None = None,
    transport: Transport | None = None,
    shape: Shape | None = None,
    layer: Layer | None = None,
    mode: Mode | None = None,
    cardinality: Cardinality | None = None,
    time: Time | None = None,
    tag: DomainTag | None = None,
    entity: Entity | None = None,
    anchor: Anchor | None = None,
    effect: Effect | None = None,
    topic: Topic | None = None,
    public: bool | None = None,
    paged: bool | None = None,
    countable: bool | None = None,
    attributes: OperationAttributes | None = None,
    capabilities: Capabilities | None = None,
) -> tuple[Operation, ...]:
    """Select catalog records that match all supplied criteria."""
    return tuple(
        op
        for op in catalog().values()
        if (method is None or method == op.method)
        and (transport is None or op.transport == transport)
        and (shape is None or op.shape == shape)
        and (layer is None or op.layer == layer)
        and (mode is None or op.mode == mode)
        and (cardinality is None or op.cardinality == cardinality)
        and (time is None or op.time == time)
        and (tag is None or tag in op.tags)
        and (entity is None or entity == op.attributes.entity)
        and (anchor is None or anchor == op.anchor)
        and (effect is None or effect == op.attributes.effect)
        and (topic is None or topic in op.attributes.topics)
        and (public is None or public == op.public)
        and (paged is None or paged == op.capabilities.paged)
        and (countable is None or countable == op.capabilities.countable)
        and (attributes is None or attributes == op.attributes)
        and (capabilities is None or capabilities == op.capabilities)
    )
