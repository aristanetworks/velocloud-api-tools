"""VCO operations declared as data and called with their request's fields.

An endpoint names the VCO method, the request model and what comes back. Read
from a ``Group``, it is bound to the group's client: calling it builds the request
from the keyword arguments, which the type checker reads from the request model's
constructor, so the fields are declared once, on the model. A read that filters or
sorts takes those through ``where`` first. Every endpoint also takes a request
already built through ``send``; hand-written methods call endpoints that way and
never the client's portal methods.
"""

from abc import ABC, abstractmethod
from collections.abc import (
    Awaitable,
    Callable,
    Generator,
    Iterable,
    Mapping,
    Sequence,
)
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from typing import Final, Never, Self, TypeIs, cast, overload, override
from uuid import UUID

from pydantic import MISSING, BaseModel, RootModel, ValidationError

from pyvelo.client._client_protocol import VcoClientBaseProtocol
from pyvelo.client.attributes import OperationAttributes
from pyvelo.client.exceptions import (
    NOT_CONFIRMED,
    NamedEnterprise,
    NotForOneEnterpriseError,
    OtherEnterpriseNamedError,
    VcoEmptyResultError,
    VcoNothingChangedError,
    VcoOperationError,
    VcoUnconfirmedError,
)
from pyvelo.client.filters.report import (
    FilterReport,
    Reported,
    refuse_local_count,
    report_or_none,
)
from pyvelo.client.filters.request import FilterableRequest
from pyvelo.client.filters.spec import FilterError, FilterSpec
from pyvelo.client.filters.translate import Split, split
from pyvelo.client.paged import Paged
from pyvelo.client.schemas.search import SearchReply
from pyvelo.core import PaginatedVcoModel, VcoModel
from pyvelo.core.base import IdentityLookup
from pyvelo.core.envelopes import CountResult
from pyvelo.core.errors import VcoError
from pyvelo.core.filters import Filter, Sort
from pyvelo.core.versions import EVERY_VERSION, Availability


def _series[R: VcoModel, W](plan: Split[W], request: R) -> R:
    """Prepare a series request without silently discarding its limit."""
    if vars(request).get("limit", MISSING) is not MISSING and not plan.params:
        raise FilterError(
            "a series read keeps the VCO's top 10 groups and ignores limit unless "
            "the filter names its groups with == or in on the grouping field, so "
            "limit would be silently dropped. Name the groups, or leave limit out"
        )
    return plan.request(request)


async def _reported[T](
    rows: Awaitable[Sequence[T]], report: FilterReport
) -> Reported[list[T]]:
    """Attach the filter report, treating an empty result as an empty list."""
    try:
        found = list(await rows)
    except VcoEmptyResultError:
        found = []
    return Reported(found, report_or_none(report))


def _is_ids(value: object) -> TypeIs[list[int]]:
    return isinstance(value, list) and all(type(one) is int for one in value)


def _named(request: VcoModel, name: str) -> NamedEnterprise | None:
    """What the field *name* of *request* names; None when it is left out."""
    value: object = vars(request).get(name)
    if value is None or value is MISSING:
        return None
    if isinstance(value, int | UUID) or _is_ids(value):
        return value
    raise TypeError(f"{type(request).__name__}.{name} names no enterprise: {value!r}")


def _refuse_other(own: int, named: NamedEnterprise) -> None:
    if named != own:
        raise OtherEnterpriseNamedError(own, named)


def own_or_named(own: int | None, named: int | None) -> int | None:
    """*own*, the enterprise a client is for, which refuses another; else *named*."""
    if own is None:
        return named
    if named is not None:
        _refuse_other(own, named)
    return own


def _for_enterprise[R: VcoModel](
    own: int, request: R, *, operation: str, selectors: Iterable[str] = ()
) -> R:
    """A copy of *request* for *own*, which is filled in when no field names it."""
    if "enterprise_id" not in type(request).model_fields:
        raise NotForOneEnterpriseError(operation)
    given = [
        named
        for name in (*sorted(selectors), "enterprise_id")
        if (named := _named(request, name)) is not None
    ]
    for named in given:
        _refuse_other(own, named)
    return request.model_copy(update=None if given else {"enterprise_id": own})


class Group:
    """A group of endpoints sharing one client, bound to one enterprise or to none."""

    def __init__(
        self, client: VcoClientBaseProtocol, *, enterprise_id: int | None = None
    ) -> None:
        """Bind the group to a client, and to *enterprise_id* if it is given."""
        self.client: VcoClientBaseProtocol = client
        self.enterprise_id: int | None = enterprise_id

    def scoped[R: VcoModel](self, request: R) -> R:
        """A copy of *request* for the group's own enterprise; another is refused.

        So is a request without an ``enterprise_id`` field. A group bound to none
        gives the request back as it is.
        """
        if self.enterprise_id is None:
            return request
        return _for_enterprise(
            self.enterprise_id, request, operation=type(request).__name__
        )


@dataclass(frozen=True, kw_only=True)
class Declared[**P, Req: VcoModel, Bound](ABC):
    """A descriptor for a typed VCO operation."""

    name: str = field(default="", repr=False, compare=False)
    owner: type[Group] = field(default=Group, repr=False, compare=False)
    method: str
    attributes: OperationAttributes
    request: Callable[P, Req]
    enterprise_selectors: frozenset[str] = frozenset()
    """The request fields that name the enterprise in place of ``enterprise_id``."""
    enterprise_list: str | None = None
    """The request field that lists enterprises, where no single one can be named."""
    ignores_enterprise: bool = False
    """Whether naming an enterprise is no way to ask about it alone.

    The VCO ignores the name, or the answer is about the VCO or its gateways."""
    about_the_vco: bool = False
    """Whether the answer is the same for every enterprise, so that none is named."""
    adjust: Callable[[Req], Req] | None = None
    """What this endpoint always changes on a request, such as a field it fixes."""
    availability: Availability = EVERY_VERSION

    @abstractmethod
    def _bind(self, group: Group) -> Bound: ...

    def __set_name__(self, owner: type[Group], name: str) -> None:
        """Remember the Python attribute used to bind this declaration."""
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "owner", owner)

    @property
    def model(self) -> type[Req]:
        """The request class behind the typed constructor."""
        if not isinstance(self.request, type) or not issubclass(self.request, VcoModel):
            raise TypeError(f"{self.method} needs a request model")
        # The constructor returns Req, but issubclass only narrows it to VcoModel.
        return cast("type[Req]", self.request)

    def on(self, group: Group) -> Bound:
        """Look up the bound operation, including a guard installed on the group."""
        if not isinstance(group, self.owner):
            raise TypeError(
                f"{self.method} belongs to {self.owner.__name__}, "
                f"not {type(group).__name__}"
            )
        if self.name not in vars(group):
            return self._bind(group)
        # A guard set on the group instance is found by name, which loses Bound.
        return cast("Bound", getattr(group, self.name))

    def prepared(self, group: Group, request: Req) -> Req:
        """Apply enterprise scope before the operation adjustment.

        For a group bound to one enterprise, a request that names another one or
        cannot name one is refused, and the result is a copy: what the caller does to
        the request after the check is not sent.
        """
        return self.adjusted(self._for_own_enterprise(group, request))

    def _for_own_enterprise(self, group: Group, request: Req) -> Req:
        own = group.enterprise_id
        if own is None:
            return request
        if self.ignores_enterprise:
            raise NotForOneEnterpriseError(self.method)
        if self.about_the_vco:
            return request.model_copy()
        if self.enterprise_list is not None:
            listed = _named(request, self.enterprise_list)
            if listed is not None and listed != [own]:
                raise OtherEnterpriseNamedError(own, listed)
            return request.model_copy(update={self.enterprise_list: [own]})
        return _for_enterprise(
            own,
            request,
            operation=self.method,
            selectors=self.enterprise_selectors,
        )

    def adjusted(self, request: Req) -> Req:
        """Apply the operation adjustment independently of enterprise scope."""
        return request if self.adjust is None else self.adjust(request)

    @overload
    def __get__(self, group: None, owner: type[Group]) -> Self: ...
    @overload
    def __get__(self, group: Group, owner: type[Group]) -> Bound: ...
    def __get__(self, group: Group | None, owner: type[Group]) -> Self | Bound:
        """Bind only when accessed through a group instance."""
        return self if group is None else self._bind(group)


@dataclass(frozen=True, kw_only=True)
class _Choices:
    filters: Filter | None = None
    ids: IdentityLookup | None = None
    sort: Sort | None = None
    quick_search: str | None = None
    start: str | None = None
    """A ``next_page_link`` saved from an earlier read, to read on from."""

    def split[W](self, spec: FilterSpec[W]) -> Split[W]:
        return split(
            self.filters, spec, self.ids, sort=self.sort, quick_search=self.quick_search
        )


def _spec_for[Req: VcoModel, W](
    spec_of: Callable[[Req], FilterSpec[W]] | None, request: Req
) -> FilterSpec[W]:
    if spec_of is not None:
        return spec_of(request)
    if not isinstance(request, FilterableRequest):
        raise TypeError(f"{type(request).__name__} declares no filters")
    return request.filterable


type Refusal[Req] = Callable[[VcoError, Req], Exception | None]


@dataclass(frozen=True, kw_only=True)
class _Portal[**P, Req: VcoModel, Bound](Declared[P, Req, Bound], ABC):
    refuse: Refusal[Req] | None = None
    """pyvelo's error for a VCO error that means something about the request."""

    async def answer[T: BaseModel, Empty = Never](
        self,
        group: Group,
        request: Req,
        answer: type[T],
        *,
        empty: Callable[[], Empty] | None = None,
    ) -> T | Empty:
        return await self._answer(
            group.client, self.prepared(group, request), answer, empty=empty
        )

    async def _answer[T: BaseModel, Empty = Never](
        self,
        client: VcoClientBaseProtocol,
        request: Req,
        answer: type[T],
        *,
        empty: Callable[[], Empty] | None = None,
    ) -> T | Empty:
        try:
            return await client.portal(self.method, request, answer)
        except VcoError as error:
            if isinstance(error, VcoEmptyResultError) and empty is not None:
                return empty()
            refusal = None if self.refuse is None else self.refuse(error, request)
            if refusal is None:
                raise
            raise refusal from error


@dataclass(frozen=True, kw_only=True)
class Call[**P, Req: VcoModel, Res: BaseModel, Empty = Never](
    _Portal[P, Req, "_BoundCall[P, Req, Res, Empty]"]
):
    """A method whose result is one model."""

    result: type[Res]
    empty: Callable[[], Empty] | None = None

    async def unscoped(
        self, client: VcoClientBaseProtocol, request: Req
    ) -> Res | Empty:
        """Send a token probe or arbitrary body with no enterprise added or checked."""
        return await self._answer(
            client, self.adjusted(request), self.result, empty=self.empty
        )

    @override
    def _bind(self, group: Group) -> "_BoundCall[P, Req, Res, Empty]":
        return _BoundCall(self, group)


class _BoundCall[**P, Req: VcoModel, Res: BaseModel, Empty = Never]:
    def __init__(self, endpoint: Call[P, Req, Res, Empty], group: Group) -> None:
        self.endpoint: Call[P, Req, Res, Empty] = endpoint
        self.group: Group = group

    def __call__(self, *args: P.args, **kwargs: P.kwargs) -> Awaitable[Res | Empty]:
        return self.send(self.endpoint.request(*args, **kwargs))

    async def send(self, request: Req) -> Res | Empty:
        """The result for a request already built."""
        return await self.endpoint.answer(
            self.group, request, self.endpoint.result, empty=self.endpoint.empty
        )


@dataclass(frozen=True, kw_only=True)
class HandledCall[**P, Req: VcoModel, Res: BaseModel, Out](
    _Portal[P, Req, "_BoundHandledCall[P, Req, Res, Out]"]
):
    """A response checked or transformed before returning it to the caller."""

    result: type[Res]
    handle: Callable[[Res], Out]
    empty: Callable[[], Res] | None = None

    @override
    def _bind(self, group: Group) -> "_BoundHandledCall[P, Req, Res, Out]":
        return _BoundHandledCall(self, group)


class _BoundHandledCall[**P, Req: VcoModel, Res: BaseModel, Out]:
    def __init__(self, endpoint: HandledCall[P, Req, Res, Out], group: Group) -> None:
        self.endpoint: HandledCall[P, Req, Res, Out] = endpoint
        self.group: Group = group

    def __call__(self, *args: P.args, **kwargs: P.kwargs) -> Awaitable[Out]:
        return self.send(self.endpoint.request(*args, **kwargs))

    async def send(self, request: Req) -> Out:
        """Apply the declared response policy to one call."""
        result = await self.endpoint.answer(
            self.group, request, self.endpoint.result, empty=self.endpoint.empty
        )
        return self.endpoint.handle(result)


class RowsModified(VcoModel):
    """The VCO's answer to a write: the count of rows it changed, or an error."""

    error: str | None = None
    rows: int | None = None


def confirm_rows(
    operation: str, answer: RowsModified, *, uncounted: str = NOT_CONFIRMED
) -> None:
    """Raise ``VcoUnconfirmedError`` unless *answer* counts a row and has no error.

    *uncounted* says what is wrong with an answer that has no count.
    """
    if answer.error:
        raise VcoUnconfirmedError(operation, answer.error, is_vco_text=True)
    if answer.rows is None:
        raise VcoUnconfirmedError(operation, uncounted)
    if answer.rows < 1:
        raise VcoNothingChangedError(operation, "it changed nothing")


@contextmanager
def reading_answer(operation: str, method: str) -> Generator[None]:
    """Turn a null or unreadable answer to a write into ``VcoUnconfirmedError``.

    Build the request outside: its own ``ValidationError`` is not about the answer.
    """
    try:
        yield
    except VcoEmptyResultError as error:
        raise VcoUnconfirmedError(operation, NOT_CONFIRMED) from error
    except ValidationError as error:
        raise VcoUnconfirmedError(
            operation, f"the answer to {method} cannot be read"
        ) from error


@dataclass(frozen=True, kw_only=True)
class WriteCall[**P, Req: VcoModel](_Portal[P, Req, "_BoundWriteCall[P, Req]"]):
    """A write that returns nothing and raises unless the VCO confirms it."""

    count_known: bool = True
    """False where the count of a good answer is not known: only its error is read."""
    null_is_done: bool = False
    """True where the VCO answers null to a write that it has done."""

    @property
    def counted(self) -> Call[P, Req, RowsModified]:
        """The same call for a sender other than the client, which calls ``confirm``."""
        return Call(
            method=self.method,
            request=self.request,
            result=RowsModified,
            attributes=self.attributes,
            enterprise_selectors=self.enterprise_selectors,
            adjust=self.adjust,
            availability=self.availability,
            refuse=self.refuse,
        )

    def confirm(self, answer: RowsModified) -> None:
        """Raise ``VcoUnconfirmedError`` unless *answer* says the write was done."""
        if self.count_known or answer.error:
            confirm_rows(self._operation, answer)

    async def sent(self, group: Group, request: Req) -> None:
        """Send *request* and raise unless the VCO confirms it."""
        prepared = self.prepared(group, request)
        with reading_answer(self._operation, self.method):
            answer = await self._answer(
                group.client,
                prepared,
                RowsModified,
                empty=(lambda: None) if self.null_is_done else None,
            )
        if answer is not None:
            self.confirm(answer)

    @property
    def _operation(self) -> str:
        return self.name.lstrip("_").replace("_", " ")

    @override
    def _bind(self, group: Group) -> "_BoundWriteCall[P, Req]":
        return _BoundWriteCall(self, group)


class _BoundWriteCall[**P, Req: VcoModel]:
    def __init__(self, endpoint: WriteCall[P, Req], group: Group) -> None:
        self.endpoint: WriteCall[P, Req] = endpoint
        self.group: Group = group

    def __call__(self, *args: P.args, **kwargs: P.kwargs) -> Awaitable[None]:
        return self.send(self.endpoint.request(*args, **kwargs))

    async def send(self, request: Req) -> None:
        """Send a request already built, and check the VCO's answer."""
        await self.endpoint.sent(self.group, request)


@dataclass(frozen=True, kw_only=True)
class FilteredCall[**P, Req: FilterableRequest, Res: BaseModel](
    _Portal[P, Req, "_BoundFilteredCall[P, Req, Res]"]
):
    """One result filtered entirely by the VCO."""

    result: type[Res]

    @override
    def _bind(self, group: Group) -> "_BoundFilteredCall[P, Req, Res]":
        return _BoundFilteredCall(self, group, _Choices())


class _BoundFilteredCall[**P, Req: FilterableRequest, Res: BaseModel]:
    def __init__(
        self, endpoint: FilteredCall[P, Req, Res], group: Group, choices: _Choices
    ) -> None:
        self.endpoint: FilteredCall[P, Req, Res] = endpoint
        self.group: Group = group
        self.choices: _Choices = choices

    def where(
        self, filters: Filter | None = None, *, ids: IdentityLookup | None = None
    ) -> Self:
        """Filter before the VCO computes the result."""
        return type(self)(self.endpoint, self.group, _Choices(filters=filters, ids=ids))

    def __call__(self, *args: P.args, **kwargs: P.kwargs) -> Awaitable[Reported[Res]]:
        return self.send(self.endpoint.request(*args, **kwargs))

    async def send(self, request: Req) -> Reported[Res]:
        """Send a filtered request with its report."""
        plan = self.choices.split(request.filterable)
        if plan.client is not None:
            raise FilterError("a summary cannot be filtered locally")
        result = await self.endpoint.answer(
            self.group, plan.request(request), self.endpoint.result
        )
        return Reported(result, report_or_none(plan.report))


@dataclass(frozen=True, kw_only=True)
class RootCall[**P, Req: VcoModel, Root](
    _Portal[P, Req, "_BoundRootCall[P, Req, Root]"]
):
    """A method whose answer is read as a root model and given as its root."""

    result: type[RootModel[Root]]

    @override
    def _bind(self, group: Group) -> "_BoundRootCall[P, Req, Root]":
        return _BoundRootCall(self, group)


class _BoundRootCall[**P, Req: VcoModel, Root]:
    def __init__(self, endpoint: RootCall[P, Req, Root], group: Group) -> None:
        self.endpoint: RootCall[P, Req, Root] = endpoint
        self.group: Group = group

    def __call__(self, *args: P.args, **kwargs: P.kwargs) -> Awaitable[Root]:
        return self.send(self.endpoint.request(*args, **kwargs))

    async def send(self, request: Req) -> Root:
        """The answer's root for a request already built."""
        answer = await self.endpoint.answer(self.group, request, self.endpoint.result)
        return answer.root


@dataclass(frozen=True, kw_only=True)
class ListCall[**P, Req: VcoModel, Item: BaseModel](
    Declared[P, Req, "_BoundListCall[P, Req, Item]"]
):
    """A method whose result is a list of models."""

    item: type[Item]

    @override
    def _bind(self, group: Group) -> "_BoundListCall[P, Req, Item]":
        return _BoundListCall(self, group)


class _BoundListCall[**P, Req: VcoModel, Item: BaseModel]:
    def __init__(self, endpoint: ListCall[P, Req, Item], group: Group) -> None:
        self.endpoint: ListCall[P, Req, Item] = endpoint
        self.group: Group = group

    def __call__(self, *args: P.args, **kwargs: P.kwargs) -> Awaitable[list[Item]]:
        return self.send(self.endpoint.request(*args, **kwargs))

    async def send(self, request: Req) -> list[Item]:
        """The items for a request already built."""
        return list(
            await self.group.client.portal_list(
                self.endpoint.method,
                self.endpoint.prepared(self.group, request),
                self.endpoint.item,
            )
        )


@dataclass(frozen=True, kw_only=True)
class _Ranked[**P, Req: VcoModel, Item: BaseModel, Bound, Wire = object](
    Declared[P, Req, Bound], ABC
):
    item: type[Item]
    spec: Callable[[Req], FilterSpec[Wire]] | None = None
    """The filter spec for a request; the default is the request model's own."""


@dataclass(frozen=True, kw_only=True)
class FilteredList[**P, Req: VcoModel, Item: BaseModel, Wire = object](
    _Ranked[P, Req, Item, "_BoundFilteredList[P, Req, Item, Wire]", Wire]
):
    """A ranked list whose filters and sort are split between the VCO and pyvelo."""

    @override
    def _bind(self, group: Group) -> "_BoundFilteredList[P, Req, Item, Wire]":
        return _BoundFilteredList(self, group, _Choices())


@dataclass(frozen=True, kw_only=True)
class SortedList[**P, Req: VcoModel, Item: BaseModel, Wire = object](
    _Ranked[P, Req, Item, "_BoundSortedList[P, Req, Item, Wire]", Wire]
):
    """A ranked list that takes a sort and no filters."""

    @override
    def _bind(self, group: Group) -> "_BoundSortedList[P, Req, Item, Wire]":
        return _BoundSortedList(self, group, _Choices())


class _BoundRanked[**P, Req: VcoModel, Item: BaseModel, Wire = object]:
    def __init__(
        self,
        endpoint: _Ranked[P, Req, Item, object, Wire],
        group: Group,
        choices: _Choices,
    ) -> None:
        self.endpoint: _Ranked[P, Req, Item, object, Wire] = endpoint
        self.group: Group = group
        self.choices: _Choices = choices

    def __call__(
        self, *args: P.args, **kwargs: P.kwargs
    ) -> Awaitable[Reported[list[Item]]]:
        return self.send(self.endpoint.request(*args, **kwargs))

    async def send(self, request: Req) -> Reported[list[Item]]:
        """The ranked items for a request already built, with where the filter went."""
        request = self.endpoint.prepared(self.group, request)
        plan = self.choices.split(_spec_for(self.endpoint.spec, request))
        prepared = (
            _series(plan, request)
            if self.endpoint.attributes.kind == "series"
            else plan.request(request)
        )
        return await _reported(
            self.group.client.portal_list(
                self.endpoint.method, prepared, self.endpoint.item
            ),
            plan.report,
        )


class _BoundFilteredList[**P, Req: VcoModel, Item: BaseModel, Wire = object](
    _BoundRanked[P, Req, Item, Wire]
):
    def where(
        self,
        filters: Filter | None = None,
        *,
        ids: IdentityLookup | None = None,
        sort: Sort | None = None,
    ) -> Self:
        """This read with *filters*, their IDs resolved through *ids*, and *sort*."""
        return type(self)(
            self.endpoint, self.group, _Choices(filters=filters, ids=ids, sort=sort)
        )


class _BoundSortedList[**P, Req: VcoModel, Item: BaseModel, Wire = object](
    _BoundRanked[P, Req, Item, Wire]
):
    def where(self, *, sort: Sort | None) -> Self:
        """This read with *sort*."""
        return type(self)(self.endpoint, self.group, _Choices(sort=sort))


type Prepare[Req, Wire] = Callable[[Req, Split[Wire], FilterSpec[Wire]], Req]


@dataclass(frozen=True, kw_only=True)
class Counted[Answer: BaseModel]:
    """How the VCO answers a read sent with ``_count``: the model and its total."""

    answer: type[Answer]
    total: Callable[[Answer], int | None]


COUNT_RESULT: Counted[CountResult] = Counted(
    answer=CountResult, total=lambda a: a.count
)


@dataclass(frozen=True, kw_only=True)
class _Paged[**P, Req: PaginatedVcoModel, Item, Bound, Wire = object](
    Declared[P, Req, Bound], ABC
):
    prepare: Prepare[Req, Wire] | None = None
    """Apply the remote filters, defaulting to ``Split.request``."""
    spec: Callable[[Req], FilterSpec[Wire]] | None = None
    """The filter spec for a request; the default is the request model's own."""

    @abstractmethod
    def items(self, client: VcoClientBaseProtocol, request: Req) -> Paged[Item]: ...


@dataclass(frozen=True, kw_only=True)
class _Rows[**P, Req: PaginatedVcoModel, Item: BaseModel, Bound, Wire = object](
    _Paged[P, Req, Item, Bound, Wire], ABC
):
    item: type[Item]
    finish: Callable[[Paged[Item]], Paged[Item]] | None = None
    """A last step on the read, before pyvelo's part of the split."""

    @override
    def items(self, client: VcoClientBaseProtocol, request: Req) -> Paged[Item]:
        read = client.paged(self.method, request, self.item)
        return read if self.finish is None else self.finish(read)


@dataclass(frozen=True, kw_only=True)
class PagedRead[**P, Req: PaginatedVcoModel, Item: BaseModel, Wire = object](
    _Rows[P, Req, Item, "_BoundPagedRead[P, Req, Item, Wire]", Wire]
):
    """A lazy read with filtering and sorting split between VCO and pyvelo."""

    @override
    def _bind(self, group: Group) -> "_BoundPagedRead[P, Req, Item, Wire]":
        return _BoundPagedRead(self, group, _Choices())


@dataclass(frozen=True, kw_only=True)
class CountedRead[
    **P,
    Req: PaginatedVcoModel,
    Item: BaseModel,
    Answer: BaseModel,
    Wire = object,
](_Rows[P, Req, Item, "_BoundCountedRead[P, Req, Item, Answer, Wire]", Wire]):
    """A paged read that also counts its rows on the VCO, through the same filters."""

    count: Counted[Answer]
    prepare_count: Callable[[Req], Req] | None = None

    def __post_init__(self) -> None:
        """Require support for the VCO count field."""
        request = self.request
        if not isinstance(request, type) or "count" not in request.model_fields:
            raise TypeError(f"{self.method}: the request model has no count field")

    @override
    def _bind(self, group: Group) -> "_BoundCountedRead[P, Req, Item, Answer, Wire]":
        return _BoundCountedRead(self, group, _Choices())


@dataclass(frozen=True, kw_only=True)
class ExpandedRead[**P, Req: PaginatedVcoModel, Row: BaseModel, Item, Wire = object](
    _Paged[P, Req, Item, "_BoundPagedRead[P, Req, Item, Wire]", Wire]
):
    """A paged method whose rows each give any number of items, before filtering."""

    row: type[Row]
    expand: Callable[[Row], Iterable[Item]]

    @override
    def _bind(self, group: Group) -> "_BoundPagedRead[P, Req, Item, Wire]":
        return _BoundPagedRead(self, group, _Choices())

    @override
    def items(self, client: VcoClientBaseProtocol, request: Req) -> Paged[Item]:
        return client.paged(self.method, request, self.row).flat_map(self.expand)


class _BoundPagedRead[**P, Req: PaginatedVcoModel, Item, Wire = object]:
    def __init__(
        self,
        endpoint: _Paged[P, Req, Item, object, Wire],
        group: Group,
        choices: _Choices,
    ) -> None:
        self.endpoint: _Paged[P, Req, Item, object, Wire] = endpoint
        self.group: Group = group
        self.choices: _Choices = choices

    def __call__(self, *args: P.args, **kwargs: P.kwargs) -> Paged[Item]:
        return self.send(self.endpoint.request(*args, **kwargs))

    def where(
        self,
        filters: Filter | None = None,
        *,
        ids: IdentityLookup | None = None,
        sort: Sort | None = None,
        quick_search: str | None = None,
    ) -> Self:
        """Apply filters, ID resolution, sorting and literal search to this read."""
        return type(self)(
            self.endpoint,
            self.group,
            replace(
                self.choices,
                filters=filters,
                ids=ids,
                sort=sort,
                quick_search=quick_search,
            ),
        )

    def resume(self, next_page_link: str) -> Self:
        """This read, starting at *next_page_link* saved from an earlier read."""
        return type(self)(
            self.endpoint, self.group, replace(self.choices, start=next_page_link)
        )

    def send(self, request: Req) -> Paged[Item]:
        """Read a prepared request from the selected page."""
        plan = None
        if self.endpoint.spec is not None or isinstance(request, FilterableRequest):
            prepared, plan = self._planned(request)
        else:
            if replace(self.choices, start=None) != _Choices():
                raise TypeError(f"{self.endpoint.method} does not support filtering")
            prepared = self.endpoint.prepared(self.group, request)
        if self.choices.start is not None:
            prepared = prepared.model_copy(
                update={"next_page_link": self.choices.start}
            )
        read = self.endpoint.items(self.group.client, prepared)
        return read if plan is None else plan.apply(read)

    def _planned(self, request: Req) -> tuple[Req, Split[Wire]]:
        request = self.endpoint.prepared(self.group, request)
        spec = _spec_for(self.endpoint.spec, request)
        plan = self.choices.split(spec)
        prepare = self.endpoint.prepare
        prepared = (
            plan.request(request) if prepare is None else prepare(request, plan, spec)
        )
        return prepared, plan


class _BoundCountedRead[
    **P,
    Req: PaginatedVcoModel,
    Item: BaseModel,
    Answer: BaseModel,
    Wire = object,
](_BoundPagedRead[P, Req, Item, Wire]):
    def __init__(
        self,
        endpoint: CountedRead[P, Req, Item, Answer, Wire],
        group: Group,
        choices: _Choices,
    ) -> None:
        super().__init__(endpoint, group, choices)
        self.prepare_count: Callable[[Req], Req] | None = endpoint.prepare_count
        self.counted: Counted[Answer] = endpoint.count

    def count(self, *args: P.args, **kwargs: P.kwargs) -> Awaitable[int]:
        """The VCO's count of the rows this read gives, through the same filters."""
        return self.count_of(self.endpoint.request(*args, **kwargs))

    async def count_of(self, request: Req) -> int:
        """The VCO's count of the rows a request already built reads."""
        prepared, plan = self._planned(request)
        refuse_local_count(plan.report)
        if self.prepare_count is not None:
            prepared = self.prepare_count(prepared)
        method = self.endpoint.method
        answer = await self.group.client.portal(
            method, prepared.model_copy(update={"count": True}), self.counted.answer
        )
        total = self.counted.total(answer)
        if total is None:
            raise VcoOperationError(method, "the count answer has no total")
        return total


@dataclass(frozen=True, kw_only=True)
class SearchCall:
    """Read a page of a search resource over HTTP GET."""

    resource: str
    attributes: OperationAttributes

    async def send(
        self,
        client: VcoClientBaseProtocol,
        enterprise_logical_id: UUID,
        params: Mapping[str, str],
    ) -> SearchReply:
        """Send a single page request."""
        return await client.search(self.resource, enterprise_logical_id, params)
