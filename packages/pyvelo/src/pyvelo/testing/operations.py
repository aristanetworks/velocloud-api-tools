"""Operation doubles for clients with in-memory answers."""

from collections.abc import Callable, Mapping
from inspect import isfunction
from types import MappingProxyType, MethodType
from typing import Concatenate, Final, Protocol, Self, override
from unittest.mock import Mock

from pyvelo.client.endpoints import (
    CountedRead,
    Declared,
    ExpandedRead,
    Group,
    PagedRead,
)
from pyvelo.client.groups.configuration import ConfigurationGroup
from pyvelo.client.groups.enterprise import EnterpriseGroup
from pyvelo.client.groups.license import LicenseGroup
from pyvelo.client.groups.link_quality_event import LinkQualityEventGroup
from pyvelo.client.groups.metrics import MetricsGroup
from pyvelo.client.groups.monitoring import MonitoringGroup
from pyvelo.client.paged import Paged
from pyvelo.core import VcoModel

type _Handler[Req, T] = Callable[Concatenate[Req, ...], T]

_NO_CHOICES: Final[Mapping[str, object]] = MappingProxyType({})


class StubRead[**P, Req: VcoModel, T]:
    """An operation answered by a test handler, called as its declaration is.

    Calling it builds the declared request; ``where`` passes its choices to the
    handler as keyword arguments.
    """

    def __init__(
        self,
        endpoint: Declared[P, Req, object],
        handler: _Handler[Req, T],
        choices: Mapping[str, object] = _NO_CHOICES,
    ) -> None:
        """Answer *endpoint*'s requests with *handler*, given *choices*."""
        self.endpoint: Declared[P, Req, object] = endpoint
        self.handler: _Handler[Req, T] = handler
        self.choices: Mapping[str, object] = choices

    def __call__(self, *args: P.args, **kwargs: P.kwargs) -> T:
        """The handler's answer to the request built from these fields."""
        return self.send(self.endpoint.request(*args, **kwargs))

    def send(self, request: Req) -> T:
        """The handler's answer to a request already built."""
        return self.handler(request, **self.choices)

    def where(self, **choices: object) -> Self:
        """This operation with *choices* passed to the handler."""
        return type(self)(self.endpoint, self.handler, {**self.choices, **choices})


class StubPagedRead[**P, Req: VcoModel, T](StubRead[P, Req, T]):
    """A paged read answered by a test handler; ``resume`` sets the request's link."""

    def __init__(
        self,
        endpoint: Declared[P, Req, object],
        handler: _Handler[Req, T],
        choices: Mapping[str, object] = _NO_CHOICES,
        start: str | None = None,
    ) -> None:
        """Answer *endpoint*'s requests with *handler*, from the page link *start*."""
        super().__init__(endpoint, handler, choices)
        self.start: str | None = start

    @override
    def send(self, request: Req) -> T:
        """The handler's answer to *request*, carrying the link it resumes from."""
        if self.start is not None:
            request = request.model_copy(update={"next_page_link": self.start})
        return super().send(request)

    @override
    def where(self, **choices: object) -> Self:
        return type(self)(
            self.endpoint, self.handler, {**self.choices, **choices}, self.start
        )

    def resume(self, next_page_link: str) -> Self:
        """This read, starting at *next_page_link*."""
        return type(self)(self.endpoint, self.handler, self.choices, next_page_link)


class StubCountedRead[**P, Req: VcoModel, T](StubPagedRead[P, Req, T]):
    """A counted read whose count is the number of items its handler's read gives."""

    async def count(self, *args: P.args, **kwargs: P.kwargs) -> int:
        """The number of items the read of these fields gives."""
        return await self.count_of(self.endpoint.request(*args, **kwargs))

    async def count_of(self, request: Req) -> int:
        """The number of items the read of a request already built gives."""
        read = self.send(request)
        if not isinstance(read, Paged):
            raise TypeError(f"the handler of {self.endpoint.method} gives no Paged")
        return len(await read)


def stub[**P, Req: VcoModel, T](
    endpoint: Declared[P, Req, object], handler: _Handler[Req, T]
) -> StubRead[P, Req, T]:
    """*endpoint* answered by *handler*; paged ones resume, counted ones count."""
    if isinstance(endpoint, CountedRead):
        return StubCountedRead(endpoint, handler)
    if isinstance(endpoint, (PagedRead, ExpandedRead)):
        return StubPagedRead(endpoint, handler)
    return StubRead(endpoint, handler)


class _Sends[Req, R](Protocol):
    def send(self, request: Req, /) -> R: ...


def answer[**P, Req: VcoModel, R](
    group: Group, endpoint: Declared[P, Req, _Sends[Req, R]]
) -> Callable[[Callable[[Req], R]], None]:
    """Install on *group* the handler it is given, typed as *endpoint* sends."""
    if not isinstance(group, endpoint.owner):
        raise TypeError(f"{endpoint.method} is not an operation of {type(group)}")

    def install(handler: Callable[[Req], R]) -> None:
        setattr(group, endpoint.name, stub(endpoint, handler))

    return install


def replace_method[G: Group, **P, R](
    group: G, method: Callable[Concatenate[G, P], R]
) -> Callable[[Callable[P, R]], None]:
    """Install on *group*, in place of *method*, the handler it is given."""

    def install(handler: Callable[P, R]) -> None:
        setattr(group, method.__name__, handler)

    return install


class _StubGroup[G: Group]:
    def __init__(self, group: type[G]) -> None:
        self.group: type[G] = group

    def __get__(self, instance: "StubGroups", owner: type) -> G:
        # No transport exists on a partial client. Unstubbed sends must fail.
        group = self.group(Mock(spec_set=[]))
        for name, member in vars(self.group).items():
            handler = vars(type(instance)).get(name)
            if name.startswith("_") or not isfunction(handler):
                continue
            bound = MethodType(handler, instance)
            if isinstance(member, Declared):
                setattr(group, name, stub(member, bound))
            elif isfunction(member):
                setattr(group, name, bound)
        return group


class StubGroups:
    """Expose test handlers through their declared groups and read choices.

    A handler is named as the operation it answers; a name that is an operation
    of two of these groups is refused when the class is made.
    """

    configuration: _StubGroup[ConfigurationGroup] = _StubGroup(ConfigurationGroup)
    enterprise: _StubGroup[EnterpriseGroup] = _StubGroup(EnterpriseGroup)
    license: _StubGroup[LicenseGroup] = _StubGroup(LicenseGroup)
    link_quality_event: _StubGroup[LinkQualityEventGroup] = _StubGroup(
        LinkQualityEventGroup
    )
    metrics: _StubGroup[MetricsGroup] = _StubGroup(MetricsGroup)
    monitoring: _StubGroup[MonitoringGroup] = _StubGroup(MonitoringGroup)

    def __init_subclass__(cls, **kwargs: object) -> None:
        """Refuse a handler whose name is an operation of more than one group."""
        super().__init_subclass__(**kwargs)
        groups = {
            exposed.group
            for owner in cls.__mro__
            for exposed in vars(owner).values()
            if isinstance(exposed, _StubGroup)
        }
        for name in vars(cls):
            owners = sorted(group.__name__ for group in groups if name in vars(group))
            if not name.startswith("_") and len(owners) > 1:
                raise TypeError(f"{cls.__name__}.{name} answers {' and '.join(owners)}")
