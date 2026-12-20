"""Bindings from frame variants to ranked metrics reads."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from pyvelo.client.endpoints import FilteredList, SortedList
from pyvelo.client.protocol import group_for

if TYPE_CHECKING:
    from collections.abc import Awaitable

    from pydantic import BaseModel

    from pyvelo.client.filters.report import Reported
    from pyvelo.client.filters.request import FilterableRequest
    from pyvelo.client.filters.spec import FilterSpec
    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.core.base import IdentityLookup
    from pyvelo.core.filters import Filter, Sort


class _Send[T](Protocol):
    def __call__(
        self,
        client: VcoClientProtocol,
        request: FilterableRequest,
        /,
        *,
        filters: Filter | None,
        sort: Sort | None,
        ids: IdentityLookup | None = None,
    ) -> Awaitable[T]: ...


class VcoCall[W, T](Protocol):
    """One ranked metrics read, with the filters its frame advertises."""

    @property
    def method(self) -> str: ...
    @property
    def request(self) -> type[FilterableRequest]: ...
    @property
    def filters(self) -> FilterSpec[W]: ...
    @property
    def send(self) -> _Send[T]: ...


@dataclass(frozen=True)
class _Binding[W, T]:
    method: str
    request: type[FilterableRequest]
    filters: FilterSpec[W]
    send: _Send[T]


def ranked[**P, R: FilterableRequest, I: BaseModel, W, Wire](
    endpoint: FilteredList[P, R, I, Wire] | SortedList[P, R, I, Wire],
    spec: FilterSpec[W] | None = None,
) -> VcoCall[W, Reported[list[I]]]:
    """Bind a frame to the endpoint, validating its variant before sending."""
    model = endpoint.model

    async def send(
        client: VcoClientProtocol,
        request: FilterableRequest,
        /,
        *,
        filters: Filter | None,
        sort: Sort | None,
        ids: IdentityLookup | None = None,
    ) -> Reported[list[I]]:
        if not isinstance(request, model):
            raise TypeError(f"{endpoint.method} requires {model.__name__}")
        group = group_for(client, endpoint.owner)
        if isinstance(endpoint, SortedList):
            if filters is not None or ids is not None:
                raise TypeError(f"{endpoint.method} takes only a sort")
            return await endpoint.on(group).where(sort=sort).send(request)
        return (
            await endpoint.on(group)
            .where(filters=filters, sort=sort, ids=ids)
            .send(request)
        )

    return _Binding(
        endpoint.method, model, model.filterable if spec is None else spec, send
    )
