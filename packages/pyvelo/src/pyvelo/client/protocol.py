"""The VCO client contract: the portal request methods and the operation groups.

``VcoClientProtocol`` sends JSON-RPC requests to ``/portal/`` and checks their
HTTP status, JSON-RPC error and result. ``VcoClient`` subclasses it to add
retries, rate limiting and concurrency control. An ``ExchangeHook`` sees each
request and response, as ``Exchange``; ``make_file_dump_hook`` writes them to
files. ``search`` reads one page of the REST search API with GET.
"""

import asyncio
import inspect
import json
import math
import re
import uuid
from collections.abc import AsyncGenerator, Callable, Mapping, Sequence
from contextlib import nullcontext, suppress
from dataclasses import dataclass, field
from functools import cache, lru_cache
from operator import attrgetter
from pathlib import Path
from types import TracebackType
from typing import Any, ClassVar, Literal, Protocol, Self, cast, runtime_checkable

import httpx2
from anyio import current_effective_deadline, move_on_after
from anyio.lowlevel import checkpoint_if_cancelled
from pydantic import BaseModel, SecretStr, ValidationError

from pyvelo.client._stream_cursor import vco_fingerprint
from pyvelo.client.attributes import OperationAttributes, helper
from pyvelo.client.auth import VcoAuth
from pyvelo.client.endpoints import Call, Group
from pyvelo.client.enums import UserType
from pyvelo.client.exceptions import (
    VcoApiError,
    VcoClientNotInitializedError,
    VcoEmptyResultError,
    VcoError,
    VcoHttpError,
    VcoOperationError,
    VcoReadOnlyError,
    VcoUserTypeUnknownError,
)
from pyvelo.client.groups.alert import AlertGroup
from pyvelo.client.groups.branding import BrandingGroup
from pyvelo.client.groups.composite_role import CompositeRoleGroup
from pyvelo.client.groups.configuration import ConfigurationGroup
from pyvelo.client.groups.diagnostic_bundle import DiagnosticBundleGroup
from pyvelo.client.groups.disaster_recovery import DisasterRecoveryGroup
from pyvelo.client.groups.edge import EdgeGroup
from pyvelo.client.groups.enterprise import EnterpriseGroup
from pyvelo.client.groups.enterprise_export import EnterpriseExportGroup
from pyvelo.client.groups.enterprise_import import EnterpriseImportGroup
from pyvelo.client.groups.enterprise_proxy import EnterpriseProxyGroup
from pyvelo.client.groups.enterprise_user import EnterpriseUserGroup
from pyvelo.client.groups.event import EventGroup
from pyvelo.client.groups.firewall import FirewallGroup
from pyvelo.client.groups.functional_role import FunctionalRoleGroup
from pyvelo.client.groups.gateway import GatewayGroup
from pyvelo.client.groups.gateway_property import GatewayPropertyGroup
from pyvelo.client.groups.license import LicenseGroup
from pyvelo.client.groups.link_quality_event import LinkQualityEventGroup
from pyvelo.client.groups.metrics import MetricsGroup
from pyvelo.client.groups.migration import MigrationGroup
from pyvelo.client.groups.monitoring import MonitoringGroup
from pyvelo.client.groups.network import NetworkGroup
from pyvelo.client.groups.operator_user import OperatorUserGroup
from pyvelo.client.groups.pki import PkiGroup
from pyvelo.client.groups.role import RoleGroup
from pyvelo.client.groups.service import ServiceGroup
from pyvelo.client.groups.software_update import SoftwareUpdateGroup
from pyvelo.client.groups.system import SystemGroup
from pyvelo.client.groups.system_property import SystemPropertyGroup
from pyvelo.client.groups.vco_diagnostics import VcoDiagnosticsGroup
from pyvelo.client.groups.vco_inventory import VcoInventoryGroup
from pyvelo.client.paged import Paged
from pyvelo.client.schemas.enterprise import GetEnterprise
from pyvelo.client.schemas.generic import GenericRequest, GenericResult
from pyvelo.client.schemas.network import GetNetworkEnterprises
from pyvelo.client.schemas.search import SearchReply, search_method
from pyvelo.client.websocket import VcoWebSocket
from pyvelo.core import (
    JsonRpcRequest,
    JsonRpcResponse,
    PaginatedResult,
    PaginatedVcoModel,
    VcoModel,
)

_DYNAMIC = OperationAttributes(
    entity="dynamic", kind="action", effect="dynamic", topics=frozenset({"platform"})
)
_SOCKET = OperationAttributes(
    entity="websocket", kind="action", effect="action", topics=frozenset({"platform"})
)


@dataclass(frozen=True, slots=True)
class Exchange:
    """Captures a single HTTP request/response exchange for inspection."""

    index: int
    method: str
    request_body: dict[str, Any] | list[Any] | str | None
    response: httpx2.Response
    result_type: type | None = None
    validation_error: ValidationError | None = None

    def parse_response(self) -> Any:
        """Parse the response body as JSON."""
        return self.response.json()


ExchangeHook = Callable[[Exchange], None]
"""Callback invoked after every HTTP exchange."""

_UNSAFE = re.compile(r"[^\w.-]+")
_MAX_EMPTY_PAGES = 3
_CANCELLED_CLOSE_TIMEOUT = 5.0


def make_file_dump_hook(dump_dir: Path) -> ExchangeHook:
    """Return an :data:`ExchangeHook` that writes JSON files to *dump_dir*.

    Files are organized as ``<index>_<method>_req.json`` and
    ``<index>_<method>_resp.json``.
    """

    def _write_request(path: Path, body: object) -> None:
        if body is None:
            return
        if isinstance(body, (dict, list)):
            _ = path.write_text(json.dumps(body, indent=2), encoding="utf-8")
        elif isinstance(body, bytes):
            _ = path.write_bytes(body)
        else:
            _ = path.write_text(str(body), encoding="utf-8")

    def _write_response(path: Path, response: httpx2.Response) -> None:
        try:
            body = cast("object", response.json())
        except ValueError:
            _ = path.write_bytes(response.content)
        else:
            _ = path.write_text(json.dumps(body, indent=2), encoding="utf-8")

    def _write(exchange: Exchange) -> None:
        stem = f"{exchange.index:04d}_{_UNSAFE.sub('_', exchange.method)}"
        _write_request(dump_dir / f"{stem}_req.json", exchange.request_body)
        _write_response(dump_dir / f"{stem}_resp.json", exchange.response)

    return _write


def _is_paginated_envelope_mismatch(err: ValidationError) -> bool:
    """Return True when *err* indicates a paginated envelope where a list was expected.

    When VCO wraps a list result in ``{"metaData": {...}, "data": [...]}`` and we
    parse it as ``JsonRpcResponse[list[T]]``, Pydantic reports a ``list_type`` error
    at ``loc=("result",)`` with the envelope dict as the failing input.  That is a
    format mismatch, not a data validation error, so it is safe to retry with the
    paginated schema.  Any other error type or location indicates that the data
    itself is malformed and should be propagated to the caller.
    """
    return any(
        e["type"] == "list_type"
        and e.get("loc") == ("result",)
        and isinstance(e.get("input"), dict)
        for e in err.errors()
    )


@runtime_checkable
class _AsyncStream(Protocol):
    async def aclose(self) -> None: ...


async def _guard_tls_handshake(request: httpx2.Request) -> None:
    # httpcore2's AnyIO backend closes the raw socket on Exception, but
    # CancelledError is a BaseException. Until TLS succeeds the pool doesn't
    # own the stream yet. Track only that interval via HTTPX's trace extension.
    stream: _AsyncStream | None = None

    async def trace(name: str, info: dict[str, object]) -> None:
        nonlocal stream
        if name == "connection.connect_tcp.complete":
            raw = info.get("return_value")
            if isinstance(raw, _AsyncStream):
                stream = raw
        elif name == "connection.start_tls.complete":
            stream = None
        elif name == "connection.start_tls.failed" and stream is not None:
            if isinstance(info.get("exception"), asyncio.CancelledError):
                with (
                    move_on_after(_CANCELLED_CLOSE_TIMEOUT, shield=True),
                    suppress(OSError),
                ):
                    await stream.aclose()
            stream = None

    _ = request.extensions.setdefault("trace", trace)


@lru_cache(maxsize=128)
def _dynamic_call(method: str) -> Call[..., GenericRequest, GenericResult]:
    return Call(
        method=method, request=GenericRequest, result=GenericResult, attributes=_DYNAMIC
    )


# Non-init fields tell type checkers the concrete client binds the annotated
# groups in a loop. The protocol supplies no constructor or value semantics.
@dataclass(init=False, repr=False, eq=False)
class VcoClientProtocol(Protocol):
    """The VCO client: the portal request methods and the operation groups.

    It is used inside ``async with``, which opens the HTTP client and, on leaving,
    closes it and any remote diagnostics WebSocket.
    """

    _http: httpx2.AsyncClient | None = None
    _transport: httpx2.AsyncBaseTransport | None = None
    _vco_fqdn: str
    _token: SecretStr
    _verify_ssl: bool
    _timeout: float = 60.0
    _exchange_hook: ExchangeHook | None = None
    _request_index: int = 0
    _ws_cache: VcoWebSocket | None = None
    metrics: MetricsGroup = field(init=False)
    configuration: ConfigurationGroup = field(init=False)
    enterprise_user: EnterpriseUserGroup = field(init=False)
    alert: AlertGroup = field(init=False)
    link_quality_event: LinkQualityEventGroup = field(init=False)
    diagnostic_bundle: DiagnosticBundleGroup = field(init=False)
    role: RoleGroup = field(init=False)
    composite_role: CompositeRoleGroup = field(init=False)
    functional_role: FunctionalRoleGroup = field(init=False)
    pki: PkiGroup = field(init=False)
    branding: BrandingGroup = field(init=False)
    migration: MigrationGroup = field(init=False)
    gateway: GatewayGroup = field(init=False)
    gateway_property: GatewayPropertyGroup = field(init=False)
    network: NetworkGroup = field(init=False)
    operator_user: OperatorUserGroup = field(init=False)
    disaster_recovery: DisasterRecoveryGroup = field(init=False)
    service: ServiceGroup = field(init=False)
    license: LicenseGroup = field(init=False)
    enterprise_export: EnterpriseExportGroup = field(init=False)
    enterprise_import: EnterpriseImportGroup = field(init=False)
    enterprise_proxy: EnterpriseProxyGroup = field(init=False)
    vco_diagnostics: VcoDiagnosticsGroup = field(init=False)
    vco_inventory: VcoInventoryGroup = field(init=False)
    system_property: SystemPropertyGroup = field(init=False)
    system: SystemGroup = field(init=False)
    firewall: FirewallGroup = field(init=False)
    edge: EdgeGroup = field(init=False)
    enterprise: EnterpriseGroup = field(init=False)
    monitoring: MonitoringGroup = field(init=False)
    software_update: SoftwareUpdateGroup = field(init=False)
    event: EventGroup = field(init=False)
    _read_methods: ClassVar[frozenset[str]] = frozenset()
    _read_only: bool = False

    @property
    def read_only(self) -> bool:
        """True when the client refuses every method that can change VCO state."""
        return self._read_only

    @property
    def vco_fingerprint(self) -> str:
        """A fingerprint of this client's VCO, as stream cursors hold it."""
        return vco_fingerprint(self._vco_fqdn)

    def _refuse_writes(self, method: str) -> None:
        if self._read_only and method not in self._read_methods:
            raise VcoReadOnlyError(method)

    async def __aenter__(self) -> Self:
        """The client, with its HTTP client opened."""
        await self._connect()
        return self

    async def __aexit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc_val: BaseException | None,
        _exc_tb: TracebackType | None,
    ) -> None:
        """Close the remote diagnostics WebSocket, then the HTTP client."""
        # Refuse new connections while the existing reader drains.
        http, self._http = self._http, None
        try:
            await self.close_websocket()
        finally:
            if http is not None:
                # Shield an already cancelled exit, but let a new deadline
                # interrupt a normal close. A transport with custom entry may
                # need to exit its own scope and must shield inside it.
                transport = self._transport
                shield = current_effective_deadline() == -math.inf and (
                    transport is None
                    or type(transport).__aenter__
                    in (
                        httpx2.AsyncBaseTransport.__aenter__,
                        httpx2.AsyncHTTPTransport.__aenter__,
                    )
                )
                with (
                    move_on_after(_CANCELLED_CLOSE_TIMEOUT, shield=True)
                    if shield
                    else nullcontext()
                ):
                    await http.__aexit__(_exc_type, _exc_val, _exc_tb)
        if _exc_val is None:
            await checkpoint_if_cancelled()

    async def _connect(self) -> None:
        self._http = await self._new_http_client().__aenter__()

    def _new_http_client(self) -> httpx2.AsyncClient:
        return httpx2.AsyncClient(
            auth=VcoAuth(self._token.get_secret_value()),
            base_url=f"https://{self._vco_fqdn}",
            headers={"Content-Type": "application/json"},
            verify=self._verify_ssl,
            timeout=self._timeout,
            transport=self._transport,
            event_hooks={"request": [_guard_tls_handshake]}
            if self._transport is None
            else None,
        )

    def _http_client(self) -> httpx2.AsyncClient:
        if self._http is not None:
            return self._http
        raise VcoClientNotInitializedError

    # -- Transport hook (overridden by VcoClient for retry/rate-limiting) ----

    def on_exchange(self, hook: ExchangeHook | None) -> None:
        """Register (or clear) a callback invoked after every HTTP exchange."""
        self._exchange_hook = hook
        self._request_index = 0

    def enable_dump(self, dump_dir: str | Path = "vco_dump") -> None:
        """Convenience: register a file-writing exchange hook.

        Files are organized as ``<index>_<method>_req.json`` and
        ``<index>_<method>_resp.json``.
        """
        path = Path(dump_dir)
        path.mkdir(parents=True, exist_ok=True)
        self.on_exchange(make_file_dump_hook(path))

    def _notify_exchange(
        self,
        content: str,
        response: httpx2.Response,
        *,
        result_type: type | None = None,
        validation_error: ValidationError | None = None,
    ) -> None:
        if self._exchange_hook is None:
            return

        method = "unknown"
        req_body: Any = None
        try:
            req_body = json.loads(content)
            method = req_body.get("method", method)
        except (json.JSONDecodeError, AttributeError):
            req_body = content

        idx = self._request_index
        self._request_index += 1
        self._exchange_hook(
            Exchange(idx, method, req_body, response, result_type, validation_error)
        )

    @staticmethod
    def _check_http_status(response: httpx2.Response) -> None:
        """Raise :class:`VcoHttpError` for non-2xx responses.

        Called by portal methods before JSON parsing so that HTML error
        pages (e.g. from a load balancer) don't produce cryptic
        Pydantic ``ValidationError``s.
        """
        if not response.is_success:
            raise VcoHttpError(response.status_code, response.text)

    def _validated[M: BaseModel](
        self,
        model: type[M],
        content: str,
        response: httpx2.Response,
        *,
        result_type: type,
        context: dict[str, Any] | None = None,
    ) -> M:
        """*response* validated as *model*; the exchange hook sees it either way."""
        try:
            validated = model.model_validate_json(response.content, context=context)
        except ValidationError as exc:
            self._notify_exchange(
                content, response, result_type=result_type, validation_error=exc
            )
            raise
        self._notify_exchange(content, response, result_type=result_type)
        return validated

    def _check_rpc_result[T](self, method: str, response: JsonRpcResponse[T]) -> T:
        """Raise on JSON-RPC error or empty result, otherwise return the result."""
        if response.error is not None:
            err = response.error
            raise VcoOperationError(
                method, err.message, code=err.code, data=err.data
            ) from VcoApiError(err.code, err.message, err.data)
        if response.result is None:
            raise VcoEmptyResultError(method)
        return response.result

    async def _send_request(
        self,
        http_method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        json_data: dict[str, Any] | None = None,
        content: str | None = None,
    ) -> httpx2.Response:
        """Dispatch an HTTP request via the underlying client.

        Subclasses override this to add retry, rate-limiting, and
        concurrency control around the actual HTTP call.
        """
        client = self._http_client()
        method = http_method.upper()
        if method == "GET":
            response = await client.get(url, params=params)
        elif method == "POST":
            response = await client.post(
                url, params=params, json=json_data, content=content
            )
        elif method == "PUT":
            response = await client.put(
                url, params=params, json=json_data, content=content
            )
        elif method == "DELETE":
            response = await client.delete(url, params=params)
        elif method == "PATCH":
            response = await client.patch(
                url, params=params, json=json_data, content=content
            )
        else:
            raise ValueError(f"Unsupported HTTP method: {method}")
        return response

    # -- Portal methods -----------------------------------------------------

    async def portal_paginated[T: BaseModel](
        self,
        method: str,
        request: PaginatedVcoModel,
        item_type: type[T],
    ) -> AsyncGenerator[PaginatedResult[T]]:
        """Yield each page of *method* until the VCO has no more; *request* is kept."""
        self._refuse_writes(method)
        page_request = request
        cursors: set[str] = set()
        if isinstance(request.next_page_link, str):
            cursors.add(request.next_page_link)
        empty_pages = 0

        page_type = PaginatedResult[item_type]
        response_type = JsonRpcResponse[page_type]

        while True:
            rpc_request = JsonRpcRequest(method=method, params=page_request)
            content = rpc_request.model_dump_json(by_alias=True)
            response = await self._send_request(
                "POST",
                "/portal/",
                content=content,
            )

            self._check_http_status(response)
            validated_response = self._validated(
                response_type, content, response, result_type=item_type
            )
            result = self._check_rpc_result(method, validated_response)

            meta = result.metadata
            if meta.more:
                if not meta.next_page_link:
                    raise VcoOperationError(
                        method, "Incomplete response omitted its continuation cursor"
                    )
                if meta.next_page_link in cursors:
                    raise VcoOperationError(
                        method, "VCO repeated a page cursor; paging would not end"
                    )
                cursors.add(meta.next_page_link)
                empty_pages = 0 if result.data else empty_pages + 1
                if empty_pages >= _MAX_EMPTY_PAGES:
                    raise VcoOperationError(
                        method,
                        f"VCO sent {empty_pages} empty pages in a row that each "
                        "claimed more; paging would not end",
                    )
                page_request = request.model_copy(
                    update={"next_page_link": meta.next_page_link}
                )

            yield result

            if not meta.more:
                return

    def paged[T: BaseModel](
        self,
        method: str,
        request: PaginatedVcoModel,
        item_type: type[T],
        *,
        scan_budget: int | None = None,
    ) -> Paged[T]:
        """A lazy read of every page of *method*."""
        return Paged(
            lambda r: self.portal_paginated(method, r, item_type),
            request,
            scan_budget=scan_budget,
        )

    async def portal[T: BaseModel](
        self,
        method: str,
        request: VcoModel,
        result_type: type[T],
        *,
        validation_context: dict[str, Any] | None = None,
    ) -> T:
        """The result of one portal request for *method*, validated as *ResultType*.

        *validation_context* is passed to the validation. A status that is not
        2xx raises ``VcoHttpError``, a JSON-RPC error ``VcoOperationError`` and
        an empty result ``VcoEmptyResultError``.
        """
        self._refuse_writes(method)
        rpc_request = JsonRpcRequest(method=method, params=request)
        content = rpc_request.model_dump_json(by_alias=True)
        response = await self._send_request(
            "POST",
            "/portal/",
            content=content,
        )

        self._check_http_status(response)
        validated_response = self._validated(
            JsonRpcResponse[result_type],
            content,
            response,
            result_type=result_type,
            context=validation_context,
        )
        return self._check_rpc_result(method, validated_response)

    async def search(
        self,
        resource: str,
        enterprise_logical_id: uuid.UUID,
        params: Mapping[str, str],
    ) -> SearchReply:
        """One page of the search API's *resource*, read with GET and *params*.

        A status that is not 2xx raises ``VcoHttpError`` with the VCO's message.
        """
        content = json.dumps(
            {"method": search_method(resource), "params": dict(params)}
        )
        response = await self._send_request(
            "GET",
            f"/api/search/v1/enterprises/{enterprise_logical_id}/{resource}",
            params=dict(params),
        )
        self._check_http_status(response)
        return self._validated(SearchReply, content, response, result_type=SearchReply)

    async def portal_list[T: BaseModel](
        self,
        method: str,
        request: VcoModel,
        item_type: type[T],
        *,
        hint: Literal["list"] | None = None,
    ) -> Sequence[T]:
        """Return the list result of one non-paginated portal request.

        Some list endpoints wrap their result in a paginated envelope. A complete
        envelope is unwrapped; an incomplete one raises, because following
        cursors belongs to :meth:`paged`.
        """
        self._refuse_writes(method)
        rpc_request = JsonRpcRequest(method=method, params=request)
        content = rpc_request.model_dump_json(by_alias=True)
        response = await self._send_request(
            "POST",
            "/portal/",
            content=content,
        )

        self._check_http_status(response)

        # Try bare list first, fall back to paginated envelope on structural mismatch.
        try:
            list_response = JsonRpcResponse[list[item_type]].model_validate_json(
                response.content
            )
        except ValidationError as list_err:
            if hint == "list" or not _is_paginated_envelope_mismatch(list_err):
                self._notify_exchange(
                    content,
                    response,
                    result_type=item_type,
                    validation_error=list_err,
                )
                raise
        else:
            self._notify_exchange(content, response, result_type=item_type)
            return self._check_rpc_result(method, list_response)

        pag_response = self._validated(
            JsonRpcResponse[PaginatedResult[item_type]],
            content,
            response,
            result_type=item_type,
        )
        page = self._check_rpc_result(method, pag_response)

        if page.metadata.more:
            if isinstance(request, PaginatedVcoModel):
                raise VcoOperationError(
                    method,
                    "Response is incomplete: paginated endpoints must be read "
                    "with paged",
                )
            raise VcoOperationError(
                method,
                "Response is incomplete: pagination is unsupported for this request",
            )
        return page.data

    @helper(
        OperationAttributes(
            entity="user", kind="access", effect="read", topics=frozenset({"access"})
        )
    )
    async def determine_user_type(self) -> UserType:
        """Determine which kind of user the authenticated token belongs to.

        The user is an enterprise, MSP, or operator user.

        Probes three endpoints in order with empty requests (the VCO infers identity
        from the token context). Short-circuits on the first successful response.

        Returns:
            UserType.ENTERPRISE, UserType.MSP, or UserType.OPERATOR

        Raises:
            VcoError: If all three probes fail (token may be invalid or expired).
        """
        try:
            await self.network.get_network_enterprises.send(GetNetworkEnterprises())
        except VcoError:
            pass
        else:
            return UserType.OPERATOR

        try:
            await self.enterprise_proxy.get_enterprise_proxy()
        except VcoError:
            pass
        else:
            return UserType.MSP

        try:
            await EnterpriseGroup.get_enterprise.unscoped(self, GetEnterprise())
        except VcoError:
            pass
        else:
            return UserType.ENTERPRISE

        raise VcoUserTypeUnknownError

    @helper(_DYNAMIC)
    async def execute_vco_api(
        self, api_path: str, body: Mapping[str, object]
    ) -> GenericResult:
        """Execute a generic VCO API call for any operation no specific tool covers.

        Common API paths include:
        - /edge/getEdge - Get edge details
        - /edge/getEdgeConfigurationStack - Get edge configuration
        - /enterprise/getEnterpriseEdges - List edges
        - /enterprise/getEnterpriseUsers - List users
        - /metrics/getEdgeLinkMetrics - Get link metrics
        - /event/getEnterpriseEvents - Get events

        Returns:
            API response
        """
        endpoint = _dynamic_call(api_path.lstrip("/"))
        return await endpoint.unscoped(self, GenericRequest.model_validate(body))

    @helper(_SOCKET)
    def websocket(self) -> VcoWebSocket:
        """Borrow the client's WebSocket with `async with client.websocket() as ws`.

        Sequential, nested and concurrent callers share the connection. Leaving
        the block does not close it. Use close_websocket() for early teardown.
        """
        self._ws_cache = VcoWebSocket.shared(
            self._ws_cache,
            self._vco_fqdn,
            self._http_client(),
            read_only=self.read_only,
        )
        return self._ws_cache

    @helper(_SOCKET)
    async def close_websocket(self) -> None:
        """Close the shared connection for every caller and fail pending requests."""
        ws = self._ws_cache
        if ws is not None:
            await ws.close()
            if self._ws_cache is ws:
                self._ws_cache = None


@cache
def group_types() -> tuple[tuple[str, type[Group]], ...]:
    """The groups named by the client contract, shared by binding and discovery."""
    return tuple(
        (name, group)
        for name, group in inspect.get_annotations(VcoClientProtocol).items()
        if isinstance(group, type) and issubclass(group, Group)
    )


@cache
def _group_name(owner: type[Group]) -> str:
    for name, group in group_types():
        if group is owner:
            return name
    raise TypeError(f"{owner.__name__} is not a client group")


def group_for[G: Group](client: VcoClientProtocol, owner: type[G]) -> G:
    """Resolve the client attribute declared with this group type."""
    # The annotation lookup verifies the type that attrgetter erases.
    return cast("G", attrgetter(_group_name(owner))(client))
