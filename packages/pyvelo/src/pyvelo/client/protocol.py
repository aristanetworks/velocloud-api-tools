"""The VCO client contract: the portal request methods and every operation mixin.

``VcoClientProtocol`` sends JSON-RPC requests to ``/portal/`` and checks their
HTTP status, JSON-RPC error and result. ``VcoClient`` subclasses it to add
retries, rate limiting and concurrency control. An ``ExchangeHook`` sees each
request and response, as ``Exchange``; ``make_file_dump_hook`` writes them to
files. ``search`` reads one page of the REST search API with GET.
"""

import asyncio
import json
import re
import tempfile
import uuid
from collections.abc import AsyncGenerator, Callable, Mapping, Sequence
from contextlib import suppress
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Any, ClassVar, Literal, Protocol, Self, cast

import httpx2
from pydantic import BaseModel, SecretStr, ValidationError

from pyvelo.client.auth import VcoAuth
from pyvelo.client.exceptions import (
    VcoApiError,
    VcoClientNotInitializedError,
    VcoEmptyResultError,
    VcoHttpError,
    VcoOperationError,
    VcoReadOnlyError,
)
from pyvelo.client.method_classes import is_read
from pyvelo.client.operations.alert import AlertMixin
from pyvelo.client.operations.branding import BrandingMixin
from pyvelo.client.operations.composite_role import CompositeRoleMixin
from pyvelo.client.operations.configuration import ConfigurationMixin
from pyvelo.client.operations.diagnostic_bundles import DiagnosticBundlesMixin
from pyvelo.client.operations.disaster_recovery import DisasterRecoveryMixin
from pyvelo.client.operations.edge import EdgeMixin
from pyvelo.client.operations.enterprise import EnterpriseMixin
from pyvelo.client.operations.enterprise_proxy import EnterpriseProxyMixin
from pyvelo.client.operations.event import EventMixin
from pyvelo.client.operations.firewall import FirewallMixin
from pyvelo.client.operations.functional_role import FunctionalRoleMixin
from pyvelo.client.operations.gateway import GatewayMixin
from pyvelo.client.operations.generic import GenericMixin
from pyvelo.client.operations.license import LicenseMixin
from pyvelo.client.operations.metrics import MetricsMixin
from pyvelo.client.operations.migration import MigrationMixin
from pyvelo.client.operations.monitoring import MonitoringMixin
from pyvelo.client.operations.network import NetworkMixin
from pyvelo.client.operations.pki import PkiMixin
from pyvelo.client.operations.role import RoleMixin
from pyvelo.client.operations.service import ServiceMixin
from pyvelo.client.operations.software_update import SoftwareUpdateMixin
from pyvelo.client.operations.system import SystemMixin
from pyvelo.client.operations.token_owner import TokenOwnerMixin
from pyvelo.client.operations.websocket import RemoteDiagnosticsMixin
from pyvelo.client.paged import Paged
from pyvelo.client.schemas.api_token import TokenOwner
from pyvelo.client.schemas.search import SearchReply
from pyvelo.core import (
    JsonRpcRequest,
    JsonRpcResponse,
    PaginatedResult,
    PaginatedVcoModel,
    VcoModel,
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


# These operations carry credentials, configuration modules, service data, or
# embedded reference data whose shape is not guaranteed at the wire boundary.
_SENSITIVE_METHOD = re.compile(
    r"configuration/(?:.*Configuration.*|cloneEnterpriseTemplate)"
    r"|enterprise/(?:.*Configuration.*|.*Enterprise(?:Network)?Service.*"
    r"|.*EnterpriseProperty|decodeEnterpriseKey|getApiTokens|getSecurityObjects)"
    r"|edge/(?:getEdgeConfigurationStack|getEdgeConfigurationModules"
    r"|getEdgeCertificates|edgeProvision"
    r"|(?:enable|disable)EdgeFor.*)"
    r"|enterprise/(?:enable|disable)ClusterFor.*"
    r"|enterpriseProxy/getEnterpriseProxy(?:Property|EnterprisesWithProperty"
    r"|Configurations|Services|OperatorProfiles)"
    r"|network/(?:getApiTokens|getNetworkConfigurations)"
    r"|pki/.*",
    re.IGNORECASE,
)
_SENSITIVE_FIELD = re.compile(
    r".*(?:password|passphrase|secret|credential|token|privatekey|authorization).*"
    r"|(?:key|psk|presharedkey|accesskey|ispkey|activationkey|simpin|community"
    r"|communitylist|cookie|setcookie|nextpagelink|draftdata"
    # Expanded configuration and reference subtrees are opaque in edge inventory.
    r"|configuration|configurations|configurationwithmodules|edgespecificdata|refs)",
)
_REDACTED = "[REDACTED]"


def _redact_dump_fields(body: object) -> object:
    if isinstance(body, dict):
        return {
            key: _REDACTED
            if _SENSITIVE_FIELD.fullmatch(re.sub(r"[^a-z0-9]", "", key.lower()))
            else _redact_dump_fields(value)
            for key, value in body.items()
        }
    if isinstance(body, list):
        return [_redact_dump_fields(item) for item in body]
    return body


def _write_private_dump(path: Path, body: object) -> None:
    # Create with mode 0600 on POSIX and publish by replacement. Existing
    # paths, including symlinks, cannot affect the new file's permissions.
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, delete=False
        ) as output:
            temporary = Path(output.name)
            json.dump(body, output, indent=2)
        _ = temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def make_file_dump_hook(dump_dir: Path) -> ExchangeHook:
    """Write redacted JSON request and response files for each exchange.

    Files are organized as <index>_<method>_req.json and
    <index>_<method>_resp.json. Secret-bearing endpoints and opaque
    payloads are recorded with metadata only. Files are owner-only on POSIX.
    """

    def _write(exchange: Exchange) -> None:
        stem = f"{exchange.index:04d}_{_UNSAFE.sub('_', exchange.method)}"
        sensitive = _SENSITIVE_METHOD.fullmatch(exchange.method) is not None
        request = exchange.request_body
        if request is not None:
            request_dump = (
                _redact_dump_fields(request)
                if not sensitive and isinstance(request, (dict, list))
                else {"method": exchange.method, "body": _REDACTED}
            )
            _write_private_dump(dump_dir / f"{stem}_req.json", request_dump)

        response_dump: object = {
            "status": exchange.response.status_code,
            "body": _REDACTED,
        }
        if not sensitive:
            with suppress(ValueError):
                parsed = cast("object", exchange.response.json())
                if isinstance(parsed, (dict, list)):
                    response_dump = _redact_dump_fields(parsed)
        _write_private_dump(dump_dir / f"{stem}_resp.json", response_dump)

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


class VcoClientProtocol(
    AlertMixin,
    BrandingMixin,
    CompositeRoleMixin,
    ConfigurationMixin,
    DiagnosticBundlesMixin,
    DisasterRecoveryMixin,
    EdgeMixin,
    EnterpriseMixin,
    EnterpriseProxyMixin,
    EventMixin,
    FirewallMixin,
    FunctionalRoleMixin,
    GatewayMixin,
    GenericMixin,
    LicenseMixin,
    MetricsMixin,
    MigrationMixin,
    MonitoringMixin,
    NetworkMixin,
    PkiMixin,
    RoleMixin,
    ServiceMixin,
    SoftwareUpdateMixin,
    SystemMixin,
    TokenOwnerMixin,
    RemoteDiagnosticsMixin,
    Protocol,
):
    """The VCO client: the portal request methods and every operation mixin's methods.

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
    _portal_result_type: ClassVar[ContextVar[type | None]] = ContextVar(
        "portal_result_type", default=None
    )
    _ws_cache: Any = None
    _token_owner: TokenOwner | None = None
    _token_owner_lock: asyncio.Lock
    _ws_cleanup_tasks: set[asyncio.Task[None]]
    _read_only: bool = False

    @property
    def read_only(self) -> bool:
        """True when the client refuses every method that can change VCO state."""
        return self._read_only

    def _refuse_writes(self, method: str) -> None:
        if self._read_only and not is_read(method):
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
        await self.close_websocket()
        if self._http is not None:
            await self._http.__aexit__(_exc_type, _exc_val, _exc_tb)
            self._http = None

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
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.on_exchange(make_file_dump_hook(path))

    def _notify_exchange(
        self,
        content: str | None,
        response: httpx2.Response,
        *,
        result_type: type | None = None,
        validation_error: ValidationError | None = None,
    ) -> None:
        if self._exchange_hook is None:
            return

        method = "unknown"
        req_body: Any = content
        if content is not None:
            with suppress(json.JSONDecodeError):
                req_body = json.loads(content)
            if isinstance(req_body, dict) and isinstance(req_body.get("method"), str):
                method = req_body["method"]

        idx = self._request_index
        self._request_index += 1
        self._exchange_hook(
            Exchange(idx, method, req_body, response, result_type, validation_error)
        )

    def _check_http_status(
        self, response: httpx2.Response, content: str, result_type: type
    ) -> None:
        """Raise :class:`VcoHttpError` for non-2xx responses.

        Called by portal methods before JSON parsing so that HTML error
        pages (e.g. from a load balancer) don't produce cryptic
        Pydantic ``ValidationError``s.
        """
        if not response.is_success:
            self._notify_exchange(content, response, result_type=result_type)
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

    async def _send_portal_request(
        self, content: str, result_type: type
    ) -> httpx2.Response:
        # Carry the expected type through the existing transport override. It is
        # only needed there if a retry exhausts before validation can run.
        token = self._portal_result_type.set(result_type)
        try:
            return await self._send_request("POST", "/portal/", content=content)
        finally:
            self._portal_result_type.reset(token)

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
            response = await self._send_portal_request(content, item_type)

            self._check_http_status(response, content, item_type)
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
        response = await self._send_portal_request(content, result_type)

        self._check_http_status(response, content, result_type)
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
        content = json.dumps({"method": f"search/{resource}", "params": dict(params)})
        response = await self._send_request(
            "GET",
            f"/api/search/v1/enterprises/{enterprise_logical_id}/{resource}",
            params=dict(params),
        )
        self._check_http_status(response, content, SearchReply)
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
        response = await self._send_portal_request(content, item_type)

        self._check_http_status(response, content, item_type)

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
