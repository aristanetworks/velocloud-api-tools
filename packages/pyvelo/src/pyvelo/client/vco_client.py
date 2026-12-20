"""Concrete VcoClient with retry, rate-limiting, and concurrency control."""

import asyncio
import contextlib
import json
import logging
import random
import time
from http import HTTPStatus
from typing import Any, override
from urllib.parse import urlsplit

import httpx2
from anyio import Lock, Semaphore, sleep
from anyio.lowlevel import checkpoint_if_cancelled
from pydantic import SecretStr

from pyvelo.client.auth import clean_token
from pyvelo.client.exceptions import VcoRateLimitError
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
from pyvelo.client.protocol import ExchangeHook, VcoClientProtocol
from pyvelo.client.request_observation import RequestObservation, RequestObserver

logger = logging.getLogger(__name__)

_RETRY_BASE_DELAY = 1.0
_RETRY_MAX_DELAY = 60.0
_RETRY_JITTER = 0.5
_DEFAULT_MAX_RETRIES = 5
_RATE_LIMIT_WINDOW = 5.0


class VcoClient(VcoClientProtocol):
    """Concrete VcoClient with retry, rate-limiting, and concurrency control.

    With a ``transport`` the client sends every request through it, is
    connected from the moment it is built (no ``async with`` needed), and keeps
    the transport inside ``async with``; after the block it is closed like any
    client. ``verify_ssl`` has no effect with a transport. Leaving the block
    closes the transport, and entering a block again enters it again, so a
    transport that can be entered again (an ``httpx2`` one can) serves a second
    block.
    """

    def _bind_groups(self, enterprise_id: int | None) -> None:
        self.metrics: MetricsGroup = MetricsGroup(self, enterprise_id=enterprise_id)
        self.configuration: ConfigurationGroup = ConfigurationGroup(
            self, enterprise_id=enterprise_id
        )
        self.enterprise_user: EnterpriseUserGroup = EnterpriseUserGroup(
            self, enterprise_id=enterprise_id
        )
        self.alert: AlertGroup = AlertGroup(self, enterprise_id=enterprise_id)
        self.link_quality_event: LinkQualityEventGroup = LinkQualityEventGroup(
            self, enterprise_id=enterprise_id
        )
        self.diagnostic_bundle: DiagnosticBundleGroup = DiagnosticBundleGroup(
            self, enterprise_id=enterprise_id
        )
        self.role: RoleGroup = RoleGroup(self, enterprise_id=enterprise_id)
        self.composite_role: CompositeRoleGroup = CompositeRoleGroup(
            self, enterprise_id=enterprise_id
        )
        self.functional_role: FunctionalRoleGroup = FunctionalRoleGroup(
            self, enterprise_id=enterprise_id
        )
        self.pki: PkiGroup = PkiGroup(self, enterprise_id=enterprise_id)
        self.branding: BrandingGroup = BrandingGroup(self, enterprise_id=enterprise_id)
        self.migration: MigrationGroup = MigrationGroup(
            self, enterprise_id=enterprise_id
        )
        self.gateway: GatewayGroup = GatewayGroup(self, enterprise_id=enterprise_id)
        self.gateway_property: GatewayPropertyGroup = GatewayPropertyGroup(
            self, enterprise_id=enterprise_id
        )
        self.network: NetworkGroup = NetworkGroup(self, enterprise_id=enterprise_id)
        self.operator_user: OperatorUserGroup = OperatorUserGroup(
            self, enterprise_id=enterprise_id
        )
        self.disaster_recovery: DisasterRecoveryGroup = DisasterRecoveryGroup(
            self, enterprise_id=enterprise_id
        )
        self.service: ServiceGroup = ServiceGroup(self, enterprise_id=enterprise_id)
        self.license: LicenseGroup = LicenseGroup(self, enterprise_id=enterprise_id)
        self.enterprise_export: EnterpriseExportGroup = EnterpriseExportGroup(
            self, enterprise_id=enterprise_id
        )
        self.enterprise_import: EnterpriseImportGroup = EnterpriseImportGroup(
            self, enterprise_id=enterprise_id
        )
        self.enterprise_proxy: EnterpriseProxyGroup = EnterpriseProxyGroup(
            self, enterprise_id=enterprise_id
        )
        self.vco_diagnostics: VcoDiagnosticsGroup = VcoDiagnosticsGroup(
            self, enterprise_id=enterprise_id
        )
        self.vco_inventory: VcoInventoryGroup = VcoInventoryGroup(
            self, enterprise_id=enterprise_id
        )
        self.system_property: SystemPropertyGroup = SystemPropertyGroup(
            self, enterprise_id=enterprise_id
        )
        self.system: SystemGroup = SystemGroup(self, enterprise_id=enterprise_id)
        self.firewall: FirewallGroup = FirewallGroup(self, enterprise_id=enterprise_id)
        self.edge: EdgeGroup = EdgeGroup(self, enterprise_id=enterprise_id)
        self.enterprise: EnterpriseGroup = EnterpriseGroup(
            self, enterprise_id=enterprise_id
        )
        self.monitoring: MonitoringGroup = MonitoringGroup(
            self, enterprise_id=enterprise_id
        )
        self.software_update: SoftwareUpdateGroup = SoftwareUpdateGroup(
            self, enterprise_id=enterprise_id
        )
        self.event: EventGroup = EventGroup(self, enterprise_id=enterprise_id)

    def __init__(  # noqa: PLR0913 (existing: split it when it next changes)
        self,
        vco_fqdn: str,
        token: str,
        *,
        enterprise_id: int | None = None,
        verify_ssl: bool = True,
        timeout: float = 60.0,
        max_retries: int = _DEFAULT_MAX_RETRIES,
        max_concurrent_requests: int | None = None,
        max_requests_per_window: int | None = None,
        exchange_hook: ExchangeHook | None = None,
        request_observer: RequestObserver | None = None,
        transport: httpx2.AsyncBaseTransport | None = None,
        read_only: bool = False,
    ) -> None:
        """A client of the VCO at *vco_fqdn*, signed in with the API *token*.

        *max_concurrent_requests* caps the requests in flight, and
        *max_requests_per_window* the requests sent in each 5-second window; ``None``
        sets no cap. A request answered 429 is sent again up to *max_retries* times,
        after its ``Retry-After`` or a growing delay. *exchange_hook* sees each request
        and response. *request_observer* gets a ``RequestObservation`` of each request,
        synchronously, in the context of the task that made it. A *read_only* client
        raises ``VcoReadOnlyError`` before it sends a method that can change state.
        """
        self._bind_groups(enterprise_id)
        self._vco_fqdn: str = vco_fqdn
        self._token: SecretStr = SecretStr(clean_token(token))
        self._verify_ssl: bool = verify_ssl
        self._timeout: float = timeout
        self._max_retries: int = max_retries
        self._read_only: bool = read_only
        self._exchange_hook: ExchangeHook | None = exchange_hook
        self._request_observer: RequestObserver | None = request_observer
        self._transport: httpx2.AsyncBaseTransport | None = transport
        if transport is not None:
            self._http: httpx2.AsyncClient | None = self._new_http_client()

        if max_concurrent_requests is not None:
            # A nested request in the same task can use another free permit.
            self._concurrency_semaphore: Semaphore | None = Semaphore(
                max_concurrent_requests, fast_acquire=True
            )
            logger.debug(
                "Concurrency semaphore configured: %d max in-flight requests",
                max_concurrent_requests,
            )
        else:
            self._concurrency_semaphore = None

        if max_requests_per_window is not None:
            self._rate_limit: int | None = max_requests_per_window
            logger.debug(
                "Rate limiter configured: %d requests per %.0fs window",
                max_requests_per_window,
                _RATE_LIMIT_WINDOW,
            )
        else:
            self._rate_limit = None

        self._rate_lock: Lock = Lock(fast_acquire=True)
        self._window_start: float = time.monotonic()
        self._window_count: int = 0

    # -- Retry / rate-limit infrastructure ----------------------------------

    async def _apply_rate_limit(self) -> None:
        """Sleep if the current rate-limit window is exhausted."""
        if self._rate_limit is None:
            return

        async with self._rate_lock:
            now = time.monotonic()
            elapsed = now - self._window_start

            if elapsed >= _RATE_LIMIT_WINDOW:
                logger.debug(
                    "Rate-limit window reset (previous count: %d)", self._window_count
                )
                self._window_start = now
                self._window_count = 0

            if self._window_count >= self._rate_limit:
                sleep_time = _RATE_LIMIT_WINDOW - elapsed
                if sleep_time > 0:
                    logger.info(
                        "Rate limit reached (%d/%d), sleeping %.2fs",
                        self._window_count,
                        self._rate_limit,
                        sleep_time,
                    )
                    await sleep(sleep_time)
                self._window_start = time.monotonic()
                self._window_count = 0
                logger.debug("Rate-limit window reset after sleep")

            self._window_count += 1

    @override
    async def _send_request(  # noqa: C901, PLR0912, PLR0915 (existing: split it when it next changes)
        self,
        http_method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        json_data: dict[str, Any] | None = None,
        content: str | None = None,
    ) -> httpx2.Response:
        """Send an HTTP request.

        The request has rate limiting, concurrency control, and 429 retry.
        """
        started = time.monotonic()
        attempts = rate_limited = 0
        status = None
        outcome = "transport_error"
        limiter_wait = retry_wait = http_seconds = 0.0
        retry_delays: list[float] = []
        retry_after_delays: list[float] = []
        try:
            gate = self._concurrency_semaphore
            if gate is not None and gate.value == 0:
                logger.debug("Waiting for concurrency semaphore")

            async with gate or contextlib.nullcontext():
                for attempt in range(self._max_retries + 1):
                    # A cached or mock transport may otherwise never yield.
                    await checkpoint_if_cancelled()
                    waiting = time.monotonic()
                    try:
                        await self._apply_rate_limit()
                    finally:
                        limiter_wait += time.monotonic() - waiting

                    # A client that has not connected cannot dispatch HTTP.
                    self._http_client()
                    attempts += 1
                    sending = time.monotonic()
                    try:
                        response = await super()._send_request(
                            http_method,
                            url,
                            params=params,
                            json_data=json_data,
                            content=content,
                        )
                    finally:
                        http_seconds += time.monotonic() - sending
                    status = response.status_code

                    if response.status_code != HTTPStatus.TOO_MANY_REQUESTS:
                        if attempt > 0:
                            logger.debug("Request succeeded after %d retries", attempt)
                        outcome = "http_response"
                        return response

                    rate_limited += 1
                    if attempt == self._max_retries:
                        outcome = "retries_exhausted"
                        logger.error(
                            "429 retries exhausted after %d attempts",
                            attempt + 1,
                        )
                        raise VcoRateLimitError(attempts=attempt + 1)

                    retry_after = response.headers.get("Retry-After")
                    retry_after_delay: float | None = None
                    if retry_after is not None:
                        try:
                            retry_after_delay = float(retry_after)
                        except (ValueError, TypeError):
                            retry_after_delay = None
                    if retry_after_delay is not None:
                        retry_after_delays.append(retry_after_delay)
                    delay = (
                        retry_after_delay
                        if retry_after_delay is not None
                        else min(_RETRY_BASE_DELAY * (1 << attempt), _RETRY_MAX_DELAY)
                        + random.uniform(0, _RETRY_JITTER)  # noqa: S311 (retry jitter, not cryptography)
                    )

                    logger.warning(
                        "429 received (attempt %d/%d), retrying in %.2fs",
                        attempt + 1,
                        self._max_retries + 1,
                        delay,
                    )
                    retry_delays.append(delay)
                    waiting = time.monotonic()
                    try:
                        await sleep(delay)
                    finally:
                        retry_wait += time.monotonic() - waiting

            raise RuntimeError("Unreachable")  # pragma: no cover
        except asyncio.CancelledError:
            outcome = "canceled"
            raise
        finally:
            if self._request_observer is not None:
                rpc_method = ""
                has_cursor = False
                try:
                    payload = json.loads(content) if content is not None else json_data
                    if isinstance(payload, dict):
                        method = payload.get("method")
                        rpc_method = method[:128] if isinstance(method, str) else ""
                        arguments = payload.get("params")
                        if isinstance(arguments, dict):
                            has_cursor = bool(arguments.get("nextPageLink"))
                except (ValueError, TypeError):
                    pass
                try:
                    observation = RequestObservation(
                        http_method=http_method.upper(),
                        endpoint=urlsplit(url).path,
                        rpc_method=rpc_method,
                        has_cursor=has_cursor,
                        http_attempts=attempts,
                        http_429_count=rate_limited,
                        last_http_status=status,
                        outcome=outcome,
                        elapsed_seconds=time.monotonic() - started,
                        http_seconds=http_seconds,
                        limiter_wait_seconds=limiter_wait,
                        retry_wait_seconds=retry_wait,
                        retry_delays=tuple(retry_delays),
                        retry_after_delays=tuple(retry_after_delays),
                        max_requests_per_window=self._rate_limit,
                        rate_limit_window_seconds=_RATE_LIMIT_WINDOW,
                        max_retries=self._max_retries,
                    )
                    self._request_observer(observation)
                except Exception as exc:  # noqa: BLE001 - observer isolation: telemetry must not alter the request outcome
                    # Telemetry must not replace the source outcome or expose
                    # observer exceptions, payloads or credential values.
                    logger.warning(
                        "VCO request observer failed (%s)", type(exc).__name__
                    )
