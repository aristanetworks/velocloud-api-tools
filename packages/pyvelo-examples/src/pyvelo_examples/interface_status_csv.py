#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.13"
# dependencies = [
#     "pyvelo[dotenv] @ git+https://github.com/aristanetworks/velocloud-api-tools.git#subdirectory=packages/pyvelo",
#     "pydantic>=2.14.1",
# ]
# ///
r"""Write each edge's routed and modem interfaces to a CSV, from INTERFACE_STATUS.

Standalone usage (uv installs the dependencies listed above):
    uv run interface_status_csv.py --env .env --output interfaces.csv
    python3 interface_status_csv.py --env .env --output interfaces.csv

Usage from the repository:
    uv run --package pyvelo-examples python -m pyvelo_examples.interface_status_csv \
        --env .env --output interfaces.csv
    uv run --package pyvelo-examples python -m pyvelo_examples.interface_status_csv \
        --env .env --enterprise-id 123 --user-rate-limit 200 --edge-rate-limit 20
"""

import argparse
import asyncio
import csv
import logging
import math
import os
import shutil
import sys
from collections import Counter, deque
from collections.abc import Callable, Sequence
from dataclasses import astuple, dataclass, fields
from pathlib import Path
from typing import Annotated, Literal, Self, TextIO, cast
from uuid import UUID

_RERUN_FLAG = "PYVELO_EXAMPLES_UV_RERUN"

try:
    from pydantic import BaseModel, BeforeValidator, Field, ValidationError
    from pyvelo.client import (
        VcoClient,
        VcoWebSocket,
        VcoWebSocketConnectionError,
        VcoWebSocketError,
        VcoWebSocketValidationError,
        get_vco_credentials,
    )
    from pyvelo.client.enums import EdgeState
    from pyvelo.client.schemas.enterprise import (
        GetEnterprise,
        GetEnterpriseEdges,
        GetEnterpriseEdgesItem,
    )
except ModuleNotFoundError:
    _uv = shutil.which("uv")
    if __name__ != "__main__" or _uv is None or os.environ.get(_RERUN_FLAG):
        raise
    os.environ[_RERUN_FLAG] = "1"
    os.execv(_uv, [_uv, "run", "--script", __file__, *sys.argv[1:]])  # noqa: S606 (re-runs this file under uv, with the same arguments)

logger = logging.getLogger(__name__)

_TEST = "INTERFACE_STATUS"
_NOT_AVAILABLE = "N/A"
_MAX_REQUESTS_PER_WINDOW = 50
# The VCO's minute plus a second, for pyvelo's send spacing and network jitter.
_WINDOW_SECONDS = 61.0

type Status = Literal["ok", "failed", "skipped"]


def _objects_only(value: object) -> list[object]:
    """Drop the empty ``[]`` the edge sends for a modem it could not read."""
    if not isinstance(value, list):
        return []
    return [item for item in cast("list[object]", value) if isinstance(item, dict)]


class WanDetails(BaseModel):
    """The fields kept from ``wan_details.details``; the rest include PPPoE secrets."""

    proto: str = ""
    ip: str = ""
    netmask: str = ""


class WanStatus(BaseModel):
    """A routed interface's ``wan_details``."""

    details: WanDetails = Field(default_factory=WanDetails)


class RoutedInterface(BaseModel):
    """One ``routed_interface`` entry."""

    name: str
    link_detected: str = ""
    ip: str = ""
    netmask: str = ""
    wan_details: WanStatus = Field(default_factory=WanStatus)


class ModemInterface(BaseModel):
    """One ``modem_interface`` entry."""

    name: str
    link_detected: str = ""
    ip: str = ""
    netmask: str = ""


class InterfaceStatusResult(BaseModel):
    """The interface lists of INTERFACE_STATUS; switch ports carry no addressing."""

    routed_interface: Annotated[
        list[RoutedInterface], BeforeValidator(_objects_only)
    ] = Field(default_factory=list)
    modem_interface: Annotated[list[ModemInterface], BeforeValidator(_objects_only)] = (
        Field(default_factory=list)
    )


class InterfaceStatus(BaseModel):
    """The INTERFACE_STATUS block of the diagnostic output."""

    err: str = ""
    result: InterfaceStatusResult = Field(default_factory=InterfaceStatusResult)


class DiagnosticOutput(BaseModel):
    """The JSON document held in ``results.output``."""

    interface_status: InterfaceStatus = Field(alias=_TEST)


class DiagnosticResults(BaseModel):
    """The ``results`` of a runDiagnostics reply."""

    process_status: int = Field(default=0, alias="processStatus")
    output: str = ""


class DiagnosticReply(BaseModel):
    """A runDiagnostics reply, as ``VcoWebSocket.run_diagnostic`` returns it."""

    results: DiagnosticResults


class DiagnosticFailedError(Exception):
    """The edge ran the diagnostic and reported a failure."""


def parse_interface_status(data: object) -> InterfaceStatusResult:
    """Read the interface lists from a JSON-format INTERFACE_STATUS reply."""
    results = DiagnosticReply.model_validate(data).results
    if results.process_status != 0:
        raise DiagnosticFailedError(f"process status {results.process_status}")
    status = DiagnosticOutput.model_validate_json(results.output).interface_status
    if status.err:
        raise DiagnosticFailedError(status.err)
    return status.result


@dataclass(frozen=True)
class Edge:
    """The inventory fields of an edge the CSV needs."""

    name: str
    id_: int | None
    state: str
    logical_id: UUID | None

    @classmethod
    def from_item(cls, item: GetEnterpriseEdgesItem) -> Self:
        """The edge's fields, with a stand-in for each one the VCO left out."""
        edge_id = item.id_ if isinstance(item.id_, int) else None
        name = item.name if isinstance(item.name, str) and item.name else None
        state = item.edge_state if isinstance(item.edge_state, str) else ""
        logical_id = item.logical_id if isinstance(item.logical_id, UUID) else None
        return cls(
            name=name or f"edge-{edge_id}",
            id_=edge_id,
            state=str(state),
            logical_id=logical_id,
        )


@dataclass(frozen=True)
class InterfaceRow:
    """One CSV row: an interface, or an edge with no interfaces to show."""

    edge_name: str
    edge_id: int | None
    edge_state: str
    status: Status
    interface: str = ""
    kind: str = ""
    link_detected: str = ""
    addressing: str = ""
    ip: str = ""
    netmask: str = ""
    detail: str = ""


class _SendWindow:
    """The send times within the last window, under a limit of *limit* sends."""

    def __init__(self, limit: int) -> None:
        self.limit: int = limit
        self.sent: deque[float] = deque()

    def wait(self, now: float) -> float:
        while self.sent and now - self.sent[0] >= _WINDOW_SECONDS:
            _ = self.sent.popleft()
        if len(self.sent) < self.limit:
            return 0.0
        return self.sent[0] + _WINDOW_SECONDS - now


class DiagnosticRateLimiter:
    """The VCO's diagnostic limits: per user a minute, and per edge a minute."""

    def __init__(self, per_user: int, per_edge: int) -> None:
        """*per_user* requests a minute in all, and *per_edge* to any one edge."""
        self._user: _SendWindow = _SendWindow(per_user)
        self._per_edge: int = per_edge
        self._edges: dict[UUID, _SendWindow] = {}

    async def acquire(self, logical_id: UUID) -> None:
        """Wait until a request to *logical_id* is within both limits, then count it."""
        edge = self._edges.setdefault(logical_id, _SendWindow(self._per_edge))
        loop = asyncio.get_running_loop()
        while (delay := max(self._user.wait(loop.time()), edge.wait(loop.time()))) > 0:
            logger.debug("Rate limit: waiting %.1fs to send to %s", delay, logical_id)
            await asyncio.sleep(delay)
        # No await between the last check and these appends, so no lock is needed.
        now = loop.time()
        self._user.sent.append(now)
        edge.sent.append(now)


@dataclass
class InterfaceStatusArgs:
    """Typed argparse namespace and defaults for omitted options."""

    output: Path = Path("interface_status.csv")
    env: str | None = None
    enterprise_id: int | None = None
    concurrency: int = 10
    timeout: float = 60.0
    retries: int = 1
    user_rate_limit: int = 100
    edge_rate_limit: int = 10
    verbose: bool = False


def _shown(value: str) -> str:
    return "" if value == _NOT_AVAILABLE else value


def _edge_row(edge: Edge, status: Status, detail: str) -> InterfaceRow:
    return InterfaceRow(edge.name, edge.id_, edge.state, status, detail=detail)


def interface_rows(edge: Edge, result: InterfaceStatusResult) -> list[InterfaceRow]:
    """One row per routed and modem interface; modems report no addressing mode."""
    rows = [
        InterfaceRow(
            edge.name,
            edge.id_,
            edge.state,
            "ok",
            interface=iface.name,
            kind="routed",
            link_detected=iface.link_detected,
            addressing=iface.wan_details.details.proto,
            ip=_shown(iface.wan_details.details.ip) or _shown(iface.ip),
            netmask=_shown(iface.wan_details.details.netmask) or _shown(iface.netmask),
        )
        for iface in result.routed_interface
    ]
    rows.extend(
        InterfaceRow(
            edge.name,
            edge.id_,
            edge.state,
            "ok",
            interface=iface.name,
            kind="modem",
            link_detected=iface.link_detected,
            ip=_shown(iface.ip),
            netmask=_shown(iface.netmask),
        )
        for iface in result.modem_interface
    )
    return rows or [_edge_row(edge, "ok", "no routed or modem interfaces reported")]


async def run_interface_status(
    ws: VcoWebSocket,
    edge: Edge,
    logical_id: UUID,
    limiter: DiagnosticRateLimiter,
    args: InterfaceStatusArgs,
) -> object:
    """Send INTERFACE_STATUS until it answers or retries run out; each send counts."""
    attempt = 0
    while True:
        await limiter.acquire(logical_id)
        try:
            return await ws.run_diagnostic(
                logical_id, _TEST, resformat="JSON", timeout=args.timeout
            )
        except VcoWebSocketValidationError:
            raise
        except VcoWebSocketError as exc:
            if attempt >= args.retries:
                raise
            attempt += 1
            logger.warning(
                "%s on %s failed (attempt %d), retrying: %s",
                _TEST,
                edge.name,
                attempt,
                exc,
            )


async def collect_edge(
    ws: VcoWebSocket,
    edge: Edge,
    semaphore: asyncio.Semaphore,
    limiter: DiagnosticRateLimiter,
    args: InterfaceStatusArgs,
) -> list[InterfaceRow]:
    """Run INTERFACE_STATUS on one edge; a failure becomes a row, never an exception."""
    if edge.state != EdgeState.CONNECTED:
        return [_edge_row(edge, "skipped", f"edge is {edge.state or 'in no state'}")]
    if edge.logical_id is None:
        return [_edge_row(edge, "skipped", "edge has no logical ID")]

    async with semaphore:
        logger.info("Running %s on %s", _TEST, edge.name)
        try:
            reply = await run_interface_status(ws, edge, edge.logical_id, limiter, args)
            result = parse_interface_status(reply)
        except VcoWebSocketError as exc:
            logger.warning("%s on %s failed: %s", _TEST, edge.name, exc)
            return [_edge_row(edge, "failed", f"{type(exc).__name__}: {exc}")]
        except ValidationError as exc:
            logger.warning("%s on %s gave an unreadable reply", _TEST, edge.name)
            logger.debug("%s", exc)
            return [
                _edge_row(
                    edge, "failed", f"unreadable reply ({exc.error_count()} errors)"
                )
            ]
        except DiagnosticFailedError as exc:
            logger.warning("%s on %s reported: %s", _TEST, edge.name, exc)
            return [_edge_row(edge, "failed", f"edge reported: {exc}")]
    return interface_rows(edge, result)


def _csv_safe(value: object) -> object:
    """Keep spreadsheet software from reading VCO or edge text as a formula."""
    if isinstance(value, str) and value.lstrip(" \t\r\n").startswith(
        ("=", "+", "-", "@")
    ):
        return f"'{value}"
    return value


async def write_csv(
    ws: VcoWebSocket,
    edges: Sequence[Edge],
    out: TextIO,
    args: InterfaceStatusArgs,
) -> Counter[Status]:
    """Diagnose the edges concurrently, writing each edge's rows as it finishes."""
    writer = csv.writer(out)
    writer.writerow([f.name for f in fields(InterfaceRow)])
    semaphore = asyncio.Semaphore(args.concurrency)
    limiter = DiagnosticRateLimiter(args.user_rate_limit, args.edge_rate_limit)
    connected = sum(edge.state == EdgeState.CONNECTED for edge in edges)
    if connected > args.user_rate_limit:
        logger.info(
            "%d connected edges at %d diagnostics a minute: about %d minutes",
            connected,
            args.user_rate_limit,
            math.ceil(connected / args.user_rate_limit) - 1,
        )
    edge_statuses: Counter[Status] = Counter()
    for finished in asyncio.as_completed(
        [collect_edge(ws, edge, semaphore, limiter, args) for edge in edges]
    ):
        rows = await finished
        writer.writerows([_csv_safe(v) for v in astuple(row)] for row in rows)
        _ = out.flush()
        edge_statuses[rows[0].status] += 1
    return edge_statuses


def _at_least(minimum: int) -> Callable[[str], int]:
    def parse(text: str) -> int:
        value = int(text)
        if value < minimum:
            raise argparse.ArgumentTypeError(f"must be {minimum} or more")
        return value

    return parse


def parse_args(argv: Sequence[str] | None = None) -> InterfaceStatusArgs:
    """Read the command line options."""
    parser = argparse.ArgumentParser(
        description=f"Write each edge's interfaces from {_TEST} to a CSV."
    )
    _ = parser.add_argument(
        "--output", "-o", type=Path, help="CSV path (default: interface_status.csv)"
    )
    _ = parser.add_argument("--env", type=str, help="Path to .env file")
    _ = parser.add_argument(
        "--enterprise-id",
        type=int,
        help="Enterprise ID (read from the token when omitted)",
    )
    _ = parser.add_argument(
        "--concurrency",
        type=_at_least(1),
        help="Diagnostics in flight at once (default: 10)",
    )
    _ = parser.add_argument(
        "--timeout", type=float, help="Seconds per diagnostic attempt (default: 60)"
    )
    _ = parser.add_argument(
        "--retries",
        type=_at_least(0),
        help="Retries of a timed-out or dropped diagnostic (default: 1)",
    )
    _ = parser.add_argument(
        "--user-rate-limit",
        type=_at_least(1),
        help="VCO limit on diagnostics per user per minute (default: 100)",
    )
    _ = parser.add_argument(
        "--edge-rate-limit",
        type=_at_least(1),
        help="VCO limit on diagnostics per edge per minute (default: 10)",
    )
    _ = parser.add_argument(
        "--verbose", "-v", action="store_true", help="Debug logging"
    )
    return parser.parse_args(argv, namespace=InterfaceStatusArgs())


async def run(args: InterfaceStatusArgs, out: TextIO) -> int:
    """Write the CSV to *out*; 1 when any diagnostic failed or none could run."""
    vco_host, vco_token = get_vco_credentials(args.env)
    async with VcoClient(
        vco_host, vco_token, max_requests_per_window=_MAX_REQUESTS_PER_WINDOW
    ) as client:
        enterprise_id = args.enterprise_id
        if enterprise_id is None:
            enterprise = await client.enterprise.get_enterprise.send(GetEnterprise())
            enterprise_id = enterprise.id_
            logger.info(
                "Enterprise from token: %s (ID %s)", enterprise.name, enterprise_id
            )

        items = await client.enterprise.get_enterprise_edges.send(
            GetEnterpriseEdges(enterprise_id=enterprise_id)
        )
        edges = [Edge.from_item(item) for item in items]
        logger.info("Found %d edges", len(edges))

        try:
            async with client.websocket() as ws:
                edge_statuses = await write_csv(ws, edges, out, args)
        except VcoWebSocketConnectionError as exc:
            logger.error("Could not open the VCO WebSocket: %s", exc)  # noqa: TRY400 (the cause is in the message; a traceback adds nothing)
            return 1

    logger.info(
        "%d edges: %d ok, %d failed, %d skipped; CSV written to %s",
        len(edges),
        edge_statuses["ok"],
        edge_statuses["failed"],
        edge_statuses["skipped"],
        args.output,
    )
    return 1 if edge_statuses["failed"] else 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line tool and return its exit status."""
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s | %(levelname)-8s | %(message)s",
        datefmt="%H:%M:%S",
    )
    if not args.verbose:
        for noisy in ("pyvelo", "httpx2"):
            logging.getLogger(noisy).setLevel(logging.WARNING)
    with args.output.open("w", newline="", encoding="utf-8") as out:
        return asyncio.run(run(args, out))


if __name__ == "__main__":
    raise SystemExit(main())
