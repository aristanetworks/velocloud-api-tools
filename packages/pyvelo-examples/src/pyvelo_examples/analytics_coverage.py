#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.13"
# dependencies = [
#     "pyvelo[analytics,dotenv] @ git+https://github.com/aristanetworks/velocloud-api-tools.git#subdirectory=packages/pyvelo",
#     "pydantic>=2.14.1",
# ]
# ///
"""Show which analytics queries return data for an enterprise, and which fail.

Picks a connected edge, finds its links, an SD-WAN peer, its gateway and the
enterprise's NSD service, then runs every ``Analytics`` query over the last
``--hours`` and prints one row per query: the rows it returned, empty, the
error, or why it was skipped.

Standalone usage (uv installs the dependencies listed above):
    uv run analytics_coverage.py --env .credentials/lab.env --enterprise-id 123
    python3 analytics_coverage.py --env .credentials/lab.env --enterprise-id 123

Usage from the repository:
    uv run --package pyvelo-examples python -m pyvelo_examples.analytics_coverage \
        --env .credentials/lab.env --enterprise-id 123 --hours 24
"""

import argparse
import asyncio
import logging
import os
import re
import shutil
import sys
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum

_RERUN_FLAG = "PYVELO_EXAMPLES_UV_RERUN"

try:
    from pydantic import MISSING, ValidationError
    from pyvelo.analytics import Analytics, FlowGroupBy, FlowMetric
    from pyvelo.analytics.enums import EnterpriseFirewallType, FirewallType
    from pyvelo.analytics.frame import MetricFrame
    from pyvelo.client import VcoClient, get_vco_credentials
    from pyvelo.client.enums import EdgeState
    from pyvelo.client.enums.edge import GetEdgeWith, SdwanPeerType
    from pyvelo.client.enums.metrics import BasicMetricViewBy
    from pyvelo.client.exceptions import VcoError, VcoOperationError
    from pyvelo.client.schemas.edge import (
        GetEdge,
        GetEdgeGatewayAssignmentsView,
        GetEdgeSdwanPeers,
    )
    from pyvelo.client.schemas.enterprise import (
        GetEnterprise,
        GetEnterpriseEdges,
        GetEnterpriseServices,
    )
    from pyvelo.client.schemas.metrics import LinkPair
    from pyvelo.core import ApiInterval
except ModuleNotFoundError:
    _uv = shutil.which("uv")
    if __name__ != "__main__" or _uv is None or os.environ.get(_RERUN_FLAG):
        raise
    os.environ[_RERUN_FLAG] = "1"
    os.execv(_uv, [_uv, "run", "--script", __file__, *sys.argv[1:]])  # noqa: S606 (re-runs this file under uv, with the same arguments)

logger = logging.getLogger(__name__)

MIN_INTERFACE_STATS_VERSION = (6, 4, 0, 0)


class Status(StrEnum):
    """The outcome of one query: rows, no rows, an error, or not run."""

    DATA = "DATA"
    EMPTY = "EMPTY"
    ERROR = "ERROR"
    SKIP = "SKIP"


@dataclass
class QueryResult:
    """The outcome of one ``Analytics`` call, with its row count or why it failed."""

    name: str
    status: Status
    rows: int = 0
    detail: str = ""


@dataclass
class DiscoveredContext:
    """What the queries need: an edge, its version, links, peer, gateway and NSD."""

    edge_id: int = 0
    edge_name: str = ""
    edge_version: str = ""
    gateway_id: int | None = None
    peer_logical_id: uuid.UUID | None = None
    link_logical_ids: list[uuid.UUID] = field(default_factory=list)
    nsd_logical_id: uuid.UUID | None = None


@dataclass
class AnalyticsCoverageArgs:
    """The command line options, with their defaults."""

    env: str | None = None
    enterprise_id: int | None = None
    hours: int = 72
    edge_name: str | None = None
    verbose: bool = False
    dump_dir: str | None = None


def parse_args(argv: Sequence[str] | None = None) -> AnalyticsCoverageArgs:
    """Read the command line options."""
    parser = argparse.ArgumentParser(
        description="Show which analytics queries return data for an enterprise."
    )
    _ = parser.add_argument("--env", type=str, help="Path to .env file")
    _ = parser.add_argument("--enterprise-id", type=int)
    _ = parser.add_argument(
        "--hours", type=int, default=72, help="Lookback window (default: 72)"
    )
    _ = parser.add_argument(
        "--edge-name",
        type=str,
        help="Filter to edge matching this substring",
    )
    _ = parser.add_argument("--verbose", "-v", action="store_true")
    _ = parser.add_argument(
        "--dump-dir",
        type=str,
        help="Write raw VCO request/response bodies (sensitive) to this directory",
    )
    return parser.parse_args(argv, namespace=AnalyticsCoverageArgs())


def make_interval(hours: int) -> ApiInterval:
    """Make an interval from *hours* ago to now."""
    now = datetime.now(tz=UTC)
    return ApiInterval(start=now - timedelta(hours=hours))


def _parse_version(version_str: str) -> tuple[int, ...]:
    match = re.match(r"(\d+(?:\.\d+)*)", version_str)
    if not match:
        return (0,)
    return tuple(int(p) for p in match.group(1).split("."))


def classify_error(exc: Exception) -> str:
    """A short reason for a failed call, without the VCO's message."""
    if isinstance(exc, VcoOperationError):
        return "API request failed"
    if isinstance(exc, VcoError):
        return "API request failed"
    if isinstance(exc, ValidationError):
        return f"Validation: {exc.error_count()} errors in {exc.title}"
    if isinstance(exc, TypeError | AttributeError):
        return f"Code error ({type(exc).__name__})"
    return type(exc).__name__


def _log_validation_detail(name: str, exc: ValidationError) -> None:
    logger.warning(
        "%s response failed schema validation (%d errors)", name, exc.error_count()
    )


async def run_query(name: str, fn: Callable[[], Awaitable[MetricFrame]]) -> QueryResult:
    """Run *fn* as the query *name*: its row count, empty, or the error it raised."""
    try:
        frame: MetricFrame = await fn()
        if len(frame) > 0:
            return QueryResult(name, Status.DATA, rows=len(frame))
        return QueryResult(name, Status.EMPTY, rows=0)
    except Exception as exc:  # noqa: BLE001 - classify failures and continue the endpoint sweep
        logger.debug("Query %s failed (%s)", name, type(exc).__name__)
        if isinstance(exc, ValidationError):
            _log_validation_detail(name, exc)
        return QueryResult(name, Status.ERROR, detail=classify_error(exc))


async def discover_context(  # noqa: C901, PLR0912, PLR0915 (existing: split it when it next changes)
    client: VcoClient,
    enterprise_id: int,
    edge_name_filter: str | None,
    interval: ApiInterval,
) -> DiscoveredContext:
    """Choose a connected edge and find its peer, gateway, links and NSD service.

    An edge at version 6.4.0.0 or later is preferred, for the interface
    statistics. A lookup that fails is logged and its field is left unset; with
    no connected edge, ``edge_id`` stays 0.
    """
    ctx = DiscoveredContext()

    edges = await client.get_enterprise_edges(
        GetEnterpriseEdges(enterprise_id=enterprise_id)
    )
    connected = [
        e
        for e in edges
        if e.edge_state == EdgeState.CONNECTED and isinstance(e.id_, int)
    ]
    if edge_name_filter is not None:
        connected = [
            e
            for e in connected
            if isinstance(e.name, str) and edge_name_filter.lower() in e.name.lower()
        ]

    if not connected:
        logger.error("No connected edges found")
        return ctx

    # Prefer an edge running >= 6.4.0.0 for interface stats coverage
    best = connected[0]
    for candidate in connected:
        ver_str = candidate.software_version
        if ver_str and ver_str is not MISSING:
            ver = _parse_version(ver_str)
            if ver >= MIN_INTERFACE_STATS_VERSION:
                best = candidate
                break

    if not isinstance(best.id_, int):
        return ctx
    ctx.edge_id = best.id_
    ctx.edge_name = (
        best.name if isinstance(best.name, str) and best.name else f"edge-{ctx.edge_id}"
    )
    ver = best.software_version
    ctx.edge_version = ver if ver and ver is not MISSING else "unknown"
    logger.info(
        "Selected edge: %s (ID %d, version %s)",
        ctx.edge_name,
        ctx.edge_id,
        ctx.edge_version,
    )

    # Links
    try:
        edge_detail = await client.get_edge(
            GetEdge(
                id_=ctx.edge_id, enterprise_id=enterprise_id, with_=[GetEdgeWith.LINKS]
            )
        )
        if edge_detail.links and edge_detail.links is not MISSING:
            for link in edge_detail.links:
                if isinstance(link.logical_id, str):
                    try:
                        logical_id = uuid.UUID(link.logical_id)
                    except ValueError:
                        continue
                    ctx.link_logical_ids.append(logical_id)
            logger.info("Discovered %d links", len(ctx.link_logical_ids))
    except Exception as exc:  # noqa: BLE001 - continue discovery after optional data failures
        logger.warning("Link discovery failed (%s)", type(exc).__name__)

    # SD-WAN peers
    try:
        peers = await client.get_edge_sdwan_peers(
            GetEdgeSdwanPeers(
                edge_id=ctx.edge_id,
                enterprise_id=enterprise_id,
                interval=interval,
            )
        )
        for peer in peers:
            if peer.peer_type != SdwanPeerType.GATEWAY:
                ctx.peer_logical_id = peer.device_logical_id
                break
        if ctx.peer_logical_id:
            logger.info("Discovered peer: %s", ctx.peer_logical_id)
        else:
            logger.info("No non-gateway SD-WAN peers found")
    except Exception as exc:  # noqa: BLE001 - continue discovery after optional data failures
        logger.warning("Peer discovery failed (%s)", type(exc).__name__)

    # Gateway
    try:
        gw_view = await client.get_edge_gateway_assignment_view(
            GetEdgeGatewayAssignmentsView(id_=ctx.edge_id, enterprise_id=enterprise_id)
        )
        if (
            gw_view.primary
            and gw_view.primary is not MISSING
            and gw_view.primary.id_
            and gw_view.primary.id_ is not MISSING
        ):
            ctx.gateway_id = gw_view.primary.id_
            logger.info("Discovered gateway: %d", ctx.gateway_id)
    except Exception as exc:  # noqa: BLE001 - continue discovery after optional data failures
        logger.warning("Gateway discovery failed (%s)", type(exc).__name__)

    # NSD (NVS via Edge services)
    try:
        services = await client.get_enterprise_services(
            GetEnterpriseServices(enterprise_id=enterprise_id)
        )
        for svc in services:
            svc_type = getattr(svc, "type_", None)
            if svc_type == "nvsViaEdgeService":
                ctx.nsd_logical_id = svc.logical_id
                logger.info("Discovered NSD service: %s", ctx.nsd_logical_id)
                break
    except Exception as exc:  # noqa: BLE001 - continue discovery after optional data failures
        logger.warning("NSD discovery failed (%s)", type(exc).__name__)

    return ctx


async def run_all_queries(
    analytics: Analytics,
    interval: ApiInterval,
    ctx: DiscoveredContext,
) -> list[QueryResult]:
    """Call every ``Analytics`` method, skipping those the context has nothing for."""
    results: list[QueryResult] = []

    edge_id = ctx.edge_id

    # --- Edge flow metrics (all group-by variants) ---
    results.extend(
        [
            await run_query(
                f"edge_flow_metrics({gb.name})",
                lambda gb=gb: analytics.get_edge_flow_metrics(
                    edge_id,
                    interval,
                    gb,
                    limit=None if gb is FlowGroupBy.APP_LINK else 5,
                    sort=None if gb is FlowGroupBy.APP_LINK else FlowMetric.TOTAL_BYTES,
                ),
            )
            for gb in FlowGroupBy
        ]
    )

    # --- Edge flow series (all group-by variants) ---
    results.extend(
        [
            await run_query(
                f"edge_flow_series({gb.name})",
                lambda gb=gb: analytics.get_edge_flow_series(
                    edge_id,
                    interval,
                    gb,
                    sort=None if gb is FlowGroupBy.APP_LINK else FlowMetric.TOTAL_BYTES,
                ),
            )
            for gb in FlowGroupBy
        ]
    )

    # --- Enterprise flow metrics (all view-by variants) ---
    results.extend(
        [
            await run_query(
                f"enterprise_flow_metrics({vb.name})",
                lambda vb=vb: analytics.get_enterprise_flow_metrics(interval, vb),
            )
            for vb in BasicMetricViewBy
        ]
    )

    # --- Edge link metrics + series ---
    results.append(
        await run_query(
            "edge_link_metrics",
            lambda: analytics.get_edge_link_metrics(edge_id, interval),
        )
    )
    results.append(
        await run_query(
            "edge_link_series",
            lambda: analytics.get_edge_link_series(edge_id, interval),
        )
    )

    # --- Aggregate link metrics ---
    results.append(
        await run_query(
            "aggregate_link_metrics",
            lambda: analytics.get_aggregate_link_metrics(interval),
        )
    )

    # --- Edge interface metrics + series ---
    if _parse_version(ctx.edge_version) >= MIN_INTERFACE_STATS_VERSION:
        results.append(
            await run_query(
                "edge_interface_metrics",
                lambda: analytics.get_edge_interface_metrics(edge_id, interval),
            )
        )
        results.append(
            await run_query(
                "edge_interface_series",
                lambda: analytics.get_edge_interface_series(edge_id, interval),
            )
        )
    else:
        detail = f"Edge version {ctx.edge_version} < 6.4.0.0"
        results.append(
            QueryResult("edge_interface_metrics", Status.SKIP, detail=detail)
        )
        results.append(QueryResult("edge_interface_series", Status.SKIP, detail=detail))

    # --- Edge path metrics + series (needs peer + links) ---
    if ctx.peer_logical_id and len(ctx.link_logical_ids) >= 1:
        peer_id = ctx.peer_logical_id
        paths = [LinkPair(src_link_logical_id=lid) for lid in ctx.link_logical_ids[:2]]
        results.append(
            await run_query(
                "edge_path_metrics",
                lambda: analytics.get_edge_path_metrics(edge_id, interval, peer_id),
            )
        )
        results.append(
            await run_query(
                "edge_path_series",
                lambda: analytics.get_edge_path_series(
                    edge_id, interval, peer_id, paths
                ),
            )
        )
    else:
        results.append(
            QueryResult("edge_path_metrics", Status.SKIP, detail="No SD-WAN peers")
        )
        results.append(
            QueryResult("edge_path_series", Status.SKIP, detail="No SD-WAN peers")
        )

    # --- NSD tunnel metrics ---
    if ctx.nsd_logical_id:
        nsd_id = ctx.nsd_logical_id
        results.append(
            await run_query(
                "nsd_tunnel_metrics",
                lambda: analytics.get_nsd_tunnel_metrics(nsd_id, interval),
            )
        )
    else:
        results.append(
            QueryResult("nsd_tunnel_metrics", Status.SKIP, detail="No NSD service")
        )

    # --- Edge firewall metrics (all type/view combos) ---
    edge_fw_views: list[tuple[FirewallType, str]] = [
        (FirewallType.IDPS, "signatureName"),
        (FirewallType.IDPS, "threatImpactAlias"),
        (FirewallType.IDPS, "alert"),
        (FirewallType.IDPS, "threatSourceIp"),
        (FirewallType.IDPS, "threatTargetIp"),
        (FirewallType.IDPS, "threatSourceGeoCountry"),
        (FirewallType.MALICIOUS_IP, "destIp"),
        (FirewallType.MALICIOUS_IP, "action"),
        (FirewallType.MALICIOUS_IP, "ipCategory"),
        (FirewallType.MALICIOUS_IP, "sourceIp"),
        (FirewallType.MALICIOUS_IP, "threatSourceGeoCountry"),
        (FirewallType.URL_CATEGORY, "urlCategory"),
        (FirewallType.URL_CATEGORY, "action"),
        (FirewallType.URL_CATEGORY, "sourceIp"),
        (FirewallType.URL_REPUTATION, "domainName"),
        (FirewallType.URL_REPUTATION, "sourceIp"),
        (FirewallType.URL_REPUTATION, "urlRisk"),
        (FirewallType.URL_REPUTATION, "action"),
    ]
    for fw_type, view_by in edge_fw_views:
        results.append(
            await run_query(
                f"edge_fw({fw_type.name},{view_by})",
                lambda ft=fw_type, vb=view_by: analytics.get_edge_firewall_metrics(
                    edge_id,
                    interval,
                    ft,
                    view_by=vb,
                ),
            )
        )

    # --- Edge firewall series ---
    results.append(
        await run_query(
            "edge_firewall_series",
            lambda: analytics.get_edge_firewall_series(
                edge_id, interval, max_samples=10
            ),
        )
    )

    # --- Enterprise firewall metrics (all type/view combos) ---
    ent_fw_views: list[tuple[EnterpriseFirewallType, str | None]] = [
        (EnterpriseFirewallType.IDPS, "signatureName"),
        (EnterpriseFirewallType.IDPS, "threatImpactAlias"),
        (EnterpriseFirewallType.IDPS, "alert"),
        (EnterpriseFirewallType.IDPS, "threatSourceIp"),
        (EnterpriseFirewallType.IDPS, "threatTargetIp"),
        (EnterpriseFirewallType.IDPS, "threatSourceGeoCountry"),
        (EnterpriseFirewallType.IDPS, "edgeLogicalId"),
        (EnterpriseFirewallType.EDGE_COUNT, None),
        (EnterpriseFirewallType.EDGE_SUMMARY, None),
        (EnterpriseFirewallType.MALICIOUS_IP, "destIp"),
        (EnterpriseFirewallType.MALICIOUS_IP, "action"),
        (EnterpriseFirewallType.MALICIOUS_IP, "ipCategory"),
        (EnterpriseFirewallType.MALICIOUS_IP, "sourceIp"),
        (EnterpriseFirewallType.MALICIOUS_IP, "threatSourceGeoCountry"),
        (EnterpriseFirewallType.MALICIOUS_IP, "edgeLogicalId"),
        (EnterpriseFirewallType.URL_CATEGORY, "urlCategory"),
        (EnterpriseFirewallType.URL_CATEGORY, "action"),
        (EnterpriseFirewallType.URL_CATEGORY, "sourceIp"),
        (EnterpriseFirewallType.URL_CATEGORY, "edgeLogicalId"),
        (EnterpriseFirewallType.URL_REPUTATION, "domainName"),
        (EnterpriseFirewallType.URL_REPUTATION, "sourceIp"),
        (EnterpriseFirewallType.URL_REPUTATION, "urlRisk"),
        (EnterpriseFirewallType.URL_REPUTATION, "action"),
        (EnterpriseFirewallType.URL_REPUTATION, "edgeLogicalId"),
    ]
    for ent_type, view_by in ent_fw_views:
        label = f"{ent_type.name}" + (f",{view_by}" if view_by else "")
        results.append(
            await run_query(
                f"ent_fw({label})",
                lambda et=ent_type, vb=view_by: (
                    analytics.get_enterprise_firewall_metrics(
                        interval,
                        et,
                        vb,
                    )
                ),
            )
        )

    # --- Edge health metrics + series ---
    results.append(
        await run_query(
            "edge_health_metrics",
            lambda: analytics.get_edge_health_metrics(edge_id, interval),
        )
    )
    results.append(
        await run_query(
            "edge_health_series",
            lambda: analytics.get_edge_health_series(edge_id, interval),
        )
    )

    # --- Gateway health metrics + series ---
    if ctx.gateway_id:
        gw_id = ctx.gateway_id
        results.append(
            await run_query(
                "gateway_health_metrics",
                lambda: analytics.get_gateway_health_metrics(gw_id, interval),
            )
        )
        results.append(
            await run_query(
                "gateway_health_series",
                lambda: analytics.get_gateway_health_series(gw_id, interval),
            )
        )
    else:
        results.append(
            QueryResult("gateway_health_metrics", Status.SKIP, detail="No gateway")
        )
        results.append(
            QueryResult("gateway_health_series", Status.SKIP, detail="No gateway")
        )

    # --- QoE series ---
    results.append(
        await run_query(
            "edge_qoe_series",
            lambda: analytics.get_edge_qoe_series(edge_id, interval),
        )
    )

    # --- NNI metrics + series ---
    results.append(
        await run_query(
            "nni_metrics",
            lambda: analytics.get_nni_metrics(interval),
        )
    )
    results.append(
        await run_query(
            "nni_series",
            lambda: analytics.get_nni_series(interval),
        )
    )

    return results


def print_results(
    results: list[QueryResult], enterprise_id: int, hours: int, ctx: DiscoveredContext
) -> None:
    """Print a numbered table of *results* and a count of each status."""
    header = (
        f"Analytics coverage — enterprise {enterprise_id}, {hours}h, "
        f"edge {ctx.edge_name} ({ctx.edge_id}, {ctx.edge_version})"
    )
    sep = "=" * max(len(header), 78)

    print(f"\n{header}")
    print(sep)
    print(f"{'#':>3}  {'Query':<48} {'Status':<6} {'Rows':>5}  Detail")

    for i, r in enumerate(results, 1):
        rows_str = str(r.rows) if r.status in (Status.DATA, Status.EMPTY) else "-"
        print(f"{i:>3}  {r.name:<48} {r.status:<6} {rows_str:>5}  {r.detail}")

    print(sep)
    counts = {s: sum(1 for r in results if r.status == s) for s in Status}
    summary = ", ".join(f"{counts[s]} {s}" for s in Status if counts[s])
    print(f"Summary: {summary}")


async def main() -> None:
    """Run every query and exit 1 when any of them raised an error.

    The enterprise is read from the token when ``--enterprise-id`` is not given.
    """
    args = parse_args()
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s | %(levelname)-8s | %(message)s",
        datefmt="%H:%M:%S",
    )

    vco_host, vco_token = get_vco_credentials(args.env)
    interval = make_interval(args.hours)

    async with VcoClient(vco_host, vco_token) as client:
        if args.dump_dir:
            client.enable_dump(args.dump_dir)
            logger.warning(
                "Writing raw VCO request/response bodies to %s; "
                "protect or delete these files after use",
                args.dump_dir,
            )

        enterprise_id = args.enterprise_id
        if enterprise_id is None:
            ent = await client.get_enterprise(GetEnterprise())
            enterprise_id = ent.id_
            logger.info(
                "Auto-discovered enterprise: %s (ID %d)", ent.name, enterprise_id
            )

        ctx = await discover_context(client, enterprise_id, args.edge_name, interval)
        if not ctx.edge_id:
            print("FATAL: No connected edge found, so no query can run")
            sys.exit(1)

        analytics = Analytics(client, enterprise_id=enterprise_id)
        results = await run_all_queries(analytics, interval, ctx)

    print_results(results, enterprise_id, args.hours, ctx)

    if any(r.status == Status.ERROR for r in results):
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())
