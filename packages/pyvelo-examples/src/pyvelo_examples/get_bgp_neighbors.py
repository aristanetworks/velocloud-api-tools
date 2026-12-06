#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.13"
# dependencies = [
#     "pyvelo[dotenv] @ git+https://github.com/aristanetworks/velocloud-api-tools.git@75d3ab4d916355e29f687b33acc96808e199df7f#subdirectory=packages/pyvelo",
#     "pydantic>=2.14.1",
#     "rich>=13.7",
# ]
# ///
r"""Get all BGP neighbors configured across edges in an enterprise.

Standalone usage (uv installs the dependencies listed above):
    uv run get_bgp_neighbors.py --enterprise-id 123
    python3 get_bgp_neighbors.py --enterprise-id 123

Usage from the repository:
    uv run --package pyvelo-examples python -m pyvelo_examples.get_bgp_neighbors \
        --enterprise-id 123
    uv run --package pyvelo-examples python -m pyvelo_examples.get_bgp_neighbors \
        --enterprise-id 123 --format csv
    uv run --package pyvelo-examples python -m pyvelo_examples.get_bgp_neighbors \
        --enterprise-id 123 --segment "Global Segment"
"""

import argparse
import asyncio
import csv
import io
import json
import logging
import os
import shutil
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal, cast

if TYPE_CHECKING:
    from pyvelo.engine.json import Json

_RERUN_FLAG = "PYVELO_EXAMPLES_UV_RERUN"

try:
    from pydantic import MISSING
    from pyvelo.client import VcoClient, get_vco_credentials
    from pyvelo.client.models.configuration import DeviceSettingsData
    from pyvelo.client.schemas.configuration import DeviceSettingsConfigurationModule
    from pyvelo.client.schemas.edge import GetEdgeConfigurationStack
    from pyvelo.client.schemas.enterprise import (
        GetEnterpriseEdges,
        GetEnterpriseEdgesItem,
    )
    from pyvelo.engine.effective import effective
    from pyvelo.engine.schema import schema_of
    from pyvelo.engine.views import view
    from rich.console import Console
    from rich.table import Table
    from rich.text import Text
except ModuleNotFoundError:
    _uv = shutil.which("uv")
    if __name__ != "__main__" or _uv is None or os.environ.get(_RERUN_FLAG):
        raise
    os.environ[_RERUN_FLAG] = "1"
    os.execv(_uv, [_uv, "run", "--script", __file__, *sys.argv[1:]])  # noqa: S606 (re-runs this file under uv, with the same arguments)

logger = logging.getLogger(__name__)


@dataclass
class BgpNeighborRow:
    """One BGP neighbor of an edge segment, as the outputs print it."""

    edge_name: str
    edge_id: int
    segment_name: str
    neighbor_ip: str
    neighbor_as: int
    local_ip: str
    bfd: bool
    uplink: bool
    max_hop: int


@dataclass
class BgpNeighborArgs(argparse.Namespace):
    """The command line options, with their defaults."""

    enterprise_id: int = field(init=False)
    env: str | None = None
    segment: str | None = None
    format: Literal["table", "csv", "json"] = "table"
    concurrency: int = 3
    verbose: bool = False


def parse_args(argv: Sequence[str] | None = None) -> BgpNeighborArgs:
    """Read the command line options."""
    parser = argparse.ArgumentParser(
        description="Get all BGP neighbors configured across edges in an enterprise."
    )
    _ = parser.add_argument("--env", type=str, default=None, help="Path to .env file")
    _ = parser.add_argument(
        "--enterprise-id", type=int, required=True, help="Enterprise ID to query"
    )
    _ = parser.add_argument(
        "--segment", type=str, default=None, help="Filter to a specific segment name"
    )
    _ = parser.add_argument(
        "--format",
        choices=["table", "csv", "json"],
        default="table",
        help="Output format (default: table)",
    )
    _ = parser.add_argument(
        "--concurrency",
        type=int,
        default=3,
        help="Max concurrent API requests (default: 3)",
    )
    _ = parser.add_argument(
        "--verbose", "-v", action="store_true", help="Debug logging"
    )
    return parser.parse_args(argv, namespace=BgpNeighborArgs())


def _integer_or_default(value: str, default: int = 0) -> int:
    try:
        return int(value)
    except ValueError:
        return default


async def collect_bgp_neighbors(  # noqa: PLR0913 (keep the existing arguments and add an optional hardware model)
    client: VcoClient,
    edge_id: int,
    edge_name: str,
    enterprise_id: int,
    segment_filter: str | None,
    *,
    model: str | None = None,
) -> list[BgpNeighborRow]:
    """Extract effective IPv4 and IPv6 BGP neighbors from an edge."""
    rows: list[BgpNeighborRow] = []
    try:
        stack = await client.get_edge_configuration_stack(
            GetEdgeConfigurationStack(edge_id=edge_id, enterprise_id=enterprise_id)  # type: ignore[arg-type]
        )
        edge_config, profile = stack
        profile_modules = [] if profile.modules is MISSING else profile.modules
        profile_settings = next(
            (
                m
                for m in profile_modules
                if isinstance(m, DeviceSettingsConfigurationModule)
            ),
            None,
        )
        projected = effective(
            schema_of(DeviceSettingsData),
            cast("Json", edge_config.device_settings.raw_data),
            None
            if profile_settings is None
            else cast("Json", profile_settings.raw_data),
            model,
        )
        data = view(DeviceSettingsData, projected.value)

        for seg in data.segments:
            if segment_filter and seg.segment.name != segment_filter:
                continue

            bgp = seg.bgp
            if bgp is MISSING or not bgp.enabled:
                continue

            rows.extend(
                BgpNeighborRow(
                    edge_name=edge_name,
                    edge_id=edge_id,
                    segment_name=seg.segment.name,
                    neighbor_ip=n.neighbor_ip,
                    neighbor_as=_integer_or_default(n.neighbor_as),
                    local_ip="" if n.local_ip is MISSING else n.local_ip,
                    bfd=n.enable_bfd,
                    uplink=n.uplink,
                    max_hop=_integer_or_default(n.max_hop, 1),
                )
                for neighbors in (bgp.neighbors, bgp.v6_detail.neighbors)
                for n in neighbors
            )
    except Exception as e:  # noqa: BLE001 - continue collecting neighbors from other edges
        logger.warning(
            "Failed to get BGP config for edge %s (%s)", edge_name, type(e).__name__
        )
    return rows


def output_table(rows: list[BgpNeighborRow], enterprise_id: int, vco_host: str) -> None:
    """Render BGP neighbors as a rich table."""
    console = Console()
    table = Table(
        title=Text(f"BGP Neighbors — Enterprise {enterprise_id} ({vco_host})")
    )
    _ = table.add_column("Edge Name", style="cyan")
    _ = table.add_column("Edge ID", justify="right")
    _ = table.add_column("Segment")
    _ = table.add_column("Neighbor IP", style="green")
    _ = table.add_column("AS", justify="right")
    _ = table.add_column("Local IP")
    _ = table.add_column("BFD", justify="center")
    _ = table.add_column("Uplink", justify="center")
    _ = table.add_column("Max Hop", justify="right")

    for r in rows:
        table.add_row(
            Text(r.edge_name),
            str(r.edge_id),
            Text(r.segment_name),
            Text(r.neighbor_ip),
            str(r.neighbor_as),
            Text(r.local_ip),
            "Yes" if r.bfd else "No",
            "Yes" if r.uplink else "No",
            str(r.max_hop),
        )

    console.print(table)

    edge_count = len({r.edge_id for r in rows})
    segment_count = len({r.segment_name for r in rows})
    console.print(
        f"\nTotal: {len(rows)} BGP neighbors across {edge_count} edges "
        f"({segment_count} segments)"
    )


def output_csv(rows: list[BgpNeighborRow]) -> None:
    """Write BGP neighbors as CSV to stdout."""

    def safe_text(value: str) -> str:
        """Prevent spreadsheet software from evaluating VCO text as a formula."""
        if value.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")):
            return f"'{value}"
        return value

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "edge_name",
            "edge_id",
            "segment",
            "neighbor_ip",
            "neighbor_as",
            "local_ip",
            "bfd",
            "uplink",
            "max_hop",
        ]
    )
    for r in rows:
        writer.writerow(
            [
                safe_text(r.edge_name),
                r.edge_id,
                safe_text(r.segment_name),
                safe_text(r.neighbor_ip),
                r.neighbor_as,
                safe_text(r.local_ip),
                r.bfd,
                r.uplink,
                r.max_hop,
            ]
        )
    _ = sys.stdout.write(buf.getvalue())


def output_json(rows: list[BgpNeighborRow]) -> None:
    """Write BGP neighbors as JSON to stdout."""
    data = [
        {
            "edge_name": r.edge_name,
            "edge_id": r.edge_id,
            "segment": r.segment_name,
            "neighbor_ip": r.neighbor_ip,
            "neighbor_as": r.neighbor_as,
            "local_ip": r.local_ip,
            "bfd": r.bfd,
            "uplink": r.uplink,
            "max_hop": r.max_hop,
        }
        for r in rows
    ]
    json.dump(data, sys.stdout, indent=2)
    _ = sys.stdout.write("\n")


async def main() -> None:
    """Print the BGP neighbors of every edge in the enterprise, in the chosen format.

    The edges are read at most ``--concurrency`` at a time.
    """
    args = parse_args()
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s | %(levelname)-8s | %(message)s",
        datefmt="%H:%M:%S",
    )

    vco_host, vco_token = get_vco_credentials(args.env)

    async with VcoClient(vco_host, vco_token) as client:
        logger.info("Fetching edges for enterprise %s...", args.enterprise_id)
        request = GetEnterpriseEdges(enterprise_id=args.enterprise_id)
        edges = await client.get_enterprise_edges(request)
        logger.info("Found %d edges", len(edges))

        semaphore = asyncio.Semaphore(args.concurrency)
        all_rows: list[BgpNeighborRow] = []

        async def process_edge(edge: GetEnterpriseEdgesItem) -> list[BgpNeighborRow]:
            async with semaphore:
                idx = edges.index(edge) + 1
                edge_id = edge.id_
                if not isinstance(edge_id, int):
                    logger.warning("Skipping Edge with missing or invalid ID")
                    return []
                edge_name = edge.name
                if not isinstance(edge_name, str) or not edge_name:
                    edge_name = f"edge-{edge_id}"
                logger.debug("Processing edge %d/%d: %s...", idx, len(edges), edge_name)
                model = edge.model_number
                return await collect_bgp_neighbors(
                    client,
                    edge_id,
                    edge_name,
                    args.enterprise_id,
                    args.segment,
                    model=model if isinstance(model, str) else None,
                )

        tasks = [process_edge(edge) for edge in edges]
        results = await asyncio.gather(*tasks)
        for result in results:
            all_rows.extend(result)

    if not all_rows:
        logger.info("No BGP neighbors found")
        return

    if args.format == "table":
        output_table(all_rows, args.enterprise_id, vco_host)
    elif args.format == "csv":
        output_csv(all_rows)
    elif args.format == "json":
        output_json(all_rows)


if __name__ == "__main__":
    asyncio.run(main())
