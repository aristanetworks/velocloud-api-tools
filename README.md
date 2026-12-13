<div align="center">

# pyvelo

**A typed, async Python toolkit for the VeloCloud Orchestrator (VCO) API**

[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![uv](https://img.shields.io/badge/built%20with-uv-DE5FE9)](https://docs.astral.sh/uv/)

</div>

| Package | What it does |
|---|---|
| [**`pyvelo`**](packages/pyvelo/) | Async JSON-RPC client with Pydantic models for every request, response, and configuration module. It handles pagination, rate limiting, and retries. Monitoring data, events and inventory come back as Polars frames (`pyvelo.frames`). `pyvelo.config` is a load → patch → diff → save pipeline for edge and profile configuration, with addressed, strict patches and validators. |
| [**`pyvelo-examples`**](packages/pyvelo-examples/) | Read-only scripts for BGP neighbors, ARP and interface diagnostics, and analytics; each runs on its own with `uv run`. |

## Install

Add `pyvelo` to your project as a Git dependency:

```toml
[project]
dependencies = ["pyvelo[frames,dotenv]"]

[tool.uv.sources]
pyvelo = { git = "https://github.com/aristanetworks/velocloud-api-tools.git", subdirectory = "packages/pyvelo" }
```

## pyvelo: talk to the API

**Find edges that aren't connected**

```python
import asyncio

from pyvelo.client import VcoClient, get_vco_credentials
from pyvelo.client.enums import EdgeState
from pyvelo.client.schemas.enterprise import GetEnterpriseEdges


async def main() -> None:
    host, token = get_vco_credentials()
    async with VcoClient(host, token) as client:
        edges = await client.get_enterprise_edges(GetEnterpriseEdges(enterprise_id=1))
        for edge in edges:
            if edge.edge_state != EdgeState.CONNECTED:
                print(f"{edge.name}: {edge.edge_state}")


asyncio.run(main())
```

**Top applications on an edge over the last 24 hours** (requires `pyvelo[frames]`)

```python
import asyncio
from datetime import UTC, datetime, timedelta

from pyvelo.frames import FrameReader, FlowGroupBy, FlowMetric
from pyvelo.client import VcoClient, get_vco_credentials
from pyvelo.core import ApiInterval


async def main() -> None:
    host, token = get_vco_credentials()
    async with VcoClient(host, token) as client:
        reader = FrameReader(client, enterprise_id=1)
        frame = await reader.get_edge_flow_metrics(
            42,
            ApiInterval(start=datetime.now(UTC) - timedelta(hours=24)),
            FlowGroupBy.APP,
            limit=5,
            sort=FlowMetric.TOTAL_BYTES,
        )
        print(frame.to_dataframe())  # a polars.DataFrame


asyncio.run(main())
```

## pyvelo.config: change configuration safely

This example loads an edge by name, adds a firewall rule at the top of a segment's outbound rules, shows the planned writes, and saves them:

```python
import asyncio

from pyvelo.client import VcoClient, get_vco_credentials
from pyvelo.config import build_default_pipeline


async def main() -> None:
    host, token = get_vco_credentials()
    async with VcoClient(host, token) as client:
        pipeline = build_default_pipeline(client)
        state = await pipeline.load("branch-nyc", enterprise_id=1)
        state = await pipeline.apply(
            state,
            {
                "segments": {
                    "Global Segment": {
                        "outbound": {
                            "block-ssh": {
                                "_op": "add",
                                "_position": "first",
                                "action": {"allow_or_deny": "deny"},
                                "match": {
                                    "proto": 6,
                                    "dport_low": 22,
                                    "dport_high": 22,
                                },
                            }
                        }
                    }
                }
            },
            at="firewall",
        )
        planned = await pipeline.plan(state)  # reads as save does, sends nothing
        print(planned.plan.rounds)
        result = await pipeline.save(state, expect=planned)
        print(result.ok, dict(result.lost))


asyncio.run(main())
```

A document names only what it changes, and names list items by their key. `pipeline.edit(state)` gives a draft of typed models to edit instead. A document the engine refuses raises `PlanRefused` at `apply`; a save whose plan changed since `expect` raises `PlanChanged` and sends nothing. A hub is added to or removed from a profile segment's VPN lists by a device settings document; the plan holds the hub role calls it needs, and the save sends them in the order the VCO needs.

The [pyvelo README](packages/pyvelo/README.md) describes documents, drafts, plans, saves and secrets, and the [configuration guide](packages/pyvelo/CONFIGURATION.md) gives a short tour.

## Development

```bash
uv sync --all-packages
scripts/check.sh              # everything CI runs: lint, types, test, slow
scripts/check.sh test         # or pick steps: lint | types | test | slow
scripts/check.sh fix          # ruff check --fix + ruff format
```

Tests don't need a live VCO. CI (`.github/workflows/ci.yml`) runs the same script on every pull request.

Pytest uses two workers by default and lists the 15 slowest tests. Pass `-n logical` for one worker per logical CPU or `-n0` to run in one process, which can be faster for a single file and lets you step through a test in a debugger. A selection that includes live tests runs in one process even when you request workers with `-n`.

A separate live suite runs against a real Orchestrator. The default selection excludes it. Run `pytest -m integration` for the full live suite or `pytest packages/pyvelo/tests/integration -m integration` to select it by path. It reads the Orchestrator that `VCO_HOST` and `VCO_TOKEN` name (and the enterprise `VCO_ENTERPRISE_ID` names, when the token is not an enterprise's own). Its tests that write are marked `live_write`, and they are skipped unless `PYVELO_IT_WRITE_HOST` and `PYVELO_IT_WRITE_ENTERPRISE_ID` name the Orchestrator and the enterprise the client is connected to (the enterprise of the token, or `VCO_ENTERPRISE_ID`); if the two are set and do not match, the tests fail and nothing is written. The client the suite connects refuses every portal call that is not a read, except the module updates and inserts of a `restoring` block and its deletes, and the twelve role calls of one hub: the Edge or hub cluster whose logical ID `PYVELO_IT_HUB` names, on a marked profile's device settings module that a `restoring` block is open on (the two hub cases skip when `PYVELO_IT_HUB` is unset). Two things the refusal does not cover: a second client a test builds itself, and the websocket calls of a client (remote diagnostics). Within that enterprise the tests write only to edges and profiles whose description on the Orchestrator holds one of these words: `pyvelo-it-target` (the suite may edit the modules of the edge or profile), `pyvelo-it-with-edges` (on a profile, beside `pyvelo-it-target`: it may be edited though edges are assigned to it) and `pyvelo-it-replace-modules` (on an edge, beside `pyvelo-it-target`: the suite may also delete and insert whole modules of the edge, its firewall and its QoS module and no other). A word counts only as a whole token: `pyvelo-it-target_old` and `pyvelo-it-target/prod` are not marks. `pytest -m "integration and not live_write"` runs the read-only tests alone. `packages/pyvelo/tests/support/live_support.py` says how to set a lab up for it.

Licensed under [Apache-2.0](LICENSE).
