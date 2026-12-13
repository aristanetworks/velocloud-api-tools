<div align="center">

# pyvelo

**A typed, async Python toolkit for the VeloCloud Orchestrator (VCO) API**

[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![uv](https://img.shields.io/badge/built%20with-uv-DE5FE9)](https://docs.astral.sh/uv/)

</div>

| Package | What it does |
|---|---|
| [**`pyvelo`**](packages/pyvelo/) | Async JSON-RPC client with Pydantic models for every request and response; configuration module data comes back as raw JSON. It handles pagination, rate limiting, and retries. Monitoring data, events and inventory come back as Polars frames (`pyvelo.frames`). |
| [**`pyvelo-examples`**](packages/pyvelo-examples/) | Read-only scripts for ARP and interface diagnostics, and analytics; each runs on its own with `uv run`. |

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

## Development

```bash
uv sync --all-packages
scripts/check.sh              # everything CI runs: lint, types, test, slow
scripts/check.sh test         # or pick steps: lint | types | test | slow
scripts/check.sh fix          # ruff check --fix + ruff format
```

Tests don't need a live VCO. CI (`.github/workflows/ci.yml`) runs the same script on every pull request.

Pytest uses two workers by default and lists the 15 slowest tests. Pass `-n logical` for one worker per logical CPU or `-n0` to run in one process, which can be faster for a single file and lets you step through a test in a debugger. A selection that includes live tests runs in one process even when you request workers with `-n`.

A separate live suite runs against a real Orchestrator. The default selection excludes it. Run `pytest -m integration` for the full live suite or `pytest packages/pyvelo/tests/integration -m integration` to select it by path. It reads the Orchestrator that `VCO_HOST` and `VCO_TOKEN` name (and the enterprise `VCO_ENTERPRISE_ID` names, when the token is not an enterprise's own). Its tests only read.

Licensed under [Apache-2.0](LICENSE).
