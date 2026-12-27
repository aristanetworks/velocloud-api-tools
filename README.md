<div align="center">

# pyvelo

**A typed, async Python toolkit for the VeloCloud Orchestrator (VCO) API**

[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![uv](https://img.shields.io/badge/built%20with-uv-DE5FE9)](https://docs.astral.sh/uv/)

</div>

| Package | What it does |
|---|---|
| [**`pyvelo`**](packages/pyvelo/) | Async JSON-RPC client with Pydantic models for every request and for the responses. The contents of a configuration and a few nested fields stay the JSON the VCO sent. It handles pagination, rate limiting, and retries. Monitoring data, events and inventory come back as Polars frames (`pyvelo.frames`). `pyvelo.manage` keeps the configuration of edges and profiles in files: it compares them with an Orchestrator, plans the changes and applies them. |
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


async def main() -> None:
    host, token = get_vco_credentials()
    async with VcoClient(host, token) as client:
        async for edge in client.enterprise.get_enterprise_edges(enterprise_id=1):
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

pytest runs the tests in parallel, one worker per vCPU, and lists the 15 slowest. Pass `-n0` to run them in one process, which is quicker for a single file and needed to step through a test in a debugger (`--pdb` does this by itself). The live suite always runs in one process.

A separate live suite reads a real Orchestrator and is deselected by default (`-m integration`). It reads the Orchestrator that `VCO_HOST` and `VCO_TOKEN` name, and the frames tests need `VCO_ENTERPRISE_ID` as well. Its client is read-only (`VcoClient(..., read_only=True)`), so a call that would write is refused before it is sent.

Licensed under [Apache-2.0](LICENSE).
