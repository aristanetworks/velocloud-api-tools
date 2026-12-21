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

## Opt in to reviewed publication

Use `python -m pyvelo.config.publication` for version 2 YAML workspaces.
The existing `python -m pyvelo.config` commands keep their current behavior.
Publication supports address group creation and edits and supported profile
firewall changes. Review the workspace files alongside the proposed bindings,
operation order and consumer counts. A successful run verifies stored
configuration. It makes no claim about delivery to devices.

Supply credentials through the environment or `--env-file` with the
`dotenv` extra. Keep the contract and ledger private and outside the
workspace. All writers for the same installation must share the same
SQLite ledger and use one stable connection key per Orchestrator.

```sh
python -m pyvelo.config.publication plan ./workspace --contract "$CONTRACT" --ledger "$LEDGER"
python -m pyvelo.config.publication apply ./workspace --contract "$CONTRACT" --ledger "$LEDGER" \
    --approve "$REVIEW_DIGEST" --expires "$EXPIRATION"
python -m pyvelo.config.publication resume ./workspace --contract "$CONTRACT" --ledger "$LEDGER" \
    --run "$RUN_ID"
```

Use the first line of the plan as the digest and an ISO 8601 expiration
with a UTC offset. The local operator approves the exact proposed effects,
including acquisitions of existing resources for field management. Apply
rebuilds the review and refuses stale or expired approvals. Each run reports
its UUID. Resume can also find an unresolved attempt if you omit `--run`.
It checks the result without sending another write. After reviewing the
remaining work, use `apply --from-run "$RUN_ID"` with the new approval.
Keep the original workspace revision available until recovery completes.

A trusted operator supplies a JSON contract matching
`pyvelo.config.publication.Settings.model_json_schema()`. Set `tenant`
to the target's `connection_key`, numeric `enterprise_id` and UUID
`logical_id`. Set `permissions` to `read` or `writer` and `policy` to
the policy revision. Supply verified `capabilities` for the exact release,
including the visible populations and authorized publication variants.
When required, supply `group_limits` as records with `edge_id`, the edge's
`logical_id` UUID and `limit`. Do not infer capabilities from a successful read.

An edit to an existing address group replaces membership without a version
guard. An outside change after the last read could be lost. Coordinate
exclusive access for the tenant and include the verified `exclusive_window`
in the contract. Supply its approval reference as a `proof` UUID and
`starts_at` and `expires_at` as integer UTC seconds since the Unix epoch.
The grant must expire within that window. The ledger only coordinates
writers that share it. Keep outside writers paused through verification
and any recovery, including when an answer is lost.

Python callers can open the same ledger with
`pyvelo.config.compiler.ledger.open_ledger(path, workspace=intent.target.key)`
and use `async with pyvelo.config.publication.connect(intent, ledger, settings)`
to call `plan()`, `execute(review, grant)` and `resume(run)`. Load the
workspace with `pyvelo.config.publication.load_intent(directory)`.
For ambiguous results, the trusted caller can supply authenticated
`RecoveryEvidence` to `connect` and the corresponding approval to `resume`.
An uncertain create needs a verified identity to bind. Confirming absence
requires an independent terminal rejection or cancellation for the exact
attempt and sending timestamp. A timeout and a negative read alone leave
the attempt fenced. Keep the ledger intact while investigating.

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
