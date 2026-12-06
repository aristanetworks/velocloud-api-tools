# pyvelo-examples

Six read-only examples for the `pyvelo` SDK. They query enterprise analytics,
inventory, configuration, and diagnostic data from a VeloCloud Orchestrator
(VCO). They do not write configuration to the VCO.

Each example is a single Python file that runs on its own: download it and run
it with [uv](https://docs.astral.sh/uv/), with no project or virtual
environment to set up. Each also runs as a module from a clone of this
repository.

## Examples

| Script | What it does |
|---|---|
| `analytics_coverage.py` | Show which analytics queries return data for an enterprise, which come back empty, and which fail. Run it before building a report on VCO analytics. |
| `analytics_overview.py` | Print flow, health, link, and firewall analytics for connected edges as tables. |
| `analytics_report.py` | Write a self-contained HTML report with analytics charts. |
| `get_bgp_neighbors.py` | Print each edge’s effective IPv4 and IPv6 BGP neighbors as a table, CSV, or JSON. |
| `interface_status_csv.py` | Write each edge's interfaces, addressing (DHCP or static), IP and netmask to a CSV, from the INTERFACE_STATUS diagnostic. |
| `run_arp_dump.py` | Run the ARP diagnostic on connected edges and print each edge's ARP table. |

Every script takes `--help`. Most read the enterprise from the API token when
`--enterprise-id` is left out; `get_bgp_neighbors.py` requires it.

## Credentials

The scripts read `VCO_HOST` and `VCO_TOKEN` from the environment, or from a
`.env` file passed with `--env`:

```bash
cat > lab.env <<'EOF'
VCO_HOST=vco.example.com
VCO_TOKEN=replace-with-your-token
EOF
```

Variables already set in the environment take precedence over the file. Keep
the file out of version control; in a clone of this repository,
`.credentials/` is ignored by Git.

## Run a script on its own

Download a script and run it with uv:

```bash
curl -O https://raw.githubusercontent.com/aristanetworks/velocloud-api-tools/main/packages/pyvelo-examples/src/pyvelo_examples/interface_status_csv.py
uv run interface_status_csv.py --env lab.env --output interfaces.csv
```

The header at the top of each script lists the Python version and packages it
needs ([PEP 723](https://peps.python.org/pep-0723/) inline script metadata).
On first run uv installs them into a cached environment and fetches Python 3.13
if needed. Most scripts install `pyvelo` from this repository's `main` branch.
`get_bgp_neighbors.py` requires the `core` SDK for effective configuration.
Its header pins a compatible revision for standalone runs. If you run the
script with Python or use the installed examples package, install `pyvelo`
from the revision in that header or a compatible `core` revision.

Each script is executable, so `./interface_status_csv.py --env lab.env` works
too. Run with `python3`, a script re-runs itself under uv when `pyvelo` is not
installed. Without uv, install the packages the script's header lists, then run
it with Python 3.13 or later:

```bash
pip install "pyvelo[dotenv] @ git+https://github.com/aristanetworks/velocloud-api-tools.git#subdirectory=packages/pyvelo"
python3 interface_status_csv.py --env lab.env
```

The analytics scripts need `pyvelo[analytics,dotenv]`, and some need `polars`,
`matplotlib`, `pydantic` or `rich` as well; the header of each lists them.

## Run from the repository

From the repository root, install the examples and their `pyvelo` dependency,
then run a script as a module:

```bash
uv sync --package pyvelo-examples
uv run --package pyvelo-examples python -m pyvelo_examples.analytics_coverage \
  --env .credentials/lab.env --hours 24
uv run --package pyvelo-examples python -m pyvelo_examples.get_bgp_neighbors \
  --env .credentials/lab.env --enterprise-id 123 --format csv
```

The enterprise ID `123` is illustrative; use an ID from your own VCO.

## Handling VCO data

Reports, terminal output, CSV files, and optional exchange dumps contain live
topology, configuration, or analytics data. Treat them as sensitive and do not
commit or share them publicly. In this repository, Git ignores the default
`analytics_report.html` report path and the `vco_dump/` directory. The
`analytics_coverage.py --dump-dir` option is opt-in and writes raw request and
response bodies to the selected directory. If you use a different path, keep
those files out of version control.
