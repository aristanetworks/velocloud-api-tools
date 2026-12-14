"""Command line: `python -m pyvelo.config plan DIR`, `observe DIR` and `schema KIND`."""

import argparse
import asyncio
import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

from pyvelo.client import VcoClient
from pyvelo.client.credentials import get_vco_credentials
from pyvelo.client.exceptions import VcoCredentialsError
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.config.load import Documents, load_documents
from pyvelo.config.model import json_schemas
from pyvelo.config.observe import ObserveError, observe
from pyvelo.config.ownership import Kind
from pyvelo.config.plan import holds_refusals, plan_offline, render_plan
from pyvelo.config.problems import DocumentError
from pyvelo.config.read import read_snapshot, render_observations
from pyvelo.config.snapshot import Snapshot
from pyvelo.config.validate import check


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m pyvelo.config")
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("plan", help="print the changes the files call for")
    plan.add_argument("directory", type=Path)
    observed = commands.add_parser(
        "observe", help="print what the VCO holds for the resources the files name"
    )
    observed.add_argument("directory", type=Path)
    schema = commands.add_parser("schema", help="print the JSON Schema of a kind")
    schema.add_argument("kind", choices=sorted(json_schemas()))
    return parser


def _names(documents: Documents) -> Mapping[Kind, frozenset[str]]:
    found: dict[Kind, set[str]] = {}
    for key, _ in documents.resources():
        found.setdefault(key.kind, set()).add(key.name)
    return {kind: frozenset(names) for kind, names in found.items()}


async def _observe(documents: Documents, client: VcoClientProtocol | None) -> Snapshot:
    names = _names(documents)
    enterprise = documents.target.enterprise
    if client is not None:
        return await observe(client, enterprise=enterprise, names=names, ids={})
    host, token = get_vco_credentials()
    async with VcoClient(host, token, read_only=True) as live:
        return await observe(live, enterprise=enterprise, names=names, ids={})


def main(
    argv: Sequence[str] | None = None, client: VcoClientProtocol | None = None
) -> int:
    """Run the command, reading the VCO through *client* if given; the exit status."""
    args = _parser().parse_args(argv)
    if args.command == "schema":
        schema = json_schemas()[args.kind]
        sys.stdout.write(json.dumps(schema, indent=2, sort_keys=True) + "\n")
        return 0
    try:
        documents = check(load_documents(args.directory))
    except DocumentError as error:
        sys.stderr.write(f"{error}\n")
        return 1
    if args.command == "observe":
        try:
            snapshot = asyncio.run(_observe(documents, client))
        except (ObserveError, VcoCredentialsError) as error:
            sys.stderr.write(f"{error}\n")
            return 1
        observations = read_snapshot(snapshot)
        sys.stdout.write(render_observations(observations))
        return 4 if any(o.held for o in observations.values()) else 0
    result = plan_offline(documents)
    sys.stdout.write(render_plan(result))
    return 3 if holds_refusals(result) else 0


if __name__ == "__main__":
    raise SystemExit(main())
