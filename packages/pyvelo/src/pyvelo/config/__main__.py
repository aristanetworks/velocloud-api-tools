"""Command line: `python -m pyvelo.config plan DIR` and `schema KIND`."""

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from pyvelo.config.load import load_documents
from pyvelo.config.model import json_schemas
from pyvelo.config.plan import holds_refusals, plan_offline, render_plan
from pyvelo.config.problems import DocumentError
from pyvelo.config.validate import check


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m pyvelo.config")
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("plan", help="print the changes the files call for")
    plan.add_argument("directory", type=Path)
    schema = commands.add_parser("schema", help="print the JSON Schema of a kind")
    schema.add_argument("kind", choices=sorted(json_schemas()))
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command; the exit status."""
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
    result = plan_offline(documents)
    sys.stdout.write(render_plan(result))
    return 3 if holds_refusals(result) else 0


if __name__ == "__main__":
    raise SystemExit(main())
