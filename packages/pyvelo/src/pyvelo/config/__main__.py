"""Inspect and manage configuration workspaces."""

import argparse
import asyncio
import json
import sqlite3
import sys
from collections.abc import Awaitable, Callable, Mapping, Sequence
from pathlib import Path
from typing import Final, NamedTuple

from pyvelo.client import VcoClient
from pyvelo.client.credentials import get_vco_credentials
from pyvelo.client.exceptions import VcoCredentialsError
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.config.adopt import adopt
from pyvelo.config.compiler.baseline import Baseline
from pyvelo.config.compiler.ledger import Busy, open_ledger
from pyvelo.config.compiler.observe import ClientReader
from pyvelo.config.compiler.preview import (
    Preview,
    load_preview,
    preview,
    render_preview,
)
from pyvelo.config.compliance import observed_compliance, render_compliance
from pyvelo.config.drift_report import drift_lines
from pyvelo.config.flatten import render_path
from pyvelo.config.load import Documents, load_documents
from pyvelo.config.model import json_schemas
from pyvelo.config.observe import ObserveError, observe
from pyvelo.config.plan import holds_refusals, plan_offline, render_plan
from pyvelo.config.plan_run import Planned, plan_unwritten
from pyvelo.config.problems import DocumentError
from pyvelo.config.publication import Settings, inspection_client
from pyvelo.config.read import read_snapshot, render_observations
from pyvelo.config.run import apply, roll_back
from pyvelo.config.run_report import RunReport, render_report
from pyvelo.config.selection import (
    EVERYTHING,
    Selection,
    SelectionRefused,
    parse_selection,
)
from pyvelo.config.snapshot import Snapshot
from pyvelo.config.state_folder import FolderStore
from pyvelo.config.validate import check
from pyvelo.config.yaml_write import WriteRefused

_REFUSED: Final = 3
_HELD: Final = 4
_NOT_DONE: Final = 5


def _selecting(verb: argparse.ArgumentParser) -> None:
    verb.add_argument("directory", type=Path)
    verb.add_argument("what", nargs="*")
    verb.add_argument(EVERYTHING, dest="all", action="store_true")
    verb.add_argument("--state", type=Path, required=True)


class _Named(NamedTuple):
    """The resources and fields a command line names, or whether it says `--all`."""

    words: Sequence[str]
    everything: bool


def _named(args: argparse.Namespace) -> _Named:
    words: list[str] = args.what
    everything: bool = args.all
    return _Named(words, everything=everything)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m pyvelo.config")
    commands = parser.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser(
        "preview",
        help="inspect a version 2 workspace without writing",
        allow_abbrev=False,
    )
    inspect.add_argument("directory", type=Path)
    inspect.add_argument("--manifest", required=True, type=Path)
    inspect.add_argument(
        "--contract", type=Path, help="trusted tenant and visibility evidence"
    )
    inspect.add_argument(
        "--ledger", type=Path, help="existing ledger to read without initialization"
    )
    plan = commands.add_parser("plan", help="print the changes the files call for")
    plan.add_argument("directory", type=Path)
    observed = commands.add_parser(
        "observe", help="print what the VCO holds for the resources the files name"
    )
    observed.add_argument("directory", type=Path)
    applied = commands.add_parser("apply", help="apply the files to the VCO")
    applied.add_argument("directory", type=Path)
    applied.add_argument("--state", type=Path, required=True)
    applied.add_argument("--commit", required=True)
    drift = commands.add_parser(
        "drift", help="print what changed in the VCO since the last apply"
    )
    drift.add_argument("directory", type=Path)
    drift.add_argument("--state", type=Path, required=True)
    rollback = commands.add_parser(
        "rollback", help="apply the files over the VCO changes named, or --all"
    )
    _selecting(rollback)
    rollback.add_argument("--commit", required=True)
    adopted = commands.add_parser(
        "adopt", help="write the VCO's values at the changes named, or --all, into DIR"
    )
    _selecting(adopted)
    schema = commands.add_parser("schema", help="print the JSON Schema of a kind")
    schema.add_argument("kind", choices=sorted(json_schemas()))
    return parser


async def _with_client[T](
    client: VcoClientProtocol | None,
    act: Callable[[VcoClientProtocol], Awaitable[T]],
    *,
    read_only: bool,
) -> T:
    if client is not None:
        return await act(client)
    host, token = get_vco_credentials()
    async with VcoClient(host, token, read_only=read_only) as live:
        return await act(live)


async def _observe(documents: Documents, client: VcoClientProtocol | None) -> Snapshot:
    names = documents.resource_names()
    enterprise = documents.target.enterprise

    async def act(vco: VcoClientProtocol) -> Snapshot:
        return await observe(vco, enterprise=enterprise, names=names, ids={})

    return await _with_client(client, act, read_only=True)


def _reached[T](
    client: VcoClientProtocol | None,
    act: Callable[[VcoClientProtocol], Awaitable[T]],
    *,
    read_only: bool,
) -> T | None:
    """*act*'s result, or None when no credentials reach the VCO (said on stderr)."""
    try:
        return asyncio.run(_with_client(client, act, read_only=read_only))
    except VcoCredentialsError as error:
        sys.stderr.write(f"{error}\n")
        return None


def _print_observed(documents: Documents, client: VcoClientProtocol | None) -> int:
    try:
        snapshot = asyncio.run(_observe(documents, client))
    except (ObserveError, VcoCredentialsError) as error:
        sys.stderr.write(f"{error}\n")
        return 1
    observations = read_snapshot(snapshot)
    sys.stdout.write(render_observations(observations))
    compliance = observed_compliance(snapshot, documents)
    sys.stdout.write(render_compliance(compliance))
    return _HELD if any(o.held for o in observations.values()) else 0


def _reported(report: RunReport | None) -> int:
    if report is None:
        return 1
    sys.stdout.write(render_report(report))
    if report.ok:
        return 0
    return _REFUSED if report.refused is not None else _NOT_DONE


def _apply(
    documents: Documents, state: Path, commit: str, client: VcoClientProtocol | None
) -> int:
    store = FolderStore(state, documents.target.name)
    return _reported(
        _reached(
            client,
            lambda vco: apply(documents, vco, store, commit=commit),
            read_only=False,
        )
    )


def _settled[T](
    documents: Documents,
    named: _Named,
    client: VcoClientProtocol | None,
    act: Callable[[VcoClientProtocol, Selection], Awaitable[T]],
    *,
    read_only: bool,
) -> T | int:
    """*act*'s result on the selection *named*, or the exit status refusing it."""
    try:
        selection = parse_selection(
            named.words, documents.files, everything=named.everything
        )
        result = _reached(client, lambda vco: act(vco, selection), read_only=read_only)
    except SelectionRefused as refused:
        sys.stdout.write(f"{refused}\n")
        return _REFUSED
    except WriteRefused as refused:
        sys.stdout.write(f"refused: {refused}\n")
        return _REFUSED
    return 1 if result is None else result


def _rollback(
    documents: Documents,
    state: Path,
    named: _Named,
    commit: str,
    client: VcoClientProtocol | None,
) -> int:
    report = _settled(
        documents,
        named,
        client,
        lambda vco, selection: roll_back(
            documents, vco, state, selection, commit=commit
        ),
        read_only=False,
    )
    return report if isinstance(report, int) else _reported(report)


def _adopt(
    documents: Documents,
    directory: Path,
    state: Path,
    named: _Named,
    client: VcoClientProtocol | None,
) -> int:
    result = _settled(
        documents,
        named,
        client,
        lambda vco, selection: adopt(
            documents, vco, state, selection, directory=directory
        ),
        read_only=True,
    )
    if isinstance(result, int):
        return result
    if isinstance(result, RunReport):
        return _reported(result)
    if not result.files:
        sys.stdout.write("adopted nothing: the files already state the VCO's values\n")
    for file, moved_to in result.moved.items():
        sys.stdout.write(f"moved {file} to {moved_to}\n")
    for file, paths in result.files.items():
        fields = ", ".join(render_path(path) for path in paths)
        sys.stdout.write(f"adopted {file}: {fields}\n")
    return 0


def _drift(documents: Documents, state: Path, client: VcoClientProtocol | None) -> int:
    planned = _reached(
        client, lambda vco: plan_unwritten(documents, vco, state), read_only=True
    )
    if planned is None:
        return 1
    lines = [*drift_lines(planned.plan, planned.guarded, documents.files)]
    status = _NOT_DONE if lines else 0
    if not isinstance(planned, Planned) and planned.refused is not None:
        lines.insert(0, planned.refused)
        status = _REFUSED
    sys.stdout.write("".join(f"{line}\n" for line in lines))
    return status


def _history(path: Path | None, settings: Settings, workspace: str) -> Baseline:
    if path is None:
        return Baseline(settings.tenant, 0)
    with open_ledger(path, workspace=workspace, read_only=True) as ledger:
        return ledger.snapshot(settings.tenant, require_settled=True)


def _preview(
    directory: Path,
    manifest: Path,
    contract: Path | None,
    ledger: Path | None,
    client: VcoClientProtocol | None,
) -> int:
    try:
        intent = load_preview(directory, manifest)
        settings = Settings.load(contract) if contract else None
    except (OSError, DocumentError, ValueError, TypeError, RecursionError):
        sys.stderr.write("Invalid workspace, manifest or contract\n")
        return 1
    if not intent.target or intent.issues:
        sys.stderr.write(" ".join(i.code for i in intent.issues) + "\n")
        return 1
    if settings is None or contract is None:
        sys.stderr.write("Missing trusted evidence. Supply --contract.\n")
        return _HELD
    tenant = settings.tenant
    try:
        base = _history(ledger, settings, intent.target.key)
    except (
        OSError,
        Busy,
        sqlite3.Error,
        ValueError,
        TypeError,
        KeyError,
        RecursionError,
    ):
        sys.stderr.write("Cannot read settled history from the requested ledger\n")
        return _HELD
    enterprise = intent.target.enterprise

    async def inspect(vco: VcoClientProtocol) -> Preview:
        source = ClientReader(vco, tenant, enterprise, settings.capabilities)
        return await preview(intent, base, source, settings=settings)

    async def read() -> Preview:
        if client is not None:
            return await inspect(client)
        async with inspection_client(settings, contract) as live:
            return await inspect(live)

    try:
        result = asyncio.run(read())
    except (VcoCredentialsError, OSError, ModuleNotFoundError, sqlite3.Error):
        sys.stderr.write("Read-only connection unavailable\n")
        return _HELD
    sys.stdout.write(render_preview(result))
    return result.exit_code


def main(
    argv: Sequence[str] | None = None, client: VcoClientProtocol | None = None
) -> int:
    """Run the command, reading the VCO through *client* if given; the exit status."""
    args = _parser().parse_args(argv)
    if args.command == "preview":
        return _preview(
            args.directory, args.manifest, args.contract, args.ledger, client
        )
    if args.command == "schema":
        schema = json_schemas()[args.kind]
        sys.stdout.write(json.dumps(schema, indent=2, sort_keys=True) + "\n")
        return 0
    try:
        documents = check(load_documents(args.directory))
    except DocumentError as error:
        sys.stderr.write(f"{error}\n")
        return 1
    commands: Mapping[str, Callable[[], int]] = {
        "observe": lambda: _print_observed(documents, client),
        "apply": lambda: _apply(documents, args.state, args.commit, client),
        "drift": lambda: _drift(documents, args.state, client),
        "rollback": lambda: _rollback(
            documents, args.state, _named(args), args.commit, client
        ),
        "adopt": lambda: _adopt(
            documents, args.directory, args.state, _named(args), client
        ),
        "plan": lambda: _print_plan(documents),
    }
    return commands[args.command]()


def _print_plan(documents: Documents) -> int:
    result = plan_offline(documents)
    sys.stdout.write(render_plan(result))
    return _REFUSED if holds_refusals(result) else 0


if __name__ == "__main__":
    raise SystemExit(main())
