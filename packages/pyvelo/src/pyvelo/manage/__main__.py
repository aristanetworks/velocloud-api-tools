"""Command line for configuration files (`plan`, `apply`, …), `schema` and `token`."""

import argparse
import asyncio
import json
import sys
from collections.abc import Awaitable, Callable, Mapping, Sequence
from pathlib import Path
from typing import NamedTuple

from pyvelo.client import VcoClient
from pyvelo.client.credentials import get_vco_credentials
from pyvelo.client.exceptions import VcoCredentialsError
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.manage.adopt import adopt
from pyvelo.manage.command_line import PROGRAM, CommandParser
from pyvelo.manage.compliance import observed_compliance, render_compliance
from pyvelo.manage.drift_report import drift_lines, role_lines, unread_lines
from pyvelo.manage.exit_codes import FAILED, HELD, NOT_DONE, REFUSED
from pyvelo.manage.flatten import render_path
from pyvelo.manage.high_availability_report import (
    changed_high_availability,
    planned_lines,
)
from pyvelo.manage.load import Documents, load_documents
from pyvelo.manage.model import json_schemas
from pyvelo.manage.observe import ObserveError, observe
from pyvelo.manage.plan import holds_refusals, plan_offline, render_plan
from pyvelo.manage.plan_run import Planned, plan_unwritten
from pyvelo.manage.problems import DocumentError
from pyvelo.manage.read import read_snapshot, render_observations
from pyvelo.manage.run import apply, roll_back
from pyvelo.manage.run_report import RunReport, render_report
from pyvelo.manage.selection import (
    EVERYTHING,
    Selection,
    SelectionRefused,
    parse_selection,
)
from pyvelo.manage.snapshot import Snapshot
from pyvelo.manage.state import StateError, StateSaveError
from pyvelo.manage.state_files import opened_store, read_state
from pyvelo.manage.tokens import add_token_commands, run_token_command
from pyvelo.manage.validate import check
from pyvelo.manage.yaml_write import WriteRefused


def _selecting(verb: argparse.ArgumentParser) -> None:
    verb.add_argument("directory", type=Path)
    verb.add_argument("what", nargs="*")
    verb.add_argument(EVERYTHING, dest="all", action="store_true")
    verb.add_argument("--state", type=Path, required=True)


def _showing_defaults(verb: argparse.ArgumentParser) -> None:
    verb.add_argument(
        "--show-defaults",
        action="store_true",
        help="name each default a save in the VCO adds, instead of a count",
    )


class _Named(NamedTuple):
    """The resources and fields a command line names, or whether it says `--all`."""

    words: Sequence[str]
    everything: bool


def _named(args: argparse.Namespace) -> _Named:
    words: list[str] = args.what
    everything: bool = args.all
    return _Named(words, everything=everything)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=PROGRAM)
    commands = parser.add_subparsers(
        dest="command", required=True, parser_class=CommandParser
    )
    plan = commands.add_parser("plan", help="print the changes the files call for")
    plan.add_argument("directory", type=Path)
    observed = commands.add_parser(
        "observe", help="print what the VCO holds for the resources the files name"
    )
    observed.add_argument("directory", type=Path)
    _showing_defaults(observed)
    applied = commands.add_parser("apply", help="apply the files to the VCO")
    applied.add_argument("directory", type=Path)
    applied.add_argument("--state", type=Path, required=True)
    applied.add_argument("--commit", required=True)
    _showing_defaults(applied)
    drift = commands.add_parser(
        "drift",
        help="print what changed in the VCO since the last apply, or cannot be read",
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
    add_token_commands(
        commands.add_parser("token", help="make, save, renew and revoke VCO API tokens")
    )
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


def _print_observed(
    documents: Documents, client: VcoClientProtocol | None, *, show_defaults: bool
) -> int:
    try:
        snapshot = asyncio.run(_observe(documents, client))
    except (ObserveError, VcoCredentialsError) as error:
        sys.stderr.write(f"{error}\n")
        return FAILED
    observations = read_snapshot(snapshot)
    sys.stdout.write(render_observations(observations))
    compliance = observed_compliance(snapshot, documents)
    sys.stdout.write(render_compliance(compliance, show_defaults=show_defaults))
    return HELD if any(o.held for o in observations.values()) else 0


def _reported(report: RunReport | None, *, show_defaults: bool = False) -> int:
    if report is None:
        return FAILED
    sys.stdout.write(render_report(report, show_defaults=show_defaults))
    if report.ok:
        return 0
    return REFUSED if report.refused is not None else NOT_DONE


def _apply(
    documents: Documents,
    state: Path,
    commit: str,
    client: VcoClientProtocol | None,
    *,
    show_defaults: bool,
) -> int:
    with opened_store(state, documents.target.name) as store:
        report = _reached(
            client,
            lambda vco: apply(documents, vco, store, commit=commit),
            read_only=False,
        )
    return _reported(report, show_defaults=show_defaults)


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
        return REFUSED
    except WriteRefused as refused:
        sys.stdout.write(f"refused: {refused}\n")
        return REFUSED
    return FAILED if result is None else result


def _rollback(
    documents: Documents,
    state: Path,
    named: _Named,
    commit: str,
    client: VcoClientProtocol | None,
) -> int:
    async def act(vco: VcoClientProtocol, selection: Selection) -> RunReport:
        with opened_store(state, documents.target.name) as store:
            return await roll_back(documents, vco, store, selection, commit=commit)

    report = _settled(documents, named, client, act, read_only=False)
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
            documents,
            vco,
            read_state(state, documents.target.name),
            selection,
            directory=directory,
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
        client,
        lambda vco: plan_unwritten(
            documents, vco, read_state(state, documents.target.name)
        ),
        read_only=True,
    )
    if planned is None:
        return FAILED
    lines = [*drift_lines(planned.plan, planned.guarded, documents.files)]
    seen = {} if planned.snapshot is None else read_snapshot(planned.snapshot)
    files = documents.files
    if isinstance(planned, Planned):
        lines += role_lines(planned.plan, planned.scheduled, seen, files)
    else:
        # A run refused before its renames were applied has the objects' old names.
        files = {r.old: files[r.new] for r in documents.renames()} | dict(files)
    unread = [*unread_lines(seen, files)]
    status = NOT_DONE if lines else HELD if unread else 0
    lines += unread
    if isinstance(planned, Planned):
        lines += (
            f"{key.label}: listed under stop_managing; the next apply stops managing it"
            " and sends nothing for it"
            for key in planned.forgotten
        )
    elif planned.refused is not None:
        lines.insert(0, planned.refused)
        status = REFUSED
    if isinstance(planned, Planned):
        pairs = changed_high_availability(
            planned.plan, planned.scheduled, planned.snapshot
        )
        lines += planned_lines(documents.edges, pairs)
    sys.stdout.write("".join(f"{line}\n" for line in lines))
    return status


def _explained(command: Callable[[], int]) -> int:
    """*command*'s exit status; state refused or not saved is said and has its own."""
    try:
        return command()
    except StateSaveError as error:
        sys.stdout.write(
            f"{error}\n"
            "what was sent before that is in the VCO; run the command again to"
            " continue\n"
        )
        return NOT_DONE
    except StateError as error:
        sys.stdout.write(f"refused: {error}\n")
        return REFUSED


def main(
    argv: Sequence[str] | None = None, client: VcoClientProtocol | None = None
) -> int:
    """Run the command, reading the VCO through *client* if given; the exit status."""
    args = _parser().parse_args(argv)
    if args.command == "schema":
        schema = json_schemas()[args.kind]
        sys.stdout.write(json.dumps(schema, indent=2, sort_keys=True) + "\n")
        return 0
    if args.command == "token":
        return run_token_command(args)
    try:
        documents = check(load_documents(args.directory))
    except DocumentError as error:
        sys.stderr.write(f"{error}\n")
        return FAILED
    commands: Mapping[str, Callable[[], int]] = {
        "observe": lambda: _print_observed(
            documents, client, show_defaults=args.show_defaults
        ),
        "apply": lambda: _apply(
            documents,
            args.state,
            args.commit,
            client,
            show_defaults=args.show_defaults,
        ),
        "drift": lambda: _drift(documents, args.state, client),
        "rollback": lambda: _rollback(
            documents, args.state, _named(args), args.commit, client
        ),
        "adopt": lambda: _adopt(
            documents, args.directory, args.state, _named(args), client
        ),
        "plan": lambda: _print_plan(documents),
    }
    return _explained(commands[args.command])


def _print_plan(documents: Documents) -> int:
    result = plan_offline(documents)
    sys.stdout.write(render_plan(result))
    return REFUSED if holds_refusals(result) else 0


if __name__ == "__main__":
    raise SystemExit(main())
