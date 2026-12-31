"""Command line for files (`plan`, `apply`, …), `activation`, `schema` and `token`."""

import argparse
import asyncio
import json
import sys
from collections.abc import Awaitable, Callable, Generator, Mapping, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import NamedTuple

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.manage.activation import (
    ActivationVerb,
    activations_json,
    activations_text,
    change_activations,
    edges_left_out,
    edges_named,
    failure_lines,
    read_activations,
    right_for,
)
from pyvelo.manage.adopt import adopt
from pyvelo.manage.command_line import PROGRAM, CommandParser
from pyvelo.manage.compliance import observed_compliance, render_compliance
from pyvelo.manage.exit_codes import FAILED, HELD, NOT_DONE, REFUSED
from pyvelo.manage.flatten import render_path
from pyvelo.manage.load import Documents, load_documents
from pyvelo.manage.model import json_schemas
from pyvelo.manage.observe import ObserveError, observe
from pyvelo.manage.plan import holds_refusals, plan_offline, render_plan
from pyvelo.manage.plan_run import (
    BeforeWrites,
    OtherEnterpriseError,
    Planned,
    plan_unwritten,
)
from pyvelo.manage.problems import DocumentError
from pyvelo.manage.read import read_snapshot, render_observations
from pyvelo.manage.rights import Right, lacking
from pyvelo.manage.run import apply, rights_needed, roll_back, tried_rights
from pyvelo.manage.run_plan import Shown, show_drift, show_run_plan
from pyvelo.manage.run_report import RunReport, render_report
from pyvelo.manage.selection import (
    EVERYTHING,
    Selection,
    SelectionRefused,
    parse_selection,
    refusals_text,
)
from pyvelo.manage.state import StateError, StateSaveError
from pyvelo.manage.state_files import opened_store, read_state
from pyvelo.manage.tokens import (
    Access,
    CommandEndedError,
    Trial,
    access,
    add_token_commands,
    run_token_command,
)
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


def _add_activation_commands(activation: argparse.ArgumentParser) -> None:
    commands = activation.add_subparsers(dest="activation_command", required=True)
    show = commands.add_parser(
        "show", help="print the activation keys of the edges named, or --all"
    )
    _selecting(show)
    show.add_argument(
        "--json", dest="as_json", action="store_true", help="print them as JSON"
    )
    reactivate = commands.add_parser(
        "reactivate",
        help="let another device take the place of each edge named; prints the keys",
        description=(
            "Request a reactivation of each edge named and print its new key, for the"
            " device that takes its place. When that device is of another model, run"
            " drift once the edge is up: the change can alter its settings."
        ),
    )
    cancel = commands.add_parser(
        "cancel", help="withdraw the reactivation that each edge named waits for"
    )
    renew = commands.add_parser(
        "renew",
        help="give each edge named, which waits for a device, a new key; prints it",
        description=(
            "Give each edge named a new activation key and print it. The edge has to"
            " wait for its first device or for a reactivation; its key can have"
            " expired. The key given out before stops working."
        ),
    )
    for verb in (reactivate, cancel, renew):
        verb.add_argument("directory", type=Path)
        verb.add_argument("what", nargs="+")
        verb.add_argument("--state", type=Path, required=True)


class _SelectionArguments(NamedTuple):
    """The resources and fields a command line names, or whether it says `--all`."""

    words: Sequence[str]
    everything: bool


def _selection_arguments(args: argparse.Namespace) -> _SelectionArguments:
    words: list[str] = args.what
    everything: bool = args.all
    return _SelectionArguments(words, everything=everything)


class _PrintedPlan(NamedTuple):
    """What printing a run's token and plan found."""

    status: int
    """That of a command which prints the plan and does nothing else."""
    refusal: str | None
    """Why the token may not do the plan, if so."""


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=PROGRAM)
    commands = parser.add_subparsers(
        dest="command", required=True, parser_class=CommandParser
    )
    plan = commands.add_parser("plan", help="print the changes the files call for")
    plan.add_argument("directory", type=Path)
    plan.add_argument(
        "--state",
        type=Path,
        help="compare with the VCO as well, as an apply with this state would",
    )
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
    _add_activation_commands(
        commands.add_parser(
            "activation",
            help="show or renew the activation keys of edges, or reactivate edges",
        )
    )
    schema = commands.add_parser("schema", help="print the JSON Schema of a kind")
    schema.add_argument("kind", choices=sorted(json_schemas()))
    add_token_commands(
        commands.add_parser("token", help="make, save, renew and revoke VCO API tokens")
    )
    return parser


type _ClientSource = Access | VcoClientProtocol
"""Where a command gets its client: made with a token, or given by the caller."""


@contextmanager
def _client_source(
    documents: Documents, client: VcoClientProtocol | None, *, trial: Trial | None
) -> Generator[_ClientSource]:
    """The client source for a run; a token must have the rights that *trial* finds.

    Without a *trial* the command only reads, and prints no plan that could start with
    the token: one that is not the enterprise's own is said on standard error.
    """
    if client is not None:
        yield client
        return
    with access(documents.target, trial=trial) as found:
        if trial is None:
            _print_token_unless_own(found)
        yield found


def _print_token_unless_own(client_source: _ClientSource) -> None:
    """Print to standard error whose token is used, if not the enterprise's own."""
    if isinstance(client_source, Access) and client_source.another:
        sys.stderr.write(f"{client_source.lines}\n")


def _run_with_client[T](
    client_source: _ClientSource,
    act: Callable[[VcoClientProtocol], Awaitable[T]],
    *,
    read_only: bool,
) -> T:
    """The result of *act*, which gets a client from *client_source*."""

    async def acting() -> T:
        if not isinstance(client_source, Access):
            return await act(client_source)
        async with client_source.client(read_only=read_only) as live:
            return await act(live)

    return asyncio.run(acting())


def _comment_author(client_source: _ClientSource) -> str | None:
    return client_source.author if isinstance(client_source, Access) else None


def _print_observed(
    documents: Documents, client: VcoClientProtocol | None, *, show_defaults: bool
) -> int:
    names = documents.resource_names()
    enterprise = documents.target.enterprise
    with _client_source(documents, client, trial=None) as client_source:
        snapshot = _run_with_client(
            client_source,
            lambda vco: observe(vco, enterprise=enterprise, names=names, ids={}),
            read_only=True,
        )
    observations = read_snapshot(snapshot)
    sys.stdout.write(render_observations(observations))
    compliance = observed_compliance(snapshot, documents)
    sys.stdout.write(render_compliance(compliance, show_defaults=show_defaults))
    return HELD if any(o.held for o in observations.values()) else 0


def _print_report(report: RunReport, *, show_defaults: bool = False) -> int:
    sys.stdout.write(render_report(report, show_defaults=show_defaults))
    if report.ok:
        return 0
    return REFUSED if report.refused is not None else NOT_DONE


def _print_token_and_plan(
    client_source: _ClientSource, planned: Planned, documents: Documents
) -> _PrintedPlan:
    """Print the token and the plan of a run, before anything is written."""
    shown = show_run_plan(planned, documents)
    if not isinstance(client_source, Access):
        sys.stdout.write(shown.text)
        return _PrintedPlan(shown.status, None)
    sys.stdout.write(f"{client_source.lines}\n{shown.text}")
    missing = (
        ()
        if client_source.rights is None
        else lacking(client_source.rights, rights_needed(planned))
    )
    if not missing:
        return _PrintedPlan(shown.status, None)
    return _PrintedPlan(
        REFUSED,
        "refused: the plan changed while the token was chosen, and now needs"
        f" {', '.join(map(str, missing))}; run the command again",
    )


def _plan_printer(client_source: _ClientSource, documents: Documents) -> BeforeWrites:
    def show(planned: Planned) -> str | None:
        printed = _print_token_and_plan(client_source, planned, documents)
        sys.stdout.flush()
        return printed.refusal

    return show


def _apply(
    documents: Documents,
    state: Path,
    commit: str,
    client: VcoClientProtocol | None,
    *,
    show_defaults: bool,
) -> int:
    with (
        opened_store(state, documents.target.name) as store,
        _client_source(
            documents,
            client,
            trial=lambda vco: tried_rights(documents, vco, store.state),
        ) as client_source,
    ):
        report = _run_with_client(
            client_source,
            lambda vco: apply(
                documents,
                vco,
                store,
                commit=commit,
                before_writes=_plan_printer(client_source, documents),
                author=_comment_author(client_source),
            ),
            read_only=False,
        )
    return _print_report(report, show_defaults=show_defaults)


def _selection(documents: Documents, named: _SelectionArguments) -> Selection:
    return parse_selection(named.words, documents.files, everything=named.everything)


def _rollback(
    documents: Documents,
    state: Path,
    named: _SelectionArguments,
    commit: str,
    client: VcoClientProtocol | None,
) -> int:
    selection = _selection(documents, named)
    with (
        opened_store(state, documents.target.name) as store,
        _client_source(
            documents,
            client,
            trial=lambda vco: tried_rights(documents, vco, store.state, selection),
        ) as client_source,
    ):
        report = _run_with_client(
            client_source,
            lambda vco: roll_back(
                documents,
                vco,
                store,
                selection,
                commit=commit,
                before_writes=_plan_printer(client_source, documents),
                author=_comment_author(client_source),
            ),
            read_only=False,
        )
    return _print_report(report)


def _adopt(
    documents: Documents,
    directory: Path,
    state: Path,
    named: _SelectionArguments,
    client: VcoClientProtocol | None,
) -> int:
    selection = _selection(documents, named)
    held = read_state(state, documents.target.name)
    with _client_source(documents, client, trial=None) as client_source:
        result = _run_with_client(
            client_source,
            lambda vco: adopt(documents, vco, held, selection, directory=directory),
            read_only=True,
        )
    if isinstance(result, RunReport):
        return _print_report(result)
    if not result.files:
        sys.stdout.write("adopted nothing: the files already state the VCO's values\n")
    for file, moved_to in result.moved.items():
        sys.stdout.write(f"moved {file} to {moved_to}\n")
    for file, paths in result.files.items():
        fields = ", ".join(render_path(path) for path in paths)
        sys.stdout.write(f"adopted {file}: {fields}\n")
    return 0


def _print_shown(shown: Shown) -> int:
    sys.stdout.write(shown.text)
    return shown.status


def _drift(documents: Documents, state: Path, client: VcoClientProtocol | None) -> int:
    held = read_state(state, documents.target.name)
    with _client_source(documents, client, trial=None) as client_source:
        planned = _run_with_client(
            client_source,
            lambda vco: plan_unwritten(documents, vco, held),
            read_only=True,
        )
    return _print_shown(show_drift(planned, documents))


def _plan_with_state(
    documents: Documents, state: Path, client: VcoClientProtocol | None
) -> int:
    """Print what an apply would start with; nothing is sent or saved."""
    held = read_state(state, documents.target.name)
    with _client_source(
        documents, client, trial=lambda vco: tried_rights(documents, vco, held)
    ) as client_source:
        planned = _run_with_client(
            client_source,
            lambda vco: plan_unwritten(
                documents,
                vco,
                held,
                stamps_comments=True,
                author=_comment_author(client_source),
            ),
            read_only=True,
        )
    if isinstance(planned, RunReport):
        return _print_shown(show_run_plan(planned, documents))
    printed = _print_token_and_plan(client_source, planned, documents)
    if printed.refusal is not None:
        sys.stdout.write(f"{printed.refusal}\n")
    return printed.status


def _show_activations(
    documents: Documents,
    state: Path,
    named: _SelectionArguments,
    client: VcoClientProtocol | None,
    *,
    as_json: bool,
) -> int:
    held = read_state(state, documents.target.name)
    selection = _selection(documents, named)
    edges = edges_named(selection, held)
    left_out = edges_left_out(selection, held)
    sys.stderr.writelines(f"{line}\n" for line in left_out)
    if not edges:
        if as_json:
            sys.stdout.write(activations_json(()))
        return NOT_DONE
    with _client_source(documents, client, trial=None) as client_source:
        found = _run_with_client(
            client_source,
            lambda vco: read_activations(
                vco, documents.target, held, edges, now=datetime.now(UTC)
            ),
            read_only=True,
        )
    sys.stdout.write(
        activations_json(found) if as_json else activations_text(found, {})
    )
    gone = any(one.state is None for one in found)
    return NOT_DONE if gone or left_out else 0


def _change_activations(
    documents: Documents,
    state: Path,
    words: Sequence[str],
    client: VcoClientProtocol | None,
    verb: ActivationVerb,
) -> int:
    held = read_state(state, documents.target.name)
    selection = _selection(documents, _SelectionArguments(words, everything=False))
    edges = edges_named(selection, held)

    async def rights(_: VcoClientProtocol) -> frozenset[Right]:
        return frozenset({right_for(verb)})

    with _client_source(documents, client, trial=rights) as client_source:
        _print_token_unless_own(client_source)
        changed = _run_with_client(
            client_source,
            lambda vco: change_activations(
                vco, documents.target, held, edges, verb, now=datetime.now(UTC)
            ),
            read_only=False,
        )
    if changed.refused:
        refusals = refusals_text(changed.refused)
        sys.stdout.write(f"{refusals}\nnothing was sent for any edge\n")
        return REFUSED
    sys.stdout.write(activations_text(changed.found, changed.unsent))
    sys.stderr.writelines(f"{line}\n" for line in failure_lines(changed.failures))
    if changed.failures and len(changed.failures) == len(edges) - len(changed.unsent):
        return FAILED
    gone = any(one.state is None for one in changed.found)
    return NOT_DONE if gone or changed.failures else 0


def _activation(
    args: argparse.Namespace, documents: Documents, client: VcoClientProtocol | None
) -> int:
    if args.activation_command == "show":
        return _show_activations(
            documents,
            args.state,
            _selection_arguments(args),
            client,
            as_json=args.as_json,
        )
    return _change_activations(
        documents, args.state, args.what, client, args.activation_command
    )


def _run_and_print_errors(command: Callable[[], int]) -> int:
    """*command*'s exit status; what refuses or ends it is said and has its own."""
    try:
        return command()
    except StateSaveError as error:
        sys.stdout.write(
            f"{error}\n"
            "what was sent before that is in the VCO; run the command again to"
            " continue\n"
        )
        return NOT_DONE
    except (StateError, WriteRefused, OtherEnterpriseError) as error:
        sys.stdout.write(f"refused: {error}\n")
        return REFUSED
    except SelectionRefused as refused:
        sys.stdout.write(f"{refused}\n")
        return REFUSED
    except ObserveError as error:
        sys.stderr.write(f"{error}\n")
        return FAILED
    except CommandEndedError as error:
        sys.stderr.write(f"{error}\n")
        return error.status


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
            documents, args.state, _selection_arguments(args), args.commit, client
        ),
        "adopt": lambda: _adopt(
            documents, args.directory, args.state, _selection_arguments(args), client
        ),
        "activation": lambda: _activation(args, documents, client),
        "plan": lambda: (
            _print_plan(documents)
            if args.state is None
            else _plan_with_state(documents, args.state, client)
        ),
    }
    return _run_and_print_errors(commands[args.command])


def _print_plan(documents: Documents) -> int:
    result = plan_offline(documents)
    sys.stdout.write(render_plan(result))
    return REFUSED if holds_refusals(result) else 0


if __name__ == "__main__":
    raise SystemExit(main())
