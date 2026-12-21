"""Review or publish one configuration workspace."""

import argparse
import asyncio
import getpass
import sys
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, TypeAdapter

from pyvelo.config.compiler.actions import Blocked
from pyvelo.config.compiler.execute import EXECUTION_FAILURES, Receipt, RefusalError
from pyvelo.config.compiler.journal import RunId
from pyvelo.config.compiler.ledger import Ledger, open_ledger
from pyvelo.config.compiler.review import Grant, Review, check_grant
from pyvelo.config.problems import DocumentError
from pyvelo.config.publication import Session, Settings, connect, load_intent


class _Paths(BaseModel):
    directory: Path
    ledger: Path
    contract: Path
    env_file: Path | None


class _Plan(_Paths):
    command: Literal["plan"]


class _Apply(_Paths):
    command: Literal["apply"]
    approve: str
    expires: datetime
    from_run: UUID | None


class _Resume(_Paths):
    command: Literal["resume"]
    run: UUID | None


type _Arguments = _Plan | _Apply | _Resume


def _parse(argv: Sequence[str] | None) -> _Arguments:
    parser = argparse.ArgumentParser(
        prog="python -m pyvelo.config.publication",
        description="Review, publish or reconcile a version 2 YAML workspace.",
        allow_abbrev=False,
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for command, help_text in (
        ("plan", "Read the current configuration and print the review digest"),
        ("apply", "Rebuild the review and publish the exact approved digest once"),
        ("resume", "Reconcile a run and review remaining work without sending writes"),
    ):
        sub = commands.add_parser(command, help=help_text, allow_abbrev=False)
        sub.add_argument("directory", type=Path, help="Workspace root")
        sub.add_argument(
            "--contract", required=True, type=Path, help="Trusted settings JSON"
        )
        sub.add_argument(
            "--ledger", required=True, type=Path, help="Shared SQLite ledger"
        )
        sub.add_argument("--env-file", type=Path, help="Optional credentials file")
        if command == "apply":
            sub.add_argument(
                "--from-run", type=UUID, help="Rebuild the review returned by resume"
            )
            sub.add_argument("--approve", required=True, help="Reviewed digest")
            sub.add_argument(
                "--expires",
                required=True,
                type=datetime.fromisoformat,
                help="ISO 8601 expiration with UTC offset",
            )
        if command == "resume":
            sub.add_argument(
                "--run",
                type=UUID,
                help="Run UUID, defaulting to the unresolved attempt",
            )
    return TypeAdapter(_Arguments).validate_python(
        vars(parser.parse_args(argv)), strict=True
    )


def _report(receipt: Receipt) -> int:
    sys.stdout.write(f"run {receipt.run.value}\n")
    for step, outcome in enumerate(receipt.outcomes, 1):
        reason = f" {outcome.reason}" if outcome.reason else ""
        sys.stdout.write(f"{step} {outcome.status}{reason}\n")
    state = "stored" if receipt.stored else "incomplete"
    sys.stdout.write(f"{state} delivery {receipt.delivery}\n")
    if receipt.reason:
        sys.stdout.write(f"{receipt.reason}\n")
    return 0 if receipt.stored else 1


def _show(result: Review | Blocked) -> int:
    if isinstance(result, Blocked):
        sys.stdout.write(
            " ".join([result.reason, *(i.code for i in result.issues)]) + "\n"
        )
        return 1
    sys.stdout.write(result.render() + "\n")
    if result.admission:
        sys.stdout.write(" ".join(i.code for i in result.admission) + "\n")
        return 1
    return 0


def _contract(path: Path) -> Settings:
    if not path.is_file():
        raise ValueError("Missing contract")
    maximum = 4 * 1024 * 1024
    with path.open("rb") as stream:
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError("Oversized contract")
    return Settings.model_validate_json(data, extra="forbid")


async def _run(args: _Arguments) -> int:
    intent = load_intent(args.directory)
    if not intent.target:
        raise RefusalError("tenant_mismatch")
    settings = _contract(args.contract)
    if args.command != "plan" and not args.ledger.is_file():
        raise RefusalError("storage")
    with open_ledger(args.ledger, workspace=intent.target.key) as ledger:
        async with connect(intent, ledger, settings, env_file=args.env_file) as session:
            return await _act(args, ledger, session, settings)


async def _act(
    args: _Arguments, ledger: Ledger, session: Session, settings: Settings
) -> int:
    tenant = settings.tenant
    if args.command == "resume":
        if args.run:
            run = RunId(tenant, args.run)
        else:
            pending = ledger.pending(tenant)
            if len(pending) != 1:
                raise RefusalError("review_required")
            run = pending[0].key.run
        status = _show(await session.resume(run))
        sys.stdout.write(f"run {run.value}\n")
        return status
    if args.command == "apply" and args.from_run:
        if ledger.pending(tenant):
            raise RefusalError("pending_effect")
        plan = await session.resume(RunId(tenant, args.from_run))
    else:
        plan = await session.plan()
    if args.command == "plan" or isinstance(plan, Blocked):
        return _show(plan)
    grant = Grant(
        getpass.getuser(), tenant, args.approve, plan.approvals_required, args.expires
    )
    if check_grant(plan, grant):
        raise RefusalError("review_required")
    return _report(await session.execute(plan, grant))


def main(argv: Sequence[str] | None = None) -> int:
    """Run the requested action, reporting only safe diagnostics."""
    args = _parse(argv)
    try:
        return asyncio.run(_run(args))
    except RefusalError as error:
        sys.stderr.write(f"{error.reason}\n")
    except (*EXECUTION_FAILURES, DocumentError, OSError, ModuleNotFoundError) as error:
        sys.stderr.write(f"{type(error).__name__}\n")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
