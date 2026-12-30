"""What a run would do, as text and as an exit status, before anything is written."""

from collections.abc import Iterable, Iterator, Mapping
from pathlib import PurePosixPath

from pyvelo.manage.drift_report import drift_lines, role_lines, unread_lines
from pyvelo.manage.exit_codes import HELD, NOT_DONE, REFUSED
from pyvelo.manage.high_availability_report import (
    changed_high_availability,
    planned_lines,
)
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.plan import render_plan
from pyvelo.manage.plan_run import Planned
from pyvelo.manage.read import Seen, read_snapshot
from pyvelo.manage.run_report import RunReport


def _text(lines: Iterable[str]) -> str:
    return "".join(f"{line}\n" for line in lines)


def _seen(planned: Planned | RunReport) -> Seen:
    return {} if planned.snapshot is None else read_snapshot(planned.snapshot)


def _outside_lines(planned: Planned | RunReport, seen: Seen) -> Iterator[str]:
    """What changed outside the run."""
    yield from drift_lines(planned.plan, planned.guarded, planned.files)
    if isinstance(planned, Planned):
        yield from role_lines(planned.plan, planned.scheduled, seen, planned.files)


def _files_by_any_name(documents: Documents) -> Mapping[ResourceKey, PurePosixPath]:
    """Each resource's file, a renamed one's by its old name too."""
    files = documents.files
    return {r.old: files[r.new] for r in documents.renames()} | dict(files)


def _coming_lines(planned: Planned, documents: Documents) -> Iterator[str]:
    """What the run stops managing, and the high availability it sets."""
    for key in planned.forgotten:
        yield (
            f"{key.label}: listed under stop_managing; the next apply stops managing it"
            " and sends nothing for it"
        )
    pairs = changed_high_availability(planned.plan, planned.scheduled, planned.snapshot)
    yield from planned_lines(documents.edges, pairs)


def _planned_drift(planned: Planned, documents: Documents) -> Iterator[str]:
    seen = _seen(planned)
    yield from _outside_lines(planned, seen)
    yield from unread_lines(seen, planned.files)
    yield from _coming_lines(planned, documents)


def render_drift(planned: Planned | RunReport, documents: Documents) -> str:
    """What changed outside the run or cannot be read, after any refusal."""
    if isinstance(planned, Planned):
        return _text(_planned_drift(planned, documents))
    seen = _seen(planned)
    # A run refused before its renames were applied has the objects' old names.
    unread = unread_lines(seen, _files_by_any_name(documents))
    return _refusal(planned) + _text([*_outside_lines(planned, seen), *unread])


def _refusal(report: RunReport) -> str:
    return "" if report.refused is None else f"{report.refused}\n"


def render_run_plan(planned: Planned | RunReport, documents: Documents) -> str:
    """The changes of the run and what `drift` says beside them, or its refusal."""
    if isinstance(planned, RunReport):
        return _refusal(planned)
    return render_plan(planned.plan) + _text(_planned_drift(planned, documents))


def run_plan_status(planned: Planned | RunReport) -> int:
    """The exit status of a command that shows *planned* and sends nothing."""
    if isinstance(planned, RunReport):
        return REFUSED
    seen = _seen(planned)
    if any(_outside_lines(planned, seen)):
        return NOT_DONE
    return HELD if any(unread_lines(seen, planned.files)) else 0
