"""What a run would do, as text and an exit status, before anything is written."""

from collections.abc import Iterable, Iterator, Mapping
from pathlib import PurePosixPath
from typing import NamedTuple

from pyvelo.manage.drift_report import drift_lines, role_lines, unread_lines
from pyvelo.manage.exit_codes import HELD, NOT_DONE, REFUSED
from pyvelo.manage.high_availability_report import (
    changed_high_availability,
    planned_lines,
)
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.outgrown_take_overs import with_settled
from pyvelo.manage.plan import render_plan
from pyvelo.manage.plan_run import Planned
from pyvelo.manage.read import read_snapshot
from pyvelo.manage.run_report import RunReport
from pyvelo.manage.schedule_io import held_reasons


class Shown(NamedTuple):
    """What a command that sends nothing prints, and how it ends."""

    text: str
    status: int


def _text(lines: Iterable[str]) -> str:
    return "".join(f"{line}\n" for line in lines)


def _refusal(report: RunReport) -> str:
    return "" if report.refused is None else f"{report.refused}\n"


def _files_by_any_name(documents: Documents) -> Mapping[ResourceKey, PurePosixPath]:
    """Each resource's file, a renamed one's by its old name too."""
    files = documents.files
    return {r.old: files[r.new] for r in documents.renames()} | dict(files)


def _coming_lines(planned: Planned, documents: Documents) -> Iterator[str]:
    """What the run stops managing, removes unseen and sets of high availability."""
    for key in planned.forgotten:
        yield (
            f"{key.label}: listed under stop_managing; an apply stops managing it"
            " and sends nothing for it"
        )
    for key, what in planned.lost:
        yield f"{key.label}: an apply {what}"
    pairs = changed_high_availability(planned.plan, planned.scheduled, planned.snapshot)
    yield from planned_lines(documents.edges, pairs)


def show_drift(planned: Planned | RunReport, documents: Documents) -> Shown:
    """What changed outside the run or cannot be read, after any refusal."""
    files = documents.files
    seen = {} if planned.snapshot is None else read_snapshot(planned.snapshot)
    outside = [*drift_lines(planned.plan, planned.guarded, files)]
    if isinstance(planned, RunReport):
        # A run refused before its renames were applied has the objects' old names.
        unread = unread_lines(seen, _files_by_any_name(documents))
        return Shown(_refusal(planned) + _text([*outside, *unread]), REFUSED)
    outside += role_lines(planned.plan, planned.scheduled, seen, files)
    settled = with_settled(seen, documents, planned.context.previous)
    unread = [*unread_lines(settled, files)]
    status = NOT_DONE if outside else HELD if unread else 0
    return Shown(_text([*outside, *unread, *_coming_lines(planned, documents)]), status)


def show_run_plan(planned: Planned | RunReport, documents: Documents) -> Shown:
    """The changes of the run and what `drift` says beside them, or its refusal."""
    if isinstance(planned, RunReport):
        return Shown(_refusal(planned), REFUSED)
    drift = show_drift(planned, documents)
    changes = render_plan(planned.plan, held=held_reasons(planned.scheduled))
    return drift._replace(text=changes + drift.text)
