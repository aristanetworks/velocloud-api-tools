"""What a run would write to an edge that its high availability cannot take.

A profile is saved whatever port joins an edge's pair: it never changes that port.
"""

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from typing import Final

from pyvelo.core.json import Json
from pyvelo.manage.bindings.helpers import is_enabled, module_data, named_row, rows_at
from pyvelo.manage.bindings.high_availability_get import (
    other_high_availability,
    stored_high_availability,
)
from pyvelo.manage.bindings.interfaces_put import SWITCHED
from pyvelo.manage.bindings.switched_rows import is_access_row
from pyvelo.manage.compare import FieldChange
from pyvelo.manage.flatten import FieldPath, Flat, render_path, starts_with
from pyvelo.manage.load import Documents
from pyvelo.manage.model import Edge, ResourceKey
from pyvelo.manage.model.high_availability import (
    HIGH_AVAILABILITY_FIELD,
    ActiveStandby,
)
from pyvelo.manage.plan import Plan
from pyvelo.manage.problems import Problem
from pyvelo.manage.profile_refusals import (
    applied_changes,
    is_moved,
    profile_writes,
)
from pyvelo.manage.read import Observation, Seen, observed_flat
from pyvelo.manage.snapshot import EdgeWire, Snapshot
from pyvelo.manage.state import with_changes
from pyvelo.manage.steps import binding_field, holding, source_of
from pyvelo.manage.subinterface_refusals import ProfileWrite

_TURN_OFF: Final = f"turn it off ({HIGH_AVAILABILITY_FIELD}.mode: none) and apply"

type _Changes = Mapping[ResourceKey, Sequence[FieldChange]]


def _kept_access(port: str) -> str:
    return (
        f"{port} joins the edge's high availability pair and must stay an enabled"
        f" access port; {_TURN_OFF} first"
    )


def _own_row(edge: EdgeWire, port: str) -> dict[str, Json] | None:
    """*edge*'s row of the switched *port*, which the VCO lays over the profile's."""
    return named_row(rows_at(module_data(edge, "deviceSettings"), *SWITCHED), port)


def _pair_port(edge: EdgeWire) -> str | None:
    """The port that joins *edge*'s pair, or None when it has none."""
    block = stored_high_availability(edge)
    port = block.get("interface")
    return port if is_enabled(block) and isinstance(port, str) else None


def _pair_port_after(
    edge: EdgeWire | None, file: Edge, changes: Iterable[FieldChange]
) -> str | None:
    """The port that joins the edge's pair once *changes* are written, if any does."""
    if any(change.path[0] == HIGH_AVAILABILITY_FIELD for change in changes):
        value = file.high_availability
        return value.interface if isinstance(value, ActiveStandby) else None
    return None if edge is None else _pair_port(edge)


def _is_access_after(
    port: str,
    edge: EdgeWire | None,
    before: Mapping[FieldPath, Json],
    changes: Iterable[FieldChange],
    inherited: Callable[[], bool],
) -> bool:
    """Whether *port* is an enabled access port of the edge after the run.

    *inherited* says so for the profile the edge is then on.
    """
    mode = ("overrides", "interfaces", port, "mode")
    after = with_changes(Flat(before, frozenset()), changes).leaves
    if mode in after:
        return after[mode] == "access"
    row = None if edge is None else _own_row(edge, port)
    if row is not None and mode not in before:
        return is_access_row(row)
    return inherited()


def _changed_pairs(
    documents: Documents, seen: Seen, snapshot: Snapshot, changes: _Changes
) -> Iterator[Problem]:
    """Each change of high availability that the edge cannot take as it is."""
    for name, file in documents.edges.items():
        key = ResourceKey("Edge", name)
        wire, reading = snapshot.edges.get(name), seen.get(key)
        changed = any(
            change.path[0] == HIGH_AVAILABILITY_FIELD for change in changes.get(key, ())
        )
        if not changed or wire is None or reading is None or _held(reading):
            continue
        where = documents.files.get(key)
        if (other := other_high_availability(wire)) is not None:
            yield Problem(
                where,
                HIGH_AVAILABILITY_FIELD,
                f"the edge is {other}, which pyvelo does not manage; end that in the"
                f" VCO first, or leave {HIGH_AVAILABILITY_FIELD} out",
            )
            continue
        was = (
            reading.value.high_availability if isinstance(reading.value, Edge) else None
        )
        now = file.high_availability
        if not isinstance(was, ActiveStandby) or not isinstance(now, ActiveStandby):
            continue
        if was.interface != now.interface:
            yield Problem(
                where,
                f"{HIGH_AVAILABILITY_FIELD}.interface",
                f"high availability is on and joined on {was.interface}; {_TURN_OFF},"
                f" move the cable to {now.interface}, then turn it on there",
            )
        if was.unique_lan_mac != now.unique_lan_mac:
            yield Problem(
                where,
                f"{HIGH_AVAILABILITY_FIELD}.unique_lan_mac",
                f"high availability is on; {_TURN_OFF}, then turn it on with the new"
                " value",
            )


def _held(reading: Observation) -> bool:
    """Whether the run leaves the edge's device settings as stored."""
    return holding("Edge", reading.held, "deviceSettings") is not None


def _unfit_ports(
    documents: Documents,
    seen: Seen,
    snapshot: Snapshot,
    changes: _Changes,
    writes: Mapping[str, ProfileWrite],
) -> Iterator[Problem]:
    """Each edge the run writes or moves whose pair's port would not fit after it.

    Counts what the VCO holds, not only the files: what drifted there stays.
    """
    for name, file in documents.edges.items():
        key = ResourceKey("Edge", name)
        reading, edge = seen.get(key), snapshot.edges.get(name)
        moved = is_moved(changes.get(key, ()))
        written = [
            change
            for change in changes.get(key, ())
            if source_of("Edge", binding_field(change.path)) == "deviceSettings"
            and (reading is None or not _held(reading))
        ]
        port = _pair_port_after(edge, file, written)
        if port is None or not (written or moved) or file.profile not in writes:
            continue
        profile = writes[file.profile]
        if _is_access_after(
            port,
            edge,
            {} if reading is None else observed_flat(reading).leaves,
            written,
            lambda profile=profile, file=file, port=port: profile.is_access(
                file.model, port
            ),
        ):
            continue
        override = ("overrides", "interfaces", port)
        if edge is None or _pair_port(edge) != port:
            at: FieldPath = (HIGH_AVAILABILITY_FIELD, "interface")
            message = (
                f"{port} would not be an enabled access port after this run, and a"
                " pair is joined on one, with no WAN link; make it access on the"
                " profile or in overrides.interfaces, and settle what drift reports"
                " for it"
            )
        elif moved:
            at = ("profile",)
            message = (
                f"{port} is not an enabled access port on profile {file.profile};"
                f" {_kept_access(port)}"
            )
        elif any(starts_with(change.path, override) for change in written):
            at, message = override, _kept_access(port)
        else:
            at = (HIGH_AVAILABILITY_FIELD,)
            message = (
                f"{port} joins the edge's pair but is no enabled access port in the"
                " VCO, which refuses every write of the edge's device settings; make"
                f" it one again, or {_TURN_OFF}"
            )
        yield Problem(documents.files.get(key), render_path(at), message)


def high_availability_problems(
    documents: Documents, seen: Seen, snapshot: Snapshot, plan: Plan
) -> list[Problem]:
    """Each change of *plan* that an edge's high availability cannot take."""
    changes = applied_changes(plan)
    writes = profile_writes(documents, seen, snapshot, changes)
    changed = [*_changed_pairs(documents, seen, snapshot, changes)]
    refused = {problem.file for problem in changed}
    return [
        *changed,
        *(
            problem
            for problem in _unfit_ports(documents, seen, snapshot, changes, writes)
            if problem.file not in refused
        ),
    ]
