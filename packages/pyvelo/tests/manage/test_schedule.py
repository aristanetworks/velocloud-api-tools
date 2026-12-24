from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import replace
from pathlib import Path

import pytest
from pyvelo.manage import schedule as schedule_module
from pyvelo.manage import supported
from pyvelo.manage.bindings.base import OPERATED
from pyvelo.manage.compare import Action, FieldOutcome
from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.load import Documents
from pyvelo.manage.model import Resource
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.plan import plan_offline
from pyvelo.manage.problems import Problem
from pyvelo.manage.read import Observation, Seen
from pyvelo.manage.safety import ScheduleRefused
from pyvelo.manage.schedule import Schedule, schedule, schedule_offline
from pyvelo.manage.schedule_io import render_schedule
from pyvelo.manage.steps import HoldCause, Write, binding_field, source_of
from schedule_documents import (
    DEFAULTED,
    DOCS,
    SEEN,
    retiring,
    unlisted,
    with_edge,
    with_new_neighbor,
    with_profile,
)
from schedule_edits import (
    SPOKE_EDGE_FILES,
    SPOKE_FILE,
    change_corp_vlan_id,
    remove_guest_addresses,
)
from schedule_helpers import (
    GROUP,
    HUB_1,
    HUB_AND_SPOKES,
    SPOKE,
    SPOKE_1,
    SPOKE_2,
    copy_hub_and_spokes,
    edit,
    load,
    observed,
    planned,
    refusal,
    rendered,
    scheduled,
)

GOLDEN = HUB_AND_SPOKES.parent / "hub_and_spokes.schedule.txt"


def schedule_refusal(docs: Documents, seen: Seen) -> ScheduleRefused:
    return refusal(lambda: scheduled(docs, seen))


def test_hub_and_spokes_schedule_matches_golden() -> None:
    result = schedule_offline(DOCS)
    assert render_schedule(result) == GOLDEN.read_text()
    assert {s.phase for s in result.steps} == {"build"}


def test_the_offline_schedule_adds_only_completion_to_the_plain_one() -> None:
    offline = schedule_offline(DOCS).steps
    plain = schedule(plan_offline(DOCS), DOCS, {}).steps
    uncompleted = [
        replace(s, completes=()) if isinstance(s, Write) else s for s in offline
    ]
    assert uncompleted == list(plain)
    assert any(isinstance(s, Write) and s.completes is None for s in offline)


def test_every_applied_change_is_in_exactly_one_step() -> None:
    p = plan_offline(DOCS)
    written = Counter(
        (s.resource, c.path)
        for s in schedule(p, DOCS, {}).steps
        if isinstance(s, Write)
        for c in s.changes
    )
    applied = Counter(
        (r.key, c.path)
        for r in p.resources
        for c in r.changes
        if c.outcome is FieldOutcome.APPLY
        and source_of(r.key.kind, binding_field(c.path)) not in {None, *OPERATED}
    )
    assert written == applied
    assert written


def test_nothing_to_do_schedules_nothing() -> None:
    assert scheduled(DOCS, SEEN).steps == ()


def test_retiring_everything() -> None:
    docs = retiring(DOCS, *(key for key, _ in DOCS.resources()))
    assert rendered(scheduled(docs, SEEN).steps) == [
        "delete Edge ut1-spoke-1",
        "delete Edge ut1-spoke-2",
        "delete Profile ut1-spoke",
        "delete AddressGroup ut1-dc-servers",
        "delete Edge ut1-hub-1",
        "delete Profile ut1-hub",
    ]


def test_held_changes_are_reported_not_scheduled() -> None:
    seen = {**SEEN, HUB_1: Observation(SEEN[HUB_1].value, {("vlans",): "r"})}
    docs = with_edge(DOCS, with_new_neighbor(DOCS.edges[HUB_1.name]))
    result = scheduled(docs, seen)
    assert result.steps == ()
    assert result.held
    assert {h.resource for h in result.held} == {HUB_1}
    assert all(h.change.path[3:5] == ("neighbors", "192.0.2.5") for h in result.held)
    neighbor = '? Edge ut1-hub-1 segments["Global Segment"].bgp.neighbors["192.0.2.5"]'
    assert render_schedule(result) == "".join(
        f"{neighbor}.{leaf}: held with vlans: r\n"
        for leaf in ("inbound", "outbound", "remote_as")
    )


def test_a_refused_operation_refuses_the_schedule() -> None:
    docs = with_edge(
        DOCS, DOCS.edges[SPOKE_1.name].model_copy(update={"licence": "pro"})
    )
    error = schedule_refusal(docs, SEEN)
    assert error == ScheduleRefused(
        "refused",
        ("Edge ut1-spoke-1: changing an Edge's licence is not supported yet",),
    )
    assert str(error) == (
        "refused: Edge ut1-spoke-1: changing an Edge's licence is not supported yet"
    )


def test_a_refused_plan_is_not_scheduled(monkeypatch: pytest.MonkeyPatch) -> None:
    def unreachable(*_: object) -> tuple[str, ...]:
        raise AssertionError

    monkeypatch.setattr(schedule_module, "check_steps", unreachable)
    seen = {**SEEN, HUB_1: Observation(SEEN[HUB_1].value, {("vlans",): "r"})}
    docs = retiring(with_profile(DOCS, unlisted(DOCS.profiles[SPOKE.name])), HUB_1)
    assert schedule_refusal(docs, seen) == ScheduleRefused(
        "refused",
        ("Edge ut1-hub-1: holds what the files cannot state; deleting it is refused",),
    )


def test_unsupported_changes_refuse_the_schedule(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def one_problem(
        desired: Resource, observed: Resource | None, *, held: object
    ) -> Iterator[Problem]:
        del held
        if desired.name == SPOKE_1.name and observed is None:
            yield Problem(None, "", "not writable yet")

    monkeypatch.setattr(supported, "unsupported_changes", one_problem)
    assert refusal(lambda: schedule(plan_offline(DOCS), DOCS, {})) == ScheduleRefused(
        "refused", ("Edge ut1-spoke-1: not writable yet",)
    )


def test_a_rewrite_skips_an_edge_whose_module_is_held() -> None:
    spoke = DOCS.profiles[SPOKE.name]
    corp = spoke.vlans["corp"].model_copy(update={"vlan_id": 11})
    docs = with_profile(
        DOCS, spoke.model_copy(update={"vlans": {**spoke.vlans, "corp": corp}})
    )
    held = {("segments", GLOBAL_SEGMENT, "bgp"): "r"}
    seen = {**SEEN, SPOKE_2: Observation(SEEN[SPOKE_2].value, held)}
    result = scheduled(docs, seen)
    assert rendered(result.steps) == [
        "write Profile ut1-spoke device settings",
        "write Edge ut1-spoke-1 device settings",
    ]
    assert [
        (h.resource, h.change.path, h.cause, h.field, h.after, h.change.reason)
        for h in result.held
    ] == [
        (
            SPOKE_2,
            path,
            HoldCause.NOT_REWRITTEN,
            ("segments", GLOBAL_SEGMENT, "bgp"),
            SPOKE,
            "r",
        )
        for path in (("vlans",), ("overrides", "vlans"))
    ]
    assert render_schedule(result).endswith(
        "? Edge ut1-spoke-2 overrides.vlans: not rewritten after Profile ut1-spoke"
        ' changed: segments["Global Segment"].bgp is held: r\n'
    )


def test_an_address_group_left_out_of_the_files_is_removed() -> None:
    docs = DEFAULTED.without((GROUP,))
    actions = {c.key: c.action for c in planned(docs, SEEN).resources}
    assert actions[GROUP] is Action.REMOVE


def edited(
    tmp_path: Path,
    *edits: Callable[[Path], None],
) -> Schedule:
    root = copy_hub_and_spokes(tmp_path)
    before = load(root)
    for change in edits:
        change(root)
    return scheduled(load(root), observed(before))


def edge_writes(result: Schedule) -> dict[str, tuple[str, list[FieldPath]]]:
    return {
        step.resource.name: (step.phase, [c.path for c in step.changes])
        for step in result.steps
        if isinstance(step, Write) and step.resource.kind == "Edge"
    }


def guest_shared(root: Path) -> None:
    text = (root / SPOKE_FILE).read_text()
    at = text.index("  guest:")
    shared = "addressing: {mode: shared, address: 172.16.20.1/24}"
    guest = text[at:].replace("addressing: {mode: per_edge}", shared, 1)
    (root / SPOKE_FILE).write_text(text[:at] + guest)
    remove_guest_addresses(root, *SPOKE_EDGE_FILES)


def test_an_edge_removal_its_profile_rewrites_is_written_in_the_build(
    tmp_path: Path,
) -> None:
    result = edited(tmp_path, guest_shared)
    guest = [("vlans", "guest", "address"), ("vlans", "guest", "fixed")]
    assert edge_writes(result) == {
        SPOKE_1.name: ("build", guest),
        SPOKE_2.name: ("build", guest),
    }


def moved_guest_address(root: Path) -> None:
    edit(
        root,
        SPOKE_EDGE_FILES[0],
        "guest: {address: 10.1.20.1/24}",
        "guest: {address: 10.1.20.9/24}",
    )


def test_a_rewrite_merges_into_the_edges_own_write(tmp_path: Path) -> None:
    result = edited(tmp_path, change_corp_vlan_id, moved_guest_address)
    (write,) = (
        s for s in result.steps if isinstance(s, Write) and s.resource == SPOKE_1
    )
    assert write.phase == "build"
    assert [c.path for c in write.changes] == [("vlans", "guest", "address")]
    assert write.resent[("vlans", "corp", "address")] == "10.1.10.1/24"
