from collections import Counter
from collections.abc import Iterator
from dataclasses import replace
from ipaddress import IPv4Address

import pytest
from pyvelo.config import schedule as schedule_module
from pyvelo.config import supported
from pyvelo.config.bindings.base import OPERATED
from pyvelo.config.compare import FieldOutcome
from pyvelo.config.load import Documents
from pyvelo.config.model import Edge, Profile, Resource
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.model.edge import Neighbor
from pyvelo.config.plan import plan_offline
from pyvelo.config.problems import Problem
from pyvelo.config.read import Observation, Seen
from pyvelo.config.safety import ScheduleRefused
from pyvelo.config.schedule import schedule
from pyvelo.config.schedule_io import render_schedule
from pyvelo.config.steps import Write, binding_field, source_of
from schedule_documents import DOCS, HUB_1, SEEN, SPOKE, SPOKE_1, SPOKE_2
from schedule_helpers import HUB_AND_SPOKES, planned, refusal, rendered

GOLDEN = HUB_AND_SPOKES.parent / "hub_and_spokes.schedule.txt"


def refused(docs: Documents, seen: Seen) -> ScheduleRefused:
    return refusal(lambda: schedule(planned(docs, seen), docs, seen))


def with_edge(docs: Documents, edge: Edge) -> Documents:
    return replace(docs, edges={**docs.edges, edge.name: edge})


def with_profile(docs: Documents, profile: Profile) -> Documents:
    return replace(docs, profiles={**docs.profiles, profile.name: profile})


def hub_edge_with_a_new_neighbor() -> Edge:
    hub = DOCS.edges[HUB_1.name]
    segment = hub.segments[GLOBAL_SEGMENT]
    assert segment.bgp is not None
    neighbors = {
        **segment.bgp.neighbors,
        IPv4Address("192.0.2.5"): Neighbor(remote_as=65200),
    }
    bgp = segment.bgp.model_copy(update={"neighbors": neighbors})
    segment = segment.model_copy(update={"bgp": bgp})
    return hub.model_copy(update={"segments": {GLOBAL_SEGMENT: segment}})


def test_hub_and_spokes_schedule_matches_golden() -> None:
    result = schedule(plan_offline(DOCS), DOCS, {})
    assert render_schedule(result) == GOLDEN.read_text()
    assert {s.phase for s in result.steps} == {"build"}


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
    assert schedule(planned(DOCS, SEEN), DOCS, SEEN).steps == ()


def test_retiring_everything() -> None:
    docs = replace(DOCS, address_groups={}, profiles={}, edges={})
    assert rendered(schedule(planned(docs, SEEN), docs, SEEN).steps) == [
        "delete Edge ut1-spoke-1",
        "delete Edge ut1-spoke-2",
        "delete Profile ut1-spoke",
        "delete AddressGroup ut1-dc-servers",
        "delete Edge ut1-hub-1",
        "delete Profile ut1-hub",
    ]


def test_held_changes_are_reported_not_scheduled() -> None:
    seen = {**SEEN, HUB_1: Observation(SEEN[HUB_1].value, {("vlans",): "r"})}
    docs = with_edge(DOCS, hub_edge_with_a_new_neighbor())
    result = schedule(planned(docs, seen), docs, seen)
    assert result.steps == ()
    assert result.held
    assert {key for key, _ in result.held} == {HUB_1}
    assert all(c.path[3:5] == ("neighbors", "192.0.2.5") for _, c in result.held)
    assert render_schedule(result).startswith(
        '? Edge ut1-hub-1 segments["Global Segment"].bgp.neighbors["192.0.2.5"]'
    )


def test_a_refused_operation_refuses_the_schedule() -> None:
    docs = with_edge(
        DOCS, DOCS.edges[SPOKE_1.name].model_copy(update={"licence": "pro"})
    )
    error = refused(docs, SEEN)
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
    spoke = DOCS.profiles[SPOKE.name]
    vpn = spoke.segments[GLOBAL_SEGMENT].vpn
    assert vpn is not None
    unlisted = vpn.model_copy(update={"hubs": (), "backhaul": ()})
    segment = spoke.segments[GLOBAL_SEGMENT].model_copy(update={"vpn": unlisted})
    docs = with_profile(
        DOCS, spoke.model_copy(update={"segments": {GLOBAL_SEGMENT: segment}})
    )
    docs = replace(docs, edges={n: e for n, e in docs.edges.items() if n != HUB_1.name})
    assert refused(docs, seen) == ScheduleRefused(
        "refused",
        ("Edge ut1-hub-1: holds what the files cannot state; deleting it is refused",),
    )


def test_unsupported_changes_refuse_the_schedule(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def one_problem(desired: Resource, observed: Resource | None) -> Iterator[Problem]:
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
    result = schedule(planned(docs, seen), docs, seen)
    assert rendered(result.steps) == [
        "write Profile ut1-spoke deviceSettings",
        "write Edge ut1-spoke-1 deviceSettings",
    ]
    assert [(k, c.path, c.reason) for k, c in result.held] == [
        (
            SPOKE_2,
            ("vlans",),
            (
                "not rewritten after Profile ut1-spoke changed:"
                ' segments["Global Segment"].bgp is held: r'
            ),
        )
    ]
