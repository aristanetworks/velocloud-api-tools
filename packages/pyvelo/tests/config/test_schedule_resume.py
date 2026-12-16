from collections.abc import Sequence
from functools import cache
from typing import Final

import pytest
from pyvelo.config import operations as ops
from pyvelo.config.model import ResourceKey
from pyvelo.config.operations.change import SetDeviceSecretsOff
from pyvelo.config.operations.create import CREATES
from pyvelo.config.operations.roles import EnableBackhaul, EnableHub
from pyvelo.config.plan import plan_offline
from pyvelo.config.read import observed_flat
from pyvelo.config.schedule import Schedule, schedule
from pyvelo.config.schedule_io import plan_from
from pyvelo.config.steps import Call, Step, Write, render_step
from schedule_documents import DOCS, SPOKE_2, SPOKE_PROFILE_SETTINGS, with_edge
from schedule_helpers import (
    just_provisioned,
    observed,
    observed_after,
    planned,
    rendered,
)


@cache
def full() -> tuple[Step, ...]:
    return schedule(plan_offline(DOCS), DOCS, {}).steps


WANTED: Final = {key: observed_flat(o) for key, o in observed(DOCS).items()}
ROLE_CALLS: Final = (EnableHub, EnableBackhaul)


def lines_of(steps: Sequence[Step]) -> set[str]:
    return set(rendered(steps))


def is_call(step: Step, kinds: tuple[type[ops.Operation], ...]) -> bool:
    return isinstance(step, Call) and isinstance(step.operation, kinds)


def created_by(done: Sequence[Step]) -> set[ResourceKey]:
    return {s.resource for s in done if is_call(s, CREATES)}


def recorded_by(done: Sequence[Step]) -> set[ResourceKey]:
    return {
        key
        for key in created_by(done)
        if all(s in done for s in full() if s.resource == key)
    }


def resume(done: Sequence[Step]) -> Schedule:
    created = created_by(done)
    seen = observed_after(done, DOCS)
    previous = {key: WANTED[key] for key in recorded_by(done)}
    return schedule(plan_from(DOCS, previous, seen, tuple(created)), DOCS, seen)


def repeatable(step: Step) -> bool:
    return isinstance(step, Write) or is_call(step, (SetDeviceSecretsOff,))


@pytest.mark.parametrize("k", range(1, 23))
def test_hub_and_spoke_build_resumes_safely_after_every_step(k: int) -> None:
    done = full()[:k]
    resumed = resume(done)
    pending = created_by(done) - recorded_by(done)
    assert len(pending) <= 1
    repeated = [s for s in done if s.resource in pending and repeatable(s)]
    assert rendered(resumed.steps) == rendered(
        s for s in full() if s in repeated or s not in done
    )
    again = [s for s in resumed.steps if render_step(s) in lines_of(done)]
    assert all(
        s.changes == () for s in again if isinstance(s, Write) and not s.creation
    )
    assert not any(
        s.resource in created_by(done) for s in resumed.steps if is_call(s, CREATES)
    )
    assert not any(is_call(s, ROLE_CALLS) and s in done for s in resumed.steps)
    assert not any(s.resource in recorded_by(done) for s in resumed.steps)
    end = observed_after([*done, *resumed.steps], DOCS)
    assert {key: observed_flat(o) for key, o in end.items()} == WANTED


def test_the_build_has_every_step_checked_above() -> None:
    assert len(full()) == 22


def test_a_finished_build_resumes_with_nothing() -> None:
    assert resume(full()).steps == ()


def test_a_finished_build_with_nothing_recorded_repeats_only_unseen_steps() -> None:
    seen = observed_after(full(), DOCS)
    created = created_by(full())
    replanned = plan_from(DOCS, {}, seen, tuple(created))
    assert {c.key for c in replanned.resources} == created
    resumed = schedule(replanned, DOCS, seen)
    assert all(
        repeatable(s) and (not isinstance(s, Write) or s.creation or s.changes == ())
        for s in resumed.steps
    )
    assert not any(is_call(s, (*CREATES, *ROLE_CALLS)) for s in resumed.steps)
    assert lines_of(resumed.steps) == lines_of([s for s in full() if repeatable(s)])


def test_an_edge_read_as_its_file_right_after_provisioning_gets_its_secrets_call() -> (
    None
):
    bare = just_provisioned(DOCS.edges[SPOKE_2.name])
    docs = with_edge(DOCS, bare)
    seen = observed(docs)
    recorded = {k: o for k, o in seen.items() if k != SPOKE_2}
    resumed = schedule(planned(docs, seen, recorded), docs, seen)
    assert rendered(resumed.steps) == [
        "turn device secrets off on Edge ut1-spoke-2",
        "write Edge ut1-spoke-2 deviceSettings",
    ]


def test_a_provision_interrupted_before_its_secrets_call_resumes_with_it() -> None:
    assert rendered(resume(full()[:7]).steps)[:2] == [
        "turn device secrets off on Edge ut1-hub-1",
        "write Edge ut1-hub-1 deviceSettings",
    ]


def test_a_spoke_profile_interrupted_after_its_create_resumes_with_its_settings() -> (
    None
):
    resumed = rendered(resume(full()[:10]).steps)
    assert resumed[: len(SPOKE_PROFILE_SETTINGS)] == SPOKE_PROFILE_SETTINGS
    assert resumed[len(SPOKE_PROFILE_SETTINGS)].startswith("provision Edge ut1-spoke-1")


def test_a_hub_listing_done_resumes_with_the_backhaul_alone() -> None:
    resumed = rendered(resume(full()[:12]).steps)
    assert "enable backhaul ut1-hub-1 on Profile ut1-spoke (Global Segment)" in resumed
    assert not any(line.startswith("enable hub") for line in resumed)
