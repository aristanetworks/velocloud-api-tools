from collections.abc import Sequence
from dataclasses import replace
from pathlib import PurePosixPath
from unittest.mock import patch

import pytest
from config_strategies import documents, targets
from drawn_documents import as_documents
from hypothesis import given
from hypothesis import strategies as st
from pyvelo.config.defaults import with_defaults
from pyvelo.config.load import Documents
from pyvelo.config.model import ResourceKey, Target
from pyvelo.config.plan import Plan, plan_offline
from pyvelo.config.read import Seen
from pyvelo.config.safety import ScheduleRefused, check_steps
from pyvelo.config.safety_state import State
from pyvelo.config.schedule import schedule
from pyvelo.config.steps import Step, steps_for
from schedule_documents import DOCS, SPOKE_1
from schedule_helpers import between, observed_flats, outcome
from timing import fastest

type Outcome = tuple[str, ...] | ScheduleRefused
SPOKES_AT_SCALE = 2_000
SCALE_SECONDS = 5.0


def everything(state: State, _key: ResourceKey) -> set[ResourceKey]:
    return set(state.exists)


def unordered_steps(plan: Plan, docs: Documents, observed: Seen) -> list[Step]:
    wanted = dict(docs.resources())
    found = [
        steps_for(c, wanted.get(c.key), observed.get(c.key)) for c in plan.resources
    ]
    return [step for s in found for step in (*s.build, *s.remove)]


def both_checks(
    steps: Sequence[Step],
    plan: Plan,
    docs: Documents,
    observed: Seen,
) -> tuple[Outcome, Outcome]:
    defaulted = with_defaults(docs, observed_flats(observed))

    def run() -> tuple[str, ...]:
        return check_steps(steps, plan, defaulted, observed, {})

    touched = outcome(run)
    with patch.object(State, "touched", everything):
        return touched, outcome(run)


@given(targets(), st.data())
def test_checking_what_a_step_touches_finds_what_checking_everything_finds(
    target: Target, data: st.DataObject
) -> None:
    before = as_documents(target, data.draw(documents()))
    profile = next(iter(before.profiles))
    after = as_documents(target, data.draw(documents(profile_name=profile)))
    for plan, seen in ((plan_offline(after), {}), between(before, after)):
        steps = data.draw(st.permutations(unordered_steps(plan, after, seen)))
        touched, full = both_checks(steps, plan, after, seen)
        assert touched == full


def spokes(count: int) -> Documents:
    base = DOCS.edges[SPOKE_1.name]
    names = [f"spoke-{i:05d}" for i in range(count)]
    return replace(
        DOCS,
        edges={**DOCS.edges, **{n: base.model_copy(update={"name": n}) for n in names}},
        files={
            **DOCS.files,
            **{ResourceKey("Edge", n): PurePosixPath(f"edges/{n}.yaml") for n in names},
        },
    )


@pytest.mark.slow
def test_a_build_at_scale_schedules_in_seconds() -> None:
    docs = spokes(SPOKES_AT_SCALE)
    plan = plan_offline(docs)
    built, seconds = fastest(lambda: schedule(plan, docs, {}), runs=1)
    assert len(built.steps) == 3 * (SPOKES_AT_SCALE + 2) + 16
    assert seconds < SCALE_SECONDS
