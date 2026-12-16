import pickle
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

import pytest
from pyvelo.config import steps
from pyvelo.config.bindings.resources_ops import CREATION_CALLS
from pyvelo.config.model import ResourceKey
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.operations.roles import EnableHub
from pyvelo.config.safety import ScheduleRefused
from pyvelo.config.schedule import schedule
from schedule_edits import two_hubs
from schedule_helpers import planned, refusal

REFUSAL = ScheduleRefused(3, ("Edge e refers to Profile p",), "delete Profile p")


@contextmanager
def passing_through() -> Generator[None]:
    yield


def test_a_refusal_raised_through_a_context_manager_stays_a_refusal() -> None:
    with pytest.raises(ScheduleRefused) as caught, passing_through():
        raise REFUSAL
    assert caught.value == REFUSAL


def test_a_refusal_survives_pickling() -> None:
    assert pickle.loads(pickle.dumps(REFUSAL)) == REFUSAL


def test_a_refusal_names_its_step_and_problem() -> None:
    assert str(REFUSAL) == "step 3 (delete Profile p): Edge e refers to Profile p"


def test_a_refusal_at_a_step_without_its_text_names_the_step_alone() -> None:
    assert str(ScheduleRefused(3, ("x", "y"))) == "step 3: x\nstep 3: y"


def test_a_refusal_before_any_step_and_after_the_last() -> None:
    assert str(ScheduleRefused("refused", ("x",))) == "refused: x"
    assert str(ScheduleRefused("end", ("x",))) == "after the last step: x"


def test_a_refusal_is_hashable() -> None:
    same = ScheduleRefused(3, ("Edge e refers to Profile p",), "delete Profile p")
    assert hash(REFUSAL) == hash(same)
    assert {REFUSAL, same} == {REFUSAL}


def test_creates_that_need_each_other_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    others = {"hub-a": "hub-b-1", "hub-b": "hub-a-1"}

    def enable_other(key: ResourceKey) -> EnableHub:
        return EnableHub(key, ResourceKey("Edge", others[key.name]), GLOBAL_SEGMENT)

    monkeypatch.setattr(
        steps, "CREATION_CALLS", {**CREATION_CALLS, "Profile": (enable_other,)}
    )
    docs = two_hubs(tmp_path)
    assert str(refusal(lambda: schedule(planned(docs, {}), docs, {}))) == (
        "refused: Profile hub-a, Profile hub-b, Edge hub-a-1, Edge hub-b-1"
        " each need another of them before their create"
    )
