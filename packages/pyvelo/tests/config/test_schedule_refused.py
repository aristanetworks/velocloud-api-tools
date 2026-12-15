import pickle
from collections.abc import Generator
from contextlib import contextmanager

import pytest
from pyvelo.config.safety import ScheduleRefused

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
