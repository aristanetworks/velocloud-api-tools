from itertools import product
from typing import Final

import pytest
from pyvelo.config.completion import (
    NOTHING,
    ROWS,
    CompletionError,
    Decision,
    FillAction,
    Inputs,
    Record,
    WriteKind,
    decide,
    impossible,
)

BOOLS: Final = (False, True)
EVERY: Final = tuple(
    Inputs(*values) for values in product(BOOLS, WriteKind, BOOLS, BOOLS, BOOLS)
)
POSSIBLE: Final = tuple(inputs for inputs in EVERY if impossible(inputs) is None)

FILLED: Final = Decision(FillAction.IN_WRITE, listed=False, record=Record.COMPLETED)
RECORDED: Final = Decision(FillAction.NONE, listed=False, record=Record.COMPLETED)
LISTED: Final = Decision(FillAction.NONE, listed=True, record=Record.NONE)
NO_OP: Final = Decision(FillAction.NO_OP_WRITE, listed=False, record=Record.COMPLETED)
NO, ORDINARY, NEW = WriteKind.NONE, WriteKind.ORDINARY, WriteKind.CREATION

DECISIONS: Final = (
    ((False, NO, True, False, True), NOTHING),
    ((True, NEW, False, False, False), FILLED),
    ((True, ORDINARY, False, False, True), FILLED),
    ((True, ORDINARY, False, True, False), RECORDED),
    ((True, ORDINARY, True, True, True), NOTHING),
    ((True, ORDINARY, True, False, False), LISTED),
    ((True, ORDINARY, True, False, True), FILLED),
    ((True, NO, True, False, False), LISTED),
    ((True, NO, False, False, True), NO_OP),
    ((True, NO, False, True, True), RECORDED),
    ((True, NO, False, True, False), NOTHING),
    ((True, NO, True, True, True), NOTHING),
)


def test_every_possible_input_matches_exactly_one_row() -> None:
    counts = {inputs: sum(row.matches(inputs) for row in ROWS) for inputs in POSSIBLE}
    assert {inputs: n for inputs, n in counts.items() if n != 1} == {}


def test_no_row_matches_an_impossible_input() -> None:
    impossible_inputs = (inputs for inputs in EVERY if impossible(inputs))
    assert [i for i in impossible_inputs if any(row.matches(i) for row in ROWS)] == []


def test_writes_outside_the_files_and_creations_of_complete_modules_cannot_occur() -> (
    None
):
    outside = {
        Inputs(
            in_files=False,
            write=write,
            recorded=recorded,
            complies=complies,
            completing=completing,
        )
        for write in (ORDINARY, NEW)
        for recorded, complies, completing in product(BOOLS, repeat=3)
    }
    creations = {
        Inputs(
            in_files=True,
            write=NEW,
            recorded=recorded,
            complies=complies,
            completing=completing,
        )
        for recorded, complies in ((True, False), (False, True), (True, True))
        for completing in BOOLS
    }
    assert {inputs for inputs in EVERY if impossible(inputs)} == outside | creations


@pytest.mark.parametrize(("values", "expected"), DECISIONS)
def test_each_case_gets_its_decision(
    values: tuple[bool, WriteKind, bool, bool, bool], expected: Decision
) -> None:
    assert decide(Inputs(*values)) == expected


def test_decide_refuses_an_impossible_input_naming_why() -> None:
    creation_of_a_recorded_module = Inputs(
        in_files=True, write=NEW, recorded=True, complies=False, completing=False
    )
    with pytest.raises(CompletionError, match="creation write of a module recorded"):
        decide(creation_of_a_recorded_module)


def test_only_a_filled_or_no_op_decision_fills() -> None:
    fills = [
        d.fill is not FillAction.NONE
        for d in (NOTHING, FILLED, RECORDED, LISTED, NO_OP)
    ]
    assert fills == [
        False,
        True,
        False,
        False,
        True,
    ]


def test_every_decision_that_fills_records_the_module_completed() -> None:
    assert all(
        row.decision.record is Record.COMPLETED
        for row in ROWS
        if row.decision.fill is not FillAction.NONE
    )
