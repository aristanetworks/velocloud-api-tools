import pytest
from pyvelo.engine.findings import Finding, PlanRefused, of_error, of_note, refusals
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.records import DocumentError, Note

UNIT = Path((FieldStep("profiles"), FieldStep("p1")))
WHERE = Path((FieldStep("segments"),))


def test_a_note_and_an_error_map_to_findings() -> None:
    note = Note(WHERE, "ref_row_disagrees", ("deviceSettings:dataCenter", "c1"))
    assert of_note(UNIT, note) == Finding(
        UNIT,
        WHERE,
        "ref_row_disagrees",
        "warning",
        {"names": ["deviceSettings:dataCenter", "c1"]},
    )
    assert of_note(UNIT, Note(WHERE, "close_name")) == Finding(
        UNIT, WHERE, "close_name", "note"
    )
    error = DocumentError(WHERE, "names", {"identity": "SegmentIdentity"})
    assert of_error(UNIT, error) == Finding(
        UNIT, WHERE, "names", "refusal", {"identity": "SegmentIdentity"}
    )


def test_refusals_are_the_findings_that_refuse_in_order() -> None:
    first = Finding(UNIT, WHERE, "a", "refusal")
    second = Finding(UNIT, WHERE, "b", "refusal")
    warned = Finding(UNIT, WHERE, "c", "warning")
    assert refusals((first, warned, second)) == (first, second)


def test_a_refused_plan_carries_its_findings() -> None:
    found = Finding(UNIT, WHERE, "unknown_referent", "refusal", {"ref": "r"})
    with pytest.raises(PlanRefused) as raised:
        raise PlanRefused([found])
    assert raised.value.findings == (found,)


def test_a_finding_is_frozen() -> None:
    found = Finding(UNIT, WHERE, "a", "note")
    with pytest.raises(AttributeError):
        found.rule = "b"  # pyright: ignore[reportAttributeAccessIssue]
