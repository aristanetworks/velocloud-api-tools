import shutil
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Final

import pytest
from change_sets import (
    CHANGES,
    SETS,
    ChangeSet,
    applied_state,
    before_of,
    change_documents,
    change_plan,
    change_schedule,
    sets_in_order,
)
from pyvelo.manage.compare import Action
from pyvelo.manage.load import load_documents
from pyvelo.manage.plan import holds_refusals, render_plan
from pyvelo.manage.schedule_io import render_schedule
from pyvelo.manage.state import State
from pyvelo.manage.validate import check, validate
from schedule_helpers import drop, edit, load, refusal

NAMES: Final = [name for name, _ in sets_in_order()]
SPOKE: Final = PurePosixPath("profiles/ut1-spoke.yaml")
SPOKE_2: Final = PurePosixPath("edges/ut1-spoke-2.yaml")
SPOKE_3: Final = PurePosixPath("edges/ut1-spoke-3.yaml")


def _files(root: Path) -> dict[str, bytes]:
    return {
        str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()
    }


def _state_for(name: str) -> State | None:
    before, _ = change_documents(name)
    return applied_state(before) if name == "u4-2-group-rename" else None


@pytest.fixture
def copied(tmp_path: Path) -> Callable[[str], Path]:
    def copy(name: str) -> Path:
        return Path(shutil.copytree(CHANGES / name, tmp_path / name))

    return copy


@pytest.mark.parametrize("change", SETS, ids=NAMES)
def test_each_set_differs_from_the_last_only_in_its_files(change: ChangeSet) -> None:
    before, after = _files(before_of(change.name)), _files(CHANGES / change.name)
    differing = {
        path
        for path in before.keys() | after.keys()
        if before.get(path) != after.get(path)
    }
    assert differing == change.files


@pytest.mark.parametrize("name", NAMES)
def test_each_set_is_valid(name: str) -> None:
    docs = load_documents(CHANGES / name)
    assert validate(docs) == ()
    assert check(docs) is docs


@pytest.mark.parametrize("name", NAMES)
def test_each_sets_plan_matches_its_golden(name: str) -> None:
    before, after = change_documents(name)
    text = render_plan(change_plan(before, after, _state_for(name)))
    assert text == (CHANGES / f"{name}.plan.txt").read_text()


@pytest.mark.parametrize("name", NAMES)
def test_each_sets_schedule_matches_its_golden(name: str) -> None:
    before, after = change_documents(name)
    text = render_schedule(change_schedule(before, after, _state_for(name)))
    assert text == (CHANGES / f"{name}.schedule.txt").read_text()


def test_u2_without_an_edges_lab_address_is_refused(
    copied: Callable[[str], Path],
) -> None:
    root = copied("u2-1-adds")
    edit(root, SPOKE_2, "  lab: {address: 10.2.40.1/24}\n", "")
    [problem] = validate(load_documents(root))
    assert problem.file == SPOKE_2
    assert problem.location == "vlans.lab"


def test_dropping_a_group_a_rule_uses_is_refused(
    copied: Callable[[str], Path],
) -> None:
    root = copied("u4-3-group-delete")
    edit(
        root,
        SPOKE,
        "      - name: block-x\n",
        "      - name: block-guest-blocked\n"
        "        match:\n"
        "          destination: {address_group: ut1-guest-blocked}\n"
        "        action: deny\n"
        "      - name: block-x\n",
    )
    [problem] = validate(load_documents(root))
    assert problem.file == SPOKE
    assert "ut1-guest-blocked" in problem.message
    assert problem.location == (
        'segments["Global Segment"].firewall.block-guest-blocked'
        ".match.destination.address_group"
    )


def test_spoke_3_dropped_without_retire_is_refused(
    copied: Callable[[str], Path],
) -> None:
    root = copied("u4-3-group-delete")
    drop(root, SPOKE_3)
    before, after = load(CHANGES / "u4-3-group-delete"), load(root)
    found = change_plan(before, after)
    assert holds_refusals(found)
    [refused] = (c for c in found.resources if c.action is Action.REFUSE)
    assert refused.key.label == "Edge ut1-spoke-3"
    assert refused.reason is not None
    assert "retire" in refused.reason
    [problem] = refusal(lambda: change_schedule(before, after)).problems
    assert problem.startswith("Edge ut1-spoke-3")
    assert "retire" in problem
