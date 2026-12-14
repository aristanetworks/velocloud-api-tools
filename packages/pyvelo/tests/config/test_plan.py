import shutil
from pathlib import Path

import pytest
from pyvelo.config.__main__ import main
from pyvelo.config.compare import (
    Action,
    FieldChange,
    FieldOutcome,
    ResourceComparison,
)
from pyvelo.config.flatten import flatten
from pyvelo.config.load import load_documents
from pyvelo.config.model import ResourceKey
from pyvelo.config.plan import Plan, plan_offline, render_plan
from pyvelo.config.validate import check
from pyvelo.core.json import ABSENT, Value

DATA = Path(__file__).parent / "hub_and_spokes"
GOLDEN = Path(__file__).parent / "hub_and_spokes.plan.txt"


def offline_text() -> str:
    return render_plan(plan_offline(check(load_documents(DATA))))


def test_hub_and_spokes_plan_matches_golden() -> None:
    assert offline_text() == GOLDEN.read_text()


def test_offline_plan_creates_every_leaf() -> None:
    documents = check(load_documents(DATA))
    result = plan_offline(documents)
    assert {r.action for r in result.resources} == {Action.CREATE}
    leaves = sum(len(flatten(r).leaves) for _, r in documents.resources())
    assert offline_text().count("\n  + ") == leaves


def test_offline_plan_orders_kinds_then_names() -> None:
    keys = [r.key for r in plan_offline(check(load_documents(DATA))).resources]
    kinds = [k.kind for k in keys]
    assert kinds == sorted(kinds, key=["AddressGroup", "Profile", "Edge"].index)
    assert keys == sorted(
        keys, key=lambda k: (["AddressGroup", "Profile", "Edge"].index(k.kind), k.name)
    )


@pytest.mark.parametrize(
    "line",
    [
        "create Edge ut1-hub-1",
        '  + segments["Global Segment"].bgp.filters.allow-dc = [{"action":"permit","exact":false,"prefix":"10.0.0.0/8"},{"action":"deny","exact":false,"prefix":"0.0.0.0/0"}]',  # noqa: E501
        '  + segments["Global Segment"].vpn.conditional_backhaul = true',
        '  + vlans.voice.addressing = {"address":"172.16.30.1/24","mode":"shared"}',
        '  + segments["Global Segment"].firewall = ["block-x"]',
        '  + vlans.corp.segment = "Global Segment"',
    ],
)
def test_golden_holds_spot_line(line: str) -> None:
    assert line in GOLDEN.read_text().splitlines()


def test_render_plan_symbols() -> None:
    key = ResourceKey("Edge", "e1")

    def change(
        outcome: FieldOutcome, path: str, p: Value, d: Value, o: Value
    ) -> FieldChange:
        return FieldChange((path,), outcome, p, d, o, "why")

    changes = (
        change(FieldOutcome.APPLY, "a", 1, 2, 1),
        change(FieldOutcome.APPLY, "b", 1, ABSENT, 1),
        change(FieldOutcome.DRIFT, "c", 1, 1, {"z": 1, "a": 2}),
        change(FieldOutcome.CONVERGED, "d", 1, 2, 2),
        change(FieldOutcome.CONFLICT, "e", 1, 2, 3),
        change(FieldOutcome.REFUSED, "f", 1, 2, 1),
    )
    result = Plan((ResourceComparison(key, Action.UPDATE, changes, "because"),))
    assert render_plan(result) == (
        "update Edge e1: because\n"
        "  + a = 2\n"
        "  - b (was 1)\n"
        '  ~ c: files 1, VCO {"a":2,"z":1} (held)\n'
        "  = d = 2\n"
        "  ! e: last applied 1, files 2, VCO 3 (held)\n"
        "  x f: why\n"
    )


def test_render_plan_prints_absent() -> None:
    change = FieldChange(("a",), FieldOutcome.DRIFT, 1, 1, ABSENT)
    result = Plan(
        (ResourceComparison(ResourceKey("Edge", "e"), Action.UPDATE, (change,)),)
    )
    assert "files 1, VCO absent (held)" in render_plan(result)


def test_command_reports_problems(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    broken = tmp_path / "docs"
    shutil.copytree(DATA, broken)
    (broken / "edges" / "ut1-hub-1.yaml").write_text(
        "kind: Edge\nname: ut1-hub-1\n: [\n"
    )
    assert main(["plan", str(broken)]) == 1
    assert "ut1-hub-1.yaml" in capsys.readouterr().err


def test_command_prints_plan(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["plan", str(DATA)]) == 0
    assert capsys.readouterr().out == GOLDEN.read_text()


def test_schema_command_prints_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["schema", "Edge"]) == 0
    assert capsys.readouterr().out.startswith("{\n")


def test_schema_rejects_unknown_kind(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stop:
        main(["schema", "Nope"])
    assert stop.value.code == 2
    capsys.readouterr()
