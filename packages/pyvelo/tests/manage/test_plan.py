import dataclasses
import shutil
from pathlib import Path
from typing import Final

import pytest
from lab_stages import SPOKE_EDGES_STAGE, snapshot
from lab_vco import LabVco
from pyvelo.core.json import ABSENT, Value
from pyvelo.manage.__main__ import main
from pyvelo.manage.compare import (
    Action,
    FieldChange,
    FieldOutcome,
    ResourceComparison,
)
from pyvelo.manage.defaults import with_defaults
from pyvelo.manage.flatten import Flat, flatten
from pyvelo.manage.life import Life
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.profile import Segment
from pyvelo.manage.plan import Plan, holds_refusals, plan, plan_offline, render_plan
from pyvelo.manage.read import observed_flat, read_snapshot, render_observations
from schedule_documents import DOCS
from schedule_helpers import HUB_AND_SPOKES, lives_of

GOLDEN = Path(__file__).parent / "hub_and_spokes.plan.txt"


def offline_text() -> str:
    return render_plan(plan_offline(DOCS))


def test_hub_and_spokes_plan_matches_golden() -> None:
    assert offline_text() == GOLDEN.read_text()


def test_offline_plan_creates_every_leaf() -> None:
    documents = DOCS
    result = plan_offline(documents)
    assert {r.action for r in result.resources} == {Action.CREATE}
    defaulted = with_defaults(documents, {})
    leaves = sum(len(flatten(r).leaves) for _, r in defaulted.resources())
    assert offline_text().count("\n  + ") == leaves


def test_offline_plan_orders_kinds_then_names() -> None:
    keys = [r.key for r in plan_offline(DOCS).resources]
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
        change(FieldOutcome.HELD, "g", 1, 2, ABSENT),
        change(FieldOutcome.RELEASED, "h", 1, ABSENT, 3),
    )
    result = Plan(
        (ResourceComparison(key, Action.UPDATE, changes, Life.RECORDED, "because"),)
    )
    assert render_plan(result) == (
        "update Edge e1: because\n"
        "  + a = 2\n"
        "  - b (was 1)\n"
        '  ~ c: files 1, VCO {"a":2,"z":1} (held)\n'
        "  = d = 2\n"
        "  ! e: last applied 1, files 2, VCO 3 (held)\n"
        "  x f: why\n"
        "  ? g: why (held)\n"
        "  > h: no longer stated; the VCO keeps 3\n"
    )


def test_render_plan_prints_absent() -> None:
    change = FieldChange(("a",), FieldOutcome.DRIFT, 1, 1, ABSENT)
    result = Plan(
        (
            ResourceComparison(
                ResourceKey("Edge", "e"), Action.UPDATE, (change,), Life.RECORDED
            ),
        )
    )
    assert "files 1, VCO absent (held)" in render_plan(result)


def test_render_plan_drift_and_converged_headers() -> None:
    change = FieldChange(("a",), FieldOutcome.DRIFT, 1, 1, 2)
    result = Plan(
        (
            ResourceComparison(
                ResourceKey("Edge", "x"), Action.DRIFT, (change,), Life.RECORDED
            ),
            ResourceComparison(
                ResourceKey("Edge", "y"), Action.CONVERGED, (), Life.RECORDED
            ),
        )
    )
    assert render_plan(result) == (
        "drift Edge x\n  ~ a: files 1, VCO 2 (held)\nconverged Edge y\n"
    )


@pytest.mark.parametrize(
    ("action", "outcome", "held"),
    [
        (Action.REFUSE, FieldOutcome.APPLY, True),
        (Action.DRIFT, FieldOutcome.CONFLICT, True),
        (Action.UPDATE, FieldOutcome.CONFLICT, True),
        (Action.DRIFT, FieldOutcome.DRIFT, False),
        (Action.UPDATE, FieldOutcome.APPLY, False),
        (Action.MISSING, None, True),
    ],
)
def test_holds_refusals(
    action: Action,
    outcome: FieldOutcome | None,
    held: bool,  # noqa: FBT001 (parametrized flag)
) -> None:
    changes = () if outcome is None else (FieldChange(("a",), outcome, 1, 2, 3),)
    other = ResourceComparison(
        ResourceKey("Edge", "a"), Action.CREATE, (), Life.TO_CREATE
    )
    result = Plan(
        (
            other,
            ResourceComparison(
                ResourceKey("Edge", "b"), action, changes, Life.RECORDED
            ),
        )
    )
    assert holds_refusals(result) is held


def test_holds_refusals_on_an_empty_plan() -> None:
    assert not holds_refusals(Plan(()))


def test_command_reports_problems(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    broken = tmp_path / "docs"
    shutil.copytree(HUB_AND_SPOKES, broken)
    (broken / "edges" / "ut1-hub-1.yaml").write_text(
        "kind: Edge\nname: ut1-hub-1\n: [\n"
    )
    assert main(["plan", str(broken)]) == 1
    assert "ut1-hub-1.yaml" in capsys.readouterr().err


def test_command_prints_plan(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["plan", str(HUB_AND_SPOKES)]) == 0
    assert capsys.readouterr().out == GOLDEN.read_text()


def test_command_exits_3_when_the_plan_holds_refusals(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    refused = ResourceComparison(
        ResourceKey("Edge", "e"), Action.REFUSE, (), Life.RECORDED, "why"
    )
    monkeypatch.setattr(
        "pyvelo.manage.__main__.plan_offline", lambda _: Plan((refused,))
    )
    assert main(["plan", str(HUB_AND_SPOKES)]) == 3
    assert capsys.readouterr().out == "refuse Edge e: why\n"


def test_schema_command_prints_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["schema", "Edge"]) == 0
    assert capsys.readouterr().out.startswith("{\n")


def test_schema_rejects_unknown_kind(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stop:
        main(["schema", "Nope"])
    assert stop.value.code == 2
    capsys.readouterr()


ROUTED: Final = "models.routedInterfaces."
V6_LISTS: Final = tuple(
    f"services.{service}.allowSelectedIpV6" for service in ("ssh", "snmp", "localUi")
)


def lacks(module: str, *blocks: str) -> str:
    return (
        f"Profile {module} lacks defaults a save in the VCO adds: {', '.join(blocks)}\n"
    )


STAGE_18_LACKS: Final = (
    lacks(
        "ut1-hub device settings",
        *(
            ROUTED + block
            for block in (
                "multicast (5 rows)",
                "trusted (5 rows)",
                "rpf (5 rows)",
                "evdslModemAttached (5 rows)",
                "radiusAuthentication (5 rows)",
                "advertise (5 rows)",
                "underlayAccounting (5 rows)",
                "l2.losDetection (6 rows)",
                "l2.probeInterval (5 rows)",
                "ospf.exclusionRoutes (8 rows)",
                "ospf.enableBfd (6 rows)",
                "v6Detail.clientPrefixDelegation (5 rows)",
                "v6Detail.addressing.interfaceAddress (5 rows)",
                "v6Detail.addressing.tag (6 rows)",
                "v6Detail.addressing.tagLogicalId (5 rows)",
                "v6Detail.ospf.authentication (8 rows)",
                "v6Detail.ospf.authId (8 rows)",
                "v6Detail.ospf.authPassphrase (8 rows)",
                "v6Detail.ospf.md5Authentication (8 rows)",
                "v6Detail.ospf.exclusionRoutes (8 rows)",
            )
        ),
    )
    + lacks("ut1-hub business policy", "qoe")
    + lacks(
        "ut1-hub firewall",
        "atp_enabled",
        "etm",
        "firewall_logging_enabled",
        "networkProtectionSettings",
        "networkProtectionSettingsV6",
        "securityFeatures",
        "statefulFirewallSettings",
        "statefulFirewallSettingsV6",
        "stateful_firewall_enabled",
        "syslog_forwarding",
        "services.icmp",
        *V6_LISTS,
        "segments.outbound.comments (1 row)",
        "segments.outbound.loggingEnabled (1 row)",
        "segments.outbound.securityServiceGroup (1 row)",
    )
    + lacks(
        "ut1-spoke device settings",
        *(
            ROUTED + block
            for block in (
                "multicast (6 rows)",
                "trusted (6 rows)",
                "rpf (6 rows)",
                "evdslModemAttached (6 rows)",
                "radiusAuthentication (6 rows)",
                "advertise (6 rows)",
                "underlayAccounting (6 rows)",
                "l2.losDetection (6 rows)",
                "l2.probeInterval (6 rows)",
                "ospf.enableBfd (6 rows)",
                "ospf.exclusionRoutes (6 rows)",
                "v6Detail.clientPrefixDelegation (6 rows)",
                "v6Detail.addressing.interfaceAddress (6 rows)",
                "v6Detail.addressing.tag (6 rows)",
                "v6Detail.addressing.tagLogicalId (6 rows)",
                "v6Detail.ospf.authentication (6 rows)",
                "v6Detail.ospf.authId (6 rows)",
                "v6Detail.ospf.authPassphrase (6 rows)",
                "v6Detail.ospf.md5Authentication (6 rows)",
                "v6Detail.ospf.exclusionRoutes (6 rows)",
            )
        ),
    )
    + lacks("ut1-spoke firewall", *V6_LISTS, "segments.outbound.loggingEnabled (1 row)")
    + (
        "5 profile modules lack defaults a save in the VCO adds; a completing run"
        " adds them\n"
    )
)


@pytest.mark.parametrize(
    ("stage", "status", "compliance"),
    [("01-address-group", 0, ""), ("18-spoke2-guest-override", 0, STAGE_18_LACKS)],
)
def test_observe_command_prints_observations_and_compliance(
    stage: str, status: int, compliance: str, capsys: pytest.CaptureFixture[str]
) -> None:
    observations = read_snapshot(snapshot(stage))
    assert any(o.held for o in observations.values()) is (status == 4)
    assert (
        main(
            ["observe", str(HUB_AND_SPOKES), "--show-defaults"],
            client=LabVco(stage).client(),
        )
        == status
    )
    assert capsys.readouterr().out == render_observations(observations) + compliance


def test_observe_command_counts_the_defaults_a_profile_lacks(
    capsys: pytest.CaptureFixture[str],
) -> None:
    vco = LabVco("18-spoke2-guest-override")
    assert main(["observe", str(HUB_AND_SPOKES)], client=vco.client()) == 0
    assert [
        line for line in capsys.readouterr().out.splitlines() if " lacks " in line
    ] == [
        f"Profile {settings} a save in the VCO adds"
        for settings in (
            "ut1-hub device settings lacks 20 defaults",
            "ut1-hub business policy lacks 1 default",
            "ut1-hub firewall lacks 17 defaults",
            "ut1-spoke device settings lacks 20 defaults",
            "ut1-spoke firewall lacks 4 defaults",
        )
    ]


def test_observe_command_refuses_another_enterprise(
    capsys: pytest.CaptureFixture[str],
) -> None:
    vco = LabVco(SPOKE_EDGES_STAGE, enterprise="another")
    assert main(["observe", str(HUB_AND_SPOKES)], client=vco.client()) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "'another', not 'example'" in captured.err


def test_observe_command_reports_problems(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    broken = tmp_path / "docs"
    shutil.copytree(HUB_AND_SPOKES, broken)
    (broken / "target.yaml").unlink()
    vco = LabVco(SPOKE_EDGES_STAGE)
    assert main(["observe", str(broken)], client=vco.client()) == 1
    assert "target.yaml" in capsys.readouterr().err
    assert vco.calls == []


def test_observe_command_needs_credentials(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("VCO_HOST", raising=False)
    monkeypatch.delenv("VCO_TOKEN", raising=False)
    assert main(["observe", str(HUB_AND_SPOKES)]) == 1
    assert "VCO_HOST and VCO_TOKEN" in capsys.readouterr().err


def test_plan_passes_held_paths_per_resource() -> None:
    documents = DOCS
    edge = ResourceKey("Edge", "ut1-spoke-1")
    now = {key: flatten(r) for key, r in documents.resources()}
    path = next(p for p in now[edge].leaves if p[0] == "vlans")
    old = Flat({**now[edge].leaves, path: "old"}, now[edge].fixed)
    before = {**now, edge: old}
    lives = lives_of(documents, before.keys(), before.keys(), before.keys())
    free = plan(documents, before, before, (), lives=lives)
    held = plan(
        documents, before, before, (), held={edge: {("vlans",): "r"}}, lives=lives
    )
    [free_edge] = [c for c in free.resources if c.key == edge]
    [held_edge] = [c for c in held.resources if c.key == edge]
    assert (free_edge.action, held_edge.action) == (Action.UPDATE, Action.DRIFT)
    assert [(c.path, c.outcome, c.reason) for c in held_edge.changes] == [
        (path, FieldOutcome.HELD, "r")
    ]


def test_plan_removes_an_abandoned_create() -> None:
    documents = DOCS
    spoke = ResourceKey("Profile", "ut1-spoke")
    names = {"ut1-spoke-1", "ut1-spoke-2"}
    kept = dataclasses.replace(
        documents,
        profiles={n: p for n, p in documents.profiles.items() if n != "ut1-spoke"},
        edges={n: e for n, e in documents.edges.items() if n not in names},
    )
    flats = {key: flatten(r) for key, r in kept.resources()}
    created = observed_flat(read_snapshot(snapshot("07-spoke-profile-created"))[spoke])
    observed = {**flats, spoke: created}
    lives = lives_of(kept, flats.keys(), observed.keys(), observed.keys())
    result = plan(kept, flats, observed, {spoke}, lives=lives)
    assert render_plan(result).splitlines()[0] == (
        "remove Profile ut1-spoke:"
        " created by an unfinished run and no longer in the files; deleted"
    )
    assert [c.key for c in result.resources] == [spoke]


def test_a_plan_sorts_digits_as_numbers() -> None:
    spoke = DOCS.profiles["ut1-spoke"]
    segments = {**spoke.segments, "10": Segment(), "2": Segment()}
    changed = spoke.model_copy(update={"segments": segments})
    docs = dataclasses.replace(DOCS, profiles={**DOCS.profiles, spoke.name: changed})
    text = render_plan(plan_offline(docs))
    assert text.index("  + segments.2") < text.index("  + segments.10")
