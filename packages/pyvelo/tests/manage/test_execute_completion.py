from collections.abc import Callable
from dataclasses import replace
from datetime import date
from pathlib import Path
from typing import Final

import pytest
from execute_helpers import (
    LEASE_8,
    U1,
    configuration_named,
    context_for,
    converged,
    record_all,
    record_in,
    run,
    sent_since,
    steps_of,
    store_text,
    u1_applied,
    writes,
)
from fake_vco import UPDATE, FakeVco, held
from fake_vco_behaviours import Row
from fill_helpers import fill, rows_by_name
from json_strings import object_at
from lab_stages import SPOKE_EDGES_STAGE
from lab_vco import RELEASE
from manage_segment_helpers import unreadable_default_rule
from pyvelo.manage import compliance as compliance_module
from pyvelo.manage.completion import (
    CompletionError,
    Decision,
    Inputs,
    WriteKind,
    decide,
)
from pyvelo.manage.execute import execute
from pyvelo.manage.execute_write import build_write
from pyvelo.manage.model import Profile
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.profile import Routed, Segment
from pyvelo.manage.run_report import RunReport
from pyvelo.manage.schedule_io import render_schedule
from pyvelo.manage.state import Completion, ModuleKey
from pyvelo.manage.state_files import opened_store
from pyvelo.manage.state_store import Store
from pyvelo.manage.steps import Write, render_step
from pyvelo.wire.fills import (
    FILLED_MODULES,
    FilledModule,
    blocks_added,
    completed,
    missing,
)
from schedule_documents import DOCS, with_guest_lease, with_profile
from schedule_helpers import HUB, SPOKE
from state_helpers import stored

SPOKE_SETTINGS: Final = ModuleKey(SPOKE, "deviceSettings")
COMPLETED_IN_STAGE: Final[tuple[FilledModule, ...]] = ("deviceSettings", "firewall")
FILLED: Final = {
    ModuleKey(profile, module) for profile in (HUB, SPOKE) for module in FILLED_MODULES
}
FILLS: Final = decide(
    Inputs(
        in_files=True,
        write=WriteKind.ORDINARY,
        recorded=False,
        complies=False,
        completing=False,
    )
)


def module_row(fake: FakeVco, profile: str, which: str = "deviceSettings") -> Row:
    return held(fake, configuration_named(fake, profile), which)


def edit_module(
    fake: FakeVco,
    profile: str,
    edit: Callable[[Row], None],
    module: FilledModule = "deviceSettings",
) -> None:
    fake.store.other_writer(module_row(fake, profile, module)["id"], edit)


def complying_stage() -> FakeVco:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    for profile in (HUB.name, SPOKE.name):
        for module in COMPLETED_IN_STAGE:
            edit_module(
                fake,
                profile,
                lambda row, module=module: row.update(
                    data=completed(module, row["data"], fill())
                ),
                module,
            )
    return fake


def global_segment(row: Row) -> Row:
    return row["data"]["segments"][0]


def completes_lines(report: RunReport) -> list[str]:
    assert report.schedule is not None
    return [
        render_step(s, show_defaults=True)
        for s in report.schedule.steps
        if isinstance(s, Write) and s.completes != ()
    ]


def completed_in(root: Path) -> set[ModuleKey]:
    return set(stored(root).completed)


def lacking(
    fake: FakeVco, profile: str, module: FilledModule
) -> tuple[tuple[str, ...], ...]:
    return missing(module, module_row(fake, profile, module)["data"], fill())


def with_global_segment(profile: Profile, segment: Segment) -> Profile:
    return profile.model_copy(update={"segments": {GLOBAL_SEGMENT: segment}})


async def test_u1_from_empty_completes_each_profile_module_and_then_converges(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    report = await run(fake, DOCS, tmp_path)
    assert report.ok
    assert [line.split(" (")[0] for line in completes_lines(report)] == [
        "write Profile ut1-hub firewall",
        "write Profile ut1-hub device settings",
        "write Profile ut1-hub business policy",
        "write Profile ut1-hub firewall",
        "write Profile ut1-spoke firewall",
        "write Profile ut1-spoke device settings",
        "write Profile ut1-spoke business policy",
        "write Profile ut1-spoke firewall",
    ]
    assert completes_lines(report)[0] == (
        "write Profile ut1-hub firewall (creation settings)"
        " (also adds defaults, as a save in the VCO does)"
    )
    assert completes_lines(report)[2] == (
        "write Profile ut1-hub business policy (also adds defaults, as a save in the"
        " VCO does)"
    )
    for profile in (HUB.name, SPOKE.name):
        for module in FILLED_MODULES:
            assert lacking(fake, profile, module) == ()
    assert completed_in(tmp_path) == FILLED
    assert await converged(fake, DOCS, tmp_path)


async def test_a_new_profiles_cloud_security_is_turned_on_over_the_filled_block(
    tmp_path: Path,
) -> None:
    fake, _ = await u1_applied(tmp_path)
    css = global_segment(module_row(fake, SPOKE.name))["css"]
    assert css["enabled"] is True
    assert css["sites"] == []
    assert css.keys() == {"config", "enabled", "provider", "sites"}


def record_completion(root: Path, completion: Completion) -> None:
    with opened_store(root, DOCS.target.name) as store:
        store.set_completed(SPOKE_SETTINGS, completion)


async def without_snmp(root: Path) -> FakeVco:
    fake = complying_stage()
    edit_module(fake, SPOKE.name, lambda row: row["data"].pop("snmp"))
    edit_module(fake, SPOKE.name, lambda row: row["data"].pop("ha"))
    await record_in(fake, U1, root)
    return fake


async def test_a_write_of_a_read_module_names_the_blocks_it_adds(
    tmp_path: Path,
) -> None:
    fake = await without_snmp(tmp_path)
    report = await run(fake, LEASE_8, tmp_path)
    assert report.ok
    assert completes_lines(report) == [
        (
            "write Profile ut1-spoke device settings (also adds ha, snmp, as a save"
            " in the VCO does)"
        )
    ]
    assert lacking(fake, SPOKE.name, "deviceSettings") == ()
    assert completed_in(tmp_path) == {SPOKE_SETTINGS}


async def test_a_completion_the_table_cannot_decide_is_reported_unsent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def impossible(inputs: Inputs) -> Decision:
        raise CompletionError(f"{inputs}: cannot occur")

    fake = await without_snmp(tmp_path)
    monkeypatch.setattr(compliance_module, "decide", impossible)
    report = await run(fake, LEASE_8, tmp_path)
    assert report.refused is not None
    assert report.refused.endswith("cannot occur")
    assert writes(fake) == []


def recorded_on(day: date) -> Completion:
    return Completion(RELEASE, day, fill().captured)


async def test_a_module_recorded_complete_is_not_filled_again(tmp_path: Path) -> None:
    fake = await without_snmp(tmp_path)
    record_completion(tmp_path, recorded_on(date(2026, 12, 1)))
    report = await run(fake, LEASE_8, tmp_path)
    assert report.ok
    assert UPDATE in writes(fake)
    assert completes_lines(report) == []
    assert lacking(fake, SPOKE.name, "deviceSettings") == (("ha",), ("snmp",))
    assert completed_in(tmp_path) == {SPOKE_SETTINGS}


@pytest.mark.parametrize(
    ("release", "captured"),
    [(RELEASE, None), (RELEASE, date(2026, 12, 16)), ("6.4.0.1", fill().captured)],
)
async def test_a_record_of_another_fill_is_filled_in_an_ordinary_write(
    tmp_path: Path, release: str, captured: date | None
) -> None:
    fake = await without_snmp(tmp_path)
    day = date(2026, 12, 1)
    record_completion(tmp_path, Completion(release, day, captured))
    report = await run(fake, LEASE_8, tmp_path)
    assert report.ok
    assert completes_lines(report) == [
        (
            "write Profile ut1-spoke device settings (also adds ha, snmp, as a save"
            " in the VCO does)"
        )
    ]
    assert lacking(fake, SPOKE.name, "deviceSettings") == ()
    completed = stored(tmp_path).completed
    assert completed[SPOKE_SETTINGS].fill_captured == fill().captured


def without_trusted(row: Row) -> None:
    del row["data"]["models"]["edge6X0"]["routedInterfaces"][0]["trusted"]


async def test_a_routed_row_of_a_module_recorded_complete_is_listed_not_filled(
    tmp_path: Path,
) -> None:
    fake = complying_stage()
    edit_module(fake, SPOKE.name, without_trusted)
    await record_in(fake, U1, tmp_path)
    record_completion(tmp_path, recorded_on(date(2026, 12, 18)))
    report = await run(fake, LEASE_8, tmp_path)
    assert report.ok
    assert UPDATE in writes(fake)
    assert completes_lines(report) == []
    assert lacking(fake, SPOKE.name, "deviceSettings") == (
        ("models", "edge6X0", "routedInterfaces[0]", "trusted"),
    )
    assert (
        "Profile ut1-spoke device settings lacks defaults a save in the VCO adds:"
        " models.routedInterfaces.trusted (1 row)\n"
    ) in rendered(report)


def with_ge1_routed(profile: Profile) -> Profile:
    settings = profile.models["edge6X0"]
    lan = Routed(
        mode="routed",
        role="lan",
        addressing="dhcp",
        advertise=True,
        segment=GLOBAL_SEGMENT,
    )
    interfaces = {**settings.interfaces, "GE1": lan}
    models = {"edge6X0": settings.model_copy(update={"interfaces": interfaces})}
    return profile.model_copy(update={"models": models})


def routed_rows(data: Row) -> dict[str, Row]:
    return rows_by_name(data["models"]["edge6X0"]["routedInterfaces"])


async def test_a_port_made_routed_carries_the_fill_and_a_missing_key_stays() -> None:
    fake = complying_stage()
    edit_module(fake, SPOKE.name, without_trusted)
    store = Store()
    await record_all(fake, U1, store)
    store.set_completed(SPOKE_SETTINGS, recorded_on(date(2026, 12, 18)))
    docs = with_profile(U1, with_ge1_routed(U1.profiles[SPOKE.name]))
    context = await context_for(fake, docs, store)
    assert context.decisions[SPOKE_SETTINGS].listed
    (step,) = (
        s
        for s in steps_of(context, docs)
        if isinstance(s, Write) and s.resource == SPOKE
    )
    rows = routed_rows(build_write(step, context.snapshot, context).data)
    assert rows["GE1"]["l2"]["losDetection"] is False
    assert rows["GE1"]["ospf"]["exclusionRoutes"] == []
    read = module_row(fake, SPOKE.name)["data"]
    (without,) = (
        name for name, row in routed_rows(read).items() if "trusted" not in row
    )
    assert "trusted" not in rows[without]


async def test_a_filled_lan_port_row_gets_what_its_absent_keys_mean() -> None:
    fake = complying_stage()

    def add_lan_port(row: Row) -> None:
        rows = row["data"]["models"]["edge6X0"]["routedInterfaces"]
        kind = {"name": "WLAN1", "type": "wireless", "wanOverlay": "DISABLED"}
        added = {**rows[0], **kind}
        del added["advertise"], added["underlayAccounting"]
        rows.append(added)

    edit_module(fake, SPOKE.name, add_lan_port)
    store = Store()
    await record_all(fake, U1, store)
    context = await context_for(fake, LEASE_8, store)
    context.decisions = {SPOKE_SETTINGS: FILLS}
    write = Write(SPOKE, "deviceSettings", (), "build")
    row = routed_rows(build_write(write, context.snapshot, context).data)["WLAN1"]
    assert (row["advertise"], row["underlayAccounting"]) == (False, True)


GE1_ROUTED_BLOCKS: Final = ", ".join(
    f"models.routedInterfaces.{block}"
    for block in (
        "l2.losDetection",
        "ospf.enableBfd",
        "ospf.exclusionRoutes",
        "v6Detail.addressing.tag",
        "v6Detail.ospf.authentication",
        "v6Detail.ospf.authId",
        "v6Detail.ospf.authPassphrase",
        "v6Detail.ospf.md5Authentication",
        "v6Detail.ospf.exclusionRoutes",
    )
)


async def test_a_filled_write_names_the_blocks_of_a_row_its_put_makes(
    tmp_path: Path,
) -> None:
    fake = await without_snmp(tmp_path)
    docs = with_profile(U1, with_ge1_routed(U1.profiles[SPOKE.name]))
    report = await run(fake, docs, tmp_path)
    assert report.ok
    assert completes_lines(report) == [
        (
            "write Profile ut1-spoke device settings (also adds ha, snmp,"
            f" {GE1_ROUTED_BLOCKS}, as a save in the VCO does)"
        )
    ]
    assert lacking(fake, SPOKE.name, "deviceSettings") == ()


async def test_a_recorded_write_names_only_the_blocks_of_a_row_its_put_makes(
    tmp_path: Path,
) -> None:
    fake = complying_stage()
    edit_module(fake, SPOKE.name, without_trusted)
    await record_in(fake, U1, tmp_path)
    record_completion(tmp_path, recorded_on(date(2026, 12, 18)))
    docs = with_profile(U1, with_ge1_routed(U1.profiles[SPOKE.name]))
    report = await run(fake, docs, tmp_path)
    assert report.ok
    assert completes_lines(report) == [
        (
            f"write Profile ut1-spoke device settings (also adds {GE1_ROUTED_BLOCKS},"
            " as a save in the VCO does)"
        )
    ]
    assert (
        "Profile ut1-spoke device settings lacks defaults a save in the VCO adds:"
        " models.routedInterfaces.trusted (1 row)\n"
    ) in rendered(report)


async def test_a_complete_module_with_no_record_is_written_as_is_and_recorded(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)
    (root / DOCS.target.name / "completed.yaml").unlink()
    before = module_row(fake, SPOKE.name)["data"].keys()
    spoke = with_guest_lease(DOCS.profiles[SPOKE.name], 12)
    report = await run(fake, with_profile(DOCS, spoke), root)
    assert report.ok
    assert UPDATE in writes(fake)
    assert completes_lines(report) == []
    assert module_row(fake, SPOKE.name)["data"].keys() == before
    assert completed_in(root) == {SPOKE_SETTINGS}


async def test_a_filled_write_sends_backhaul_edges_a_segment_lacks() -> None:
    def drop_backhaul_edges(row: Row) -> None:
        del global_segment(row)["vpn"]["backHaulEdges"]

    hub_settings = ModuleKey(HUB, "deviceSettings")
    found: dict[bool, Row] = {}
    for filled in (True, False):
        fake = complying_stage()
        edit_module(fake, HUB.name, drop_backhaul_edges)
        store = Store()
        await record_all(fake, U1, store)
        context = await context_for(fake, U1, store)
        context.decisions = {hub_settings: FILLS} if filled else {}
        done = await execute(
            [Write(HUB, "deviceSettings", (), "build")], context, store
        )
        assert done.stop is None
        found[filled] = global_segment(module_row(fake, HUB.name))["vpn"]
    assert found[True]["backHaulEdges"] == []
    assert "backHaulEdges" not in found[False]


async def test_a_completed_profile_that_stops_stating_cloud_security_reads_as_filled(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)
    spoke = DOCS.profiles[SPOKE.name]
    segment = spoke.segments[GLOBAL_SEGMENT].model_copy(update={"cloud_security": None})
    docs = with_profile(DOCS, with_global_segment(spoke, segment))
    assert (await run(fake, docs, root)).ok
    css = global_segment(module_row(fake, SPOKE.name))["css"]
    assert {k: css[k] for k in ("enabled", "provider", "sites")} == fill().modules[
        "deviceSettings"
    ]["segment"]["css"]
    assert completed_in(root) == FILLED
    assert await converged(fake, docs, root)


async def test_a_completed_profile_that_stops_stating_backhaul_empties_it(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)
    spoke = DOCS.profiles[SPOKE.name]
    stated = spoke.segments[GLOBAL_SEGMENT]
    assert stated.vpn is not None
    vpn = stated.vpn.model_copy(
        update={"hubs": (), "backhaul": (), "conditional_backhaul": False}
    )
    segment = stated.model_copy(update={"vpn": vpn})
    docs = with_profile(DOCS, with_global_segment(spoke, segment))
    assert (await run(fake, docs, root)).ok
    assert global_segment(module_row(fake, SPOKE.name))["vpn"]["backHaulEdges"] == []
    assert completed_in(root) == FILLED
    assert await converged(fake, docs, root)


LISTED: Final = (
    "Profile ut1-hub business policy lacks defaults a save in the VCO adds: qoe\n"
    "Profile ut1-spoke device settings lacks defaults a save in the VCO adds: ha,"
    " snmp\n"
    "2 profile modules lack defaults a save in the VCO adds; a completing run adds"
    " them\n"
)


def rendered(report: RunReport) -> str:
    assert report.schedule is not None
    return render_schedule(report.schedule, show_defaults=True)


async def test_an_ordinary_run_lists_modules_lacking_blocks_and_fills_none(
    tmp_path: Path,
) -> None:
    fake = await without_snmp(tmp_path)
    report = await run(fake, U1, tmp_path)
    assert report.ok
    assert rendered(report) == LISTED
    assert writes(fake) == []
    assert completed_in(tmp_path) == set()


@pytest.mark.parametrize("recorded", [False, True])
async def test_a_completing_run_writes_each_lacking_module_and_records_every_module(
    tmp_path: Path, *, recorded: bool
) -> None:
    fake = await without_snmp(tmp_path)
    if recorded:
        record_completion(tmp_path, recorded_on(date(2026, 12, 1)))
    report = await run(fake, U1, tmp_path, complete=True)
    assert report.ok
    assert rendered(report) == (
        "build\n"
        "  1. write Profile ut1-hub business policy (also adds qoe,"
        " as a save in the VCO does)\n"
        "  2. write Profile ut1-spoke device settings (also adds ha, snmp,"
        " as a save in the VCO does)\n"
    )
    assert writes(fake) == [UPDATE, UPDATE]
    for module in FILLED_MODULES:
        assert lacking(fake, HUB.name, module) == ()
        assert lacking(fake, SPOKE.name, module) == ()
    assert completed_in(tmp_path) == FILLED


@pytest.mark.parametrize("complete", [False, True])
async def test_after_a_completing_run_the_next_plans_nothing_and_lists_nothing(
    tmp_path: Path, *, complete: bool
) -> None:
    fake = await without_snmp(tmp_path)
    assert (await run(fake, U1, tmp_path, complete=True)).ok
    stored, sent = store_text(tmp_path), len(writes(fake))
    report = await run(fake, U1, tmp_path, complete=complete)
    assert report.ok
    assert report.plan is not None
    assert report.plan.resources == ()
    assert rendered(report) == ""
    assert len(writes(fake)) == sent
    assert store_text(tmp_path) == stored


async def test_a_completing_run_over_complying_modules_records_them_unsent(
    tmp_path: Path,
) -> None:
    fake = complying_stage()
    edit_module(fake, HUB.name, lambda row: row["data"].setdefault("snmp", {}))
    hub_qos = module_row(fake, HUB.name, "QOS")
    fake.store.other_writer(hub_qos["id"], lambda row: row["data"].update(qoe={}))
    await record_in(fake, U1, tmp_path)
    report = await run(fake, U1, tmp_path)
    assert rendered(report) == ""
    assert completed_in(tmp_path) == set()
    report = await run(fake, U1, tmp_path, complete=True)
    assert report.ok
    assert rendered(report) == ""
    assert writes(fake) == []
    assert completed_in(tmp_path) == FILLED


async def test_a_completing_run_lists_a_held_module_and_completes_the_rest(
    tmp_path: Path,
) -> None:
    fake = complying_stage()
    edit_module(fake, SPOKE.name, lambda row: row["data"].pop("snmp"))
    for profile in (HUB.name, SPOKE.name):
        fake.store.other_writer(
            module_row(fake, profile, "QOS")["id"],
            lambda row: unreadable_default_rule(row["data"]["segments"][0]),
        )
    await record_in(fake, U1, tmp_path)
    report = await run(fake, U1, tmp_path, complete=True)
    lines = rendered(report).splitlines()
    assert lines[:2] == [
        "build",
        (
            "  1. write Profile ut1-spoke device settings (also adds snmp, as a save"
            " in the VCO does)"
        ),
    ]
    assert lines[-2].startswith(
        "Profile ut1-hub business policy lacks defaults a save in the VCO adds: qoe"
        " (held: "
    )
    assert lines[-1] == (
        "1 profile module lacks defaults a save in the VCO adds; a completing run"
        " leaves held"
        " modules as they are"
    )
    assert writes(fake) == [UPDATE]
    assert lacking(fake, HUB.name, "QOS") == (("qoe",),)
    assert ModuleKey(HUB, "QOS") not in completed_in(tmp_path)


async def test_a_profile_is_stuck_behind_a_held_module_while_another_is_written(
    tmp_path: Path,
) -> None:
    fake = complying_stage()
    fake.store.other_writer(
        module_row(fake, SPOKE.name, "QOS")["id"],
        lambda row: unreadable_default_rule(row["data"]["segments"][0]),
    )
    await record_in(fake, U1, tmp_path)
    spoke = with_guest_lease(U1.profiles[SPOKE.name], 12)
    stated = spoke.segments[GLOBAL_SEGMENT]
    rules = tuple(r for r in stated.business_policy if r.name != "Gaming")
    segment = stated.model_copy(update={"business_policy": rules})
    report = await run(
        fake, with_profile(U1, with_global_segment(spoke, segment)), tmp_path
    )
    assert report.schedule is not None
    assert Write(SPOKE, "deviceSettings", (), "build") in [
        replace(s, changes=()) for s in report.schedule.steps if isinstance(s, Write)
    ]
    assert [s.key for s in report.stuck] == [SPOKE]
    assert not report.ok


async def test_a_completing_run_still_reports_a_profile_stuck_behind_a_held_module(
    tmp_path: Path,
) -> None:
    fake = complying_stage()
    edit_module(fake, SPOKE.name, lambda row: row["data"].pop("snmp"))
    fake.store.other_writer(
        module_row(fake, SPOKE.name, "QOS")["id"],
        lambda row: unreadable_default_rule(row["data"]["segments"][0]),
    )
    await record_in(fake, U1, tmp_path)
    spoke = U1.profiles[SPOKE.name]
    stated = spoke.segments[GLOBAL_SEGMENT]
    rules = tuple(r for r in stated.business_policy if r.name != "Gaming")
    segment = stated.model_copy(update={"business_policy": rules})
    docs = with_profile(U1, with_global_segment(spoke, segment))
    report = await run(fake, docs, tmp_path, complete=True)
    assert [s.key for s in report.stuck] == [SPOKE]
    assert not report.ok
    assert not (tmp_path / DOCS.target.name / "applied.yaml").exists()


async def test_a_firewall_module_lacking_blocks_is_listed_then_completed(
    tmp_path: Path,
) -> None:
    fake = complying_stage()
    edit_module(
        fake,
        SPOKE.name,
        lambda row: row["data"]["services"]["ssh"].pop("allowSelectedIpV6"),
        "firewall",
    )
    await record_in(fake, U1, tmp_path)
    report = await run(fake, U1, tmp_path)
    assert (
        "Profile ut1-spoke firewall lacks defaults a save in the VCO adds:"
        " services.ssh.allowSelectedIpV6"
    ) in rendered(report).splitlines()
    assert writes(fake) == []
    report = await run(fake, U1, tmp_path, complete=True)
    assert report.ok
    assert completes_lines(report) == [
        (
            "write Profile ut1-hub business policy (also adds qoe, as a save in the"
            " VCO does)"
        ),
        (
            "write Profile ut1-spoke firewall"
            " (also adds services.ssh.allowSelectedIpV6, as a save in the VCO does)"
        ),
    ]
    assert lacking(fake, SPOKE.name, "firewall") == ()
    assert ModuleKey(SPOKE, "firewall") in completed_in(tmp_path)


async def test_with_no_fill_a_creation_write_adds_the_settings_but_no_rule_keys(
    tmp_path: Path,
) -> None:
    fake = FakeVco(release="7.0.2.1")
    assert (await run(fake, DOCS, tmp_path)).ok
    data = next(
        sent
        for method, params in sent_since(fake)
        if method == UPDATE
        and "services" in (sent := object_at(params, "_update", "data"))
    )
    assert [".".join(block) for block in blocks_added("firewall", data, fill())] == [
        "segments.outbound.comments",
        "segments.outbound.loggingEnabled",
        "segments.outbound.securityServiceGroup",
    ]
