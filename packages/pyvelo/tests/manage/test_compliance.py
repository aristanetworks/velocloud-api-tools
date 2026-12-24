from dataclasses import replace
from typing import Final

from execute_helpers import U1
from fill_helpers import fill
from lab_stages import SPOKE_EDGES_STAGE, snapshot
from lab_vco import RELEASE
from pyvelo.manage.completion import Decision, FillAction, Inputs, WriteKind, decide
from pyvelo.manage.compliance import (
    Lacking,
    compliance,
    decisions,
    no_op_writes,
    noncomplying,
    release_fill,
    render_compliance,
)
from pyvelo.manage.load import Documents
from pyvelo.manage.read import Holds
from pyvelo.manage.state import EMPTY, ModuleKey
from pyvelo.manage.steps import Write
from pyvelo.wire.fills import LackedBlock, newest_fill
from schedule_helpers import HUB, SPOKE

READ: Final = replace(snapshot(SPOKE_EDGES_STAGE), release=RELEASE)
HUB_QOS: Final = ModuleKey(HUB, "QOS")
OUTSIDE: Final = "changed outside the run"


def no_write(*, completing: bool) -> Decision:
    return decide(
        Inputs(
            in_files=True,
            write=WriteKind.NONE,
            recorded=False,
            complies=False,
            completing=completing,
        )
    )


def completing(documents: Documents, holds: Holds) -> dict[ModuleKey, Decision]:
    fill = release_fill(READ)
    assert fill is not None
    return decisions(
        READ,
        documents,
        EMPTY,
        (),
        fill=fill,
        lacking=noncomplying(READ, fill),
        holds=holds,
        completing=True,
    )


def test_a_completing_run_lists_a_module_the_read_holds_and_does_not_write_it() -> None:
    free = completing(U1, {})[HUB_QOS]
    held = completing(U1, {HUB: {(): OUTSIDE}})[HUB_QOS]
    assert free.fill is FillAction.NO_OP_WRITE
    assert not free.listed
    assert held.fill is FillAction.NONE
    assert held.listed


def test_a_completing_run_writes_no_profile_outside_the_files() -> None:
    decided = completing(U1.without((HUB,)), {})
    assert decided[HUB_QOS].fill is FillAction.NONE
    assert not decided[HUB_QOS].listed
    assert HUB not in {step.resource for step in no_op_writes((), decided)}


def test_a_held_module_is_marked_and_the_count_says_what_a_completing_run_adds() -> (
    None
):
    listed = {
        HUB_QOS: no_write(completing=False),
        ModuleKey(SPOKE, "QOS"): no_write(completing=False),
    }
    lacks = (LackedBlock(("qoe",), None),)
    qoe: Lacking = {HUB: {"QOS": lacks}, SPOKE: {"QOS": lacks}}
    found = compliance(RELEASE, listed, qoe, {HUB: {(): OUTSIDE}}, fill=fill())
    assert render_compliance(found, show_defaults=True) == (
        "Profile ut1-hub business policy lacks defaults a save in the VCO adds: qoe"
        f" (held: {OUTSIDE})\n"
        "Profile ut1-spoke business policy lacks defaults a save in the VCO adds: qoe\n"
        "2 profile modules lack defaults a save in the VCO adds; a completing run"
        " adds those"
        " not held\n"
    )


def test_a_modules_missing_defaults_are_counted_unless_their_names_are_asked_for() -> (
    None
):
    lacks = (LackedBlock(("ha",), None), LackedBlock(("lan", "ospf"), 5))
    lacking: Lacking = {
        HUB: {"QOS": lacks[:1]},
        SPOKE: {"deviceSettings": lacks},
    }
    listed = {
        HUB_QOS: no_write(completing=False),
        ModuleKey(SPOKE, "deviceSettings"): no_write(completing=False),
    }
    found = compliance(RELEASE, listed, lacking, {}, fill=fill())
    count = (
        "2 profile modules lack defaults a save in the VCO adds; a completing run adds"
        " them\n"
    )
    assert render_compliance(found) == (
        "Profile ut1-hub business policy lacks 1 default a save in the VCO adds\n"
        "Profile ut1-spoke device settings lacks 2 defaults a save in the VCO adds\n"
        f"{count}"
    )
    assert render_compliance(found, show_defaults=True) == (
        "Profile ut1-hub business policy lacks defaults a save in the VCO adds: ha\n"
        "Profile ut1-spoke device settings lacks defaults a save in the VCO adds: ha,"
        " lan.ospf (5 rows)\n"
        f"{count}"
    )


def test_a_release_with_no_fill_is_said_once_and_lists_nothing() -> None:
    found = compliance("6.4.0.1", {}, {}, {}, fill=None)
    assert release_fill(replace(READ, release="6.4.0.1")) is None
    assert render_compliance(found) == (
        "no fill known for VCO release 6.4.0.1: profile modules are neither checked"
        " nor completed\n"
    )


def test_a_snapshot_not_read_from_a_vco_uses_the_newest_fill_and_lists_nothing() -> (
    None
):
    assert release_fill(snapshot(SPOKE_EDGES_STAGE)) is newest_fill()
    assert compliance(None, {}, {}, {}, fill=newest_fill()) is None
    assert render_compliance(None) == ""


def test_no_op_writes_end_the_build_phase() -> None:
    build = Write(HUB, "firewall", (), "build")
    remove = Write(SPOKE, "firewall", (), "remove")
    assert no_op_writes((build, remove), {HUB_QOS: no_write(completing=True)}) == (
        build,
        Write(HUB, "QOS", (), "build"),
        remove,
    )


def test_no_op_writes_follow_the_order_of_the_compliance_lines() -> None:
    spoke_qos, hub_settings = ModuleKey(SPOKE, "QOS"), ModuleKey(HUB, "deviceSettings")
    decided = {k: no_write(completing=True) for k in (spoke_qos, HUB_QOS, hub_settings)}
    assert no_op_writes((), decided) == tuple(
        Write(k.resource, k.module, (), "build")
        for k in (hub_settings, HUB_QOS, spoke_qos)
    )
