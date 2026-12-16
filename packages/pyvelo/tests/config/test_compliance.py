from dataclasses import replace
from typing import Final

from execute_helpers import U1
from lab_stages import SPOKE_EDGES_STAGE, snapshot
from lab_vco import RELEASE
from pyvelo.config.completion import Decision, FillAction, Inputs, WriteKind, decide
from pyvelo.config.compliance import (
    Lacking,
    Listed,
    compliance,
    decisions,
    no_op_writes,
    noncomplying,
    release_fill,
    render_compliance,
)
from pyvelo.config.load import Documents
from pyvelo.config.model import ResourceKey
from pyvelo.config.read import Holds
from pyvelo.config.state import EMPTY, ModuleKey
from pyvelo.config.steps import Write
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
    assert no_op_writes((), decided) == ()


def test_a_held_module_is_marked_and_the_count_says_what_a_completing_run_adds() -> (
    None
):
    listed = {
        HUB_QOS: no_write(completing=False),
        ModuleKey(SPOKE, "QOS"): no_write(completing=False),
    }
    qoe: Lacking = {HUB: {"QOS": (("qoe",),)}, SPOKE: {"QOS": (("qoe",),)}}
    found = compliance(RELEASE, listed, qoe, {HUB: {(): OUTSIDE}}, known=True)
    assert render_compliance(found) == (
        f"Profile ut1-hub QOS lacks blocks a UI save adds: qoe (held: {OUTSIDE})\n"
        "Profile ut1-spoke QOS lacks blocks a UI save adds: qoe\n"
        "2 profile modules lack blocks a UI save adds; a completing run adds those"
        " not held\n"
    )


def test_a_listed_module_of_a_profile_not_read_lists_no_paths() -> None:
    unread = ModuleKey(ResourceKey("Profile", "not-read"), "deviceSettings")
    found = compliance(
        RELEASE, {unread: no_write(completing=False)}, {}, {}, known=True
    )
    assert found is not None
    assert found.listed == {unread: Listed((), None)}
    assert render_compliance(found).startswith(
        "Profile not-read deviceSettings lacks blocks a UI save adds: not read yet\n"
    )


def test_a_release_with_no_fill_is_said_once_and_lists_nothing() -> None:
    found = compliance("6.4.0.1", {}, {}, {}, known=False)
    assert release_fill(replace(READ, release="6.4.0.1")) is None
    assert render_compliance(found) == (
        "no fill known for VCO release 6.4.0.1: profile modules are neither checked"
        " nor completed\n"
    )


def test_a_snapshot_not_read_from_a_vco_has_no_compliance() -> None:
    assert release_fill(snapshot(SPOKE_EDGES_STAGE)) is None
    assert compliance(None, {}, {}, {}, known=False) is None
    assert render_compliance(None) == ""


def test_no_op_writes_end_the_build_phase() -> None:
    build = Write(HUB, "firewall", (), "build")
    remove = Write(SPOKE, "firewall", (), "remove")
    assert no_op_writes((build, remove), {HUB_QOS: no_write(completing=True)}) == (
        build,
        Write(HUB, "QOS", (), "build"),
        remove,
    )
