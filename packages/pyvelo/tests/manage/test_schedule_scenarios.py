from pathlib import Path

import pytest
from lab_stages import snapshot
from pyvelo.core.json import ABSENT
from pyvelo.manage.defaults import with_defaults
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.plan import plan_offline
from pyvelo.manage.read import Observation, Seen
from pyvelo.manage.referrers import Foreign, foreign_references
from pyvelo.manage.schedule import Schedule, schedule
from pyvelo.manage.steps import Write
from schedule_documents import SPOKE_PROFILE_SETTINGS, retiring
from schedule_edits import (
    SPOKE_EDGE_FILES,
    SPOKE_FILE,
    add_hub_2,
    add_lab_vlan,
    add_spoke_b,
    change_corp_vlan_id,
    hub_files,
    move_spoke_1,
    only_the_target,
    remove_block_x,
    remove_guest_addresses,
    remove_guest_vlan,
    swap_spoke_hub,
    two_hubs,
    without_files,
)
from schedule_helpers import (
    GROUP,
    HUB,
    HUB_1,
    HUB_AND_SPOKES,
    SPOKE,
    SPOKE_1,
    SPOKE_2,
    copy_hub_and_spokes,
    just_provisioned,
    load,
    observed,
    refusal,
    rendered,
    scheduled,
    stage_read,
)

MANAGED_AT_HUB_DESIGNATED = (GROUP, HUB, HUB_1)
PROFILE_WRITE = "write Profile ut1-spoke device settings"
KEEPING_WRITES = [
    f"write Edge {e.name} device settings"
    " (keeps GE1, GE2 and VLAN 10 until the profile is written)"
    for e in (SPOKE_1, SPOKE_2)
]
EDGE_WRITES = [f"write Edge {e.name} device settings" for e in (SPOKE_1, SPOKE_2)]


def holding_spoke_2_vlans(before: Documents, after: Documents) -> Schedule:
    seen = observed(before)
    held = Observation(seen[SPOKE_2].value, {("vlans",): "r"})
    return scheduled(after, {**seen, SPOKE_2: held})


def refusal_text(
    docs: Documents,
    recorded: Seen,
    unrecorded: Seen | None = None,
    foreign: Foreign | None = None,
) -> str:
    return str(refusal(lambda: scheduled(docs, recorded, unrecorded, foreign)))


def without_spoke_profile(tmp_path: Path) -> Documents:
    root = copy_hub_and_spokes(tmp_path)
    return without_files(root, SPOKE_FILE, *SPOKE_EDGE_FILES)


def spoke_template() -> dict[ResourceKey, Observation]:
    return {SPOKE: stage_read("07-spoke-profile-created", SPOKE)}


@pytest.fixture
def before() -> Documents:
    return load(HUB_AND_SPOKES)


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return copy_hub_and_spokes(tmp_path)


def test_new_profile_drops_vlan_1_and_moves_its_ports_in_one_write(
    root: Path,
) -> None:
    docs = without_files(root, *SPOKE_EDGE_FILES)
    built = {k: o for k, o in observed(docs).items() if k != SPOKE}
    result = scheduled(docs, built, spoke_template())
    assert rendered(result.steps) == SPOKE_PROFILE_SETTINGS
    assert {step.phase for step in result.steps} == {"build"}
    settings = result.steps[3]
    assert isinstance(settings, Write)
    corporate = [c for c in settings.changes if c.path[:2] == ("vlans", "1")]
    assert corporate
    assert all(c.desired is ABSENT for c in corporate)
    ports = {c.path[3] for c in settings.changes if c.path[:1] == ("models",)}
    assert {"GE1", "GE2"} <= ports


def test_adding_a_vlan_writes_the_profile_then_the_edges(
    before: Documents, root: Path
) -> None:
    add_lab_vlan(root)
    assert rendered(scheduled(load(root), observed(before)).steps) == [
        PROFILE_WRITE,
        *EDGE_WRITES,
    ]


def test_removing_a_vlan_is_the_profile_write_alone(
    before: Documents, root: Path
) -> None:
    remove_guest_vlan(root)
    remove_guest_addresses(root, *SPOKE_EDGE_FILES)
    assert rendered(scheduled(load(root), observed(before)).steps) == [PROFILE_WRITE]


def test_adding_and_removing_a_vlan_together(before: Documents, root: Path) -> None:
    add_lab_vlan(root)
    remove_guest_vlan(root)
    remove_guest_addresses(root, *SPOKE_EDGE_FILES)
    result = scheduled(load(root), observed(before))
    assert rendered(result.steps) == [PROFILE_WRITE, *EDGE_WRITES]
    for step in result.steps[1:]:
        assert isinstance(step, Write)
        assert step.changes
        assert all(c.path[:2] == ("vlans", "40") for c in step.changes)


def test_adding_a_vlan_skips_an_edge_whose_vlans_are_held(
    before: Documents, root: Path
) -> None:
    add_lab_vlan(root)
    result = holding_spoke_2_vlans(before, load(root))
    assert rendered(result.steps) == [PROFILE_WRITE, EDGE_WRITES[0]]
    assert [(h.resource, h.change.path, h.change.reason) for h in result.held] == [
        (SPOKE_2, ("vlans", name, leaf), "r")
        for name in ("10", "20", "40")
        for leaf in ("address", "fixed")
    ]


def test_vlan_id_change_skips_an_edge_whose_vlans_are_held(
    before: Documents, root: Path
) -> None:
    change_corp_vlan_id(root)
    result = holding_spoke_2_vlans(before, load(root))
    assert rendered(result.steps) == [KEEPING_WRITES[0], PROFILE_WRITE, EDGE_WRITES[0]]
    assert [(h.resource, h.change.path, h.change.reason) for h in result.held] == [
        (SPOKE_2, ("vlans", name, leaf), "r")
        for name in ("11", "20")
        for leaf in ("address", "fixed")
    ]


def test_vlan_id_change_on_a_trunk_rewrites_the_edges(
    before: Documents, root: Path
) -> None:
    change_corp_vlan_id(root)
    result = scheduled(load(root), observed(before))
    assert rendered(result.steps) == [*KEEPING_WRITES, PROFILE_WRITE, *EDGE_WRITES]
    for n, step in enumerate(result.steps[3:], 1):
        assert isinstance(step, Write)
        stated = {c.path: c.desired for c in step.changes if c.desired is not ABSENT}
        assert stated == {
            ("interfaces", "GE1"): {},
            ("interfaces", "GE2"): {},
            ("vlans", "11", "address"): f"10.{n}.10.1/24",
            ("vlans", "11", "fixed"): [],
        }
        assert step.resent == {
            ("vlans", "20", "address"): f"10.{n}.20.1/24",
            ("vlans", "20", "fixed"): [],
        }


def test_moving_an_edge_to_another_profile(root: Path) -> None:
    add_spoke_b(root)
    before = load(root)
    move_spoke_1(root)
    result = scheduled(load(root), observed(before))
    assert rendered(result.steps) == [
        "assign Edge ut1-spoke-1 to ut1-spoke-b",
        "write Edge ut1-spoke-1 device settings",
    ]
    assert result.steps[1] == Write(
        SPOKE_1,
        "deviceSettings",
        (),
        "build",
        resent={
            ("vlans", "10", "address"): "10.1.10.1/24",
            ("vlans", "10", "fixed"): [],
            ("vlans", "20", "address"): "10.1.20.1/24",
            ("vlans", "20", "fixed"): [],
        },
    )


def test_moving_an_edge_to_a_profile_without_its_vlans_is_refused(root: Path) -> None:
    add_spoke_b(root)
    remove_guest_vlan(root, "profiles/ut1-spoke-b.yaml")
    before = load(root)
    move_spoke_1(root)
    remove_guest_addresses(root, SPOKE_EDGE_FILES[0])
    assert refusal_text(load(root), observed(before)) == (
        "step 1 (assign Edge ut1-spoke-1 to ut1-spoke-b): Edge ut1-spoke-1 vlans"
        " names 20, which Profile ut1-spoke-b vlans lacks after this step"
    )


def test_swapping_a_spoke_profiles_hub(root: Path) -> None:
    add_hub_2(root)
    before = load(root)
    swap_spoke_hub(root)
    result = scheduled(load(root), observed(before))
    assert rendered(result.steps) == [
        "enable hub ut1-hub-2 on Profile ut1-spoke (Global Segment)",
        "enable backhaul ut1-hub-2 on Profile ut1-spoke (Global Segment)",
        PROFILE_WRITE,
    ]
    assert {s.phase for s in result.steps} == {"build"}


def test_two_hubs_listed_on_each_others_profiles(tmp_path: Path) -> None:
    docs = two_hubs(tmp_path)
    profile_writes = [
        f"write Profile {p} {s}"
        for p in ("hub-a", "hub-b")
        for s in ("device settings", "business policy", "firewall")
    ]
    assert rendered(schedule(plan_offline(docs), docs, {}).steps) == [
        "create Profile hub-a",
        "write Profile hub-a firewall (creation settings)",
        "create Profile hub-b",
        "write Profile hub-b firewall (creation settings)",
        "provision Edge hub-a-1 on hub-a (edge6X0, licence lab-licence)",
        "turn device secrets off on Edge hub-a-1",
        "provision Edge hub-b-1 on hub-b (edge6X0, licence lab-licence)",
        "turn device secrets off on Edge hub-b-1",
        "enable hub hub-b-1 on Profile hub-a (Global Segment)",
        *profile_writes[:3],
        "enable hub hub-a-1 on Profile hub-b (Global Segment)",
        *profile_writes[3:],
        "write Edge hub-a-1 device settings",
        "write Edge hub-b-1 device settings",
    ]


def test_a_hub_on_the_profile_that_lists_it(tmp_path: Path) -> None:
    root = only_the_target(tmp_path)
    hub_files(root, "solo", "solo-1", "solo-1")
    docs = load(root)
    assert rendered(schedule(plan_offline(docs), docs, {}).steps) == [
        "create Profile solo",
        "write Profile solo firewall (creation settings)",
        "provision Edge solo-1 on solo (edge6X0, licence lab-licence)",
        "turn device secrets off on Edge solo-1",
        "enable hub solo-1 on Profile solo (Global Segment)",
        "write Profile solo device settings",
        "write Profile solo business policy",
        "write Profile solo firewall",
        "write Edge solo-1 device settings",
    ]


def test_retiring_hubs_that_list_each_other_is_refused(tmp_path: Path) -> None:
    before = two_hubs(tmp_path / "before")
    after = retiring(
        load(only_the_target(tmp_path / "after")),
        *(key for key, _ in before.resources()),
    )
    assert refusal_text(after, observed(before)) == (
        "step 1 (delete Profile hub-a): Edge hub-a-1 profile refers to Profile hub-a,"
        " which does not exist after this step"
    )


def test_removing_a_firewall_rule_and_its_address_group(
    before: Documents, root: Path
) -> None:
    result = scheduled(remove_block_x(root), observed(before))
    assert rendered(result.steps) == [
        "write Profile ut1-spoke firewall",
        "delete AddressGroup ut1-dc-servers",
    ]
    assert [s.phase for s in result.steps] == ["remove", "remove"]


def test_an_abandoned_profile_is_deleted(tmp_path: Path) -> None:
    docs = without_spoke_profile(tmp_path)
    result = scheduled(docs, observed(docs), spoke_template())
    assert rendered(result.steps) == ["delete Profile ut1-spoke"]
    assert [s.phase for s in result.steps] == ["remove"]


def test_an_abandoned_profile_is_deleted_after_its_abandoned_edges(
    before: Documents, tmp_path: Path
) -> None:
    docs = without_spoke_profile(tmp_path)
    record = Observation(
        just_provisioned(with_defaults(before, {}).edges[SPOKE_1.name]), {}
    )
    result = scheduled(docs, observed(docs), {**spoke_template(), SPOKE_1: record})
    assert rendered(result.steps) == [
        "delete Edge ut1-spoke-1",
        "delete Profile ut1-spoke",
    ]
    assert [s.phase for s in result.steps] == ["remove", "remove"]


def test_an_abandoned_profile_under_an_unrecorded_edge_is_refused(
    tmp_path: Path,
) -> None:
    docs = without_spoke_profile(tmp_path)
    foreign: Foreign = {SPOKE_1: frozenset({SPOKE})}
    assert refusal_text(docs, observed(docs), spoke_template(), foreign) == (
        "step 1 (delete Profile ut1-spoke): Profile ut1-spoke is still used in the"
        " VCO by Edge ut1-spoke-1, which these files do not manage"
    )


def test_an_abandoned_hub_edge_still_listed_is_refused(root: Path) -> None:
    docs = without_files(root, SPOKE_FILE, *SPOKE_EDGE_FILES, "edges/ut1-hub-1.yaml")
    stage = "08-hub-designated"
    hub_1 = {HUB_1: stage_read(stage, HUB_1)}
    foreign = foreign_references(snapshot(stage), MANAGED_AT_HUB_DESIGNATED)
    assert refusal_text(docs, observed(docs), hub_1, foreign) == (
        "step 1 (delete Edge ut1-hub-1): Edge ut1-hub-1 is still used in the VCO"
        " by Profile ut1-spoke, which these files do not manage"
    )
