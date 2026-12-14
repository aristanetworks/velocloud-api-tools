from collections.abc import Mapping
from pathlib import Path, PurePosixPath

import pytest
from lab_stages import snapshot
from pyvelo.config.defaults import with_defaults
from pyvelo.config.load import Documents, load_documents
from pyvelo.config.model import ResourceKey
from pyvelo.config.plan import plan_offline
from pyvelo.config.problems import Problem
from pyvelo.config.read import Observation, observed_flat
from pyvelo.config.referrers import foreign_references
from pyvelo.config.safety import ScheduleRefused
from pyvelo.config.schedule import Schedule, schedule
from pyvelo.config.schedule_io import plan_from
from pyvelo.config.steps import Write
from pyvelo.config.validate import check, validate
from pyvelo.core.json import ABSENT
from schedule_helpers import (
    HUB_AND_SPOKES,
    between,
    copy_hub_and_spokes,
    drop,
    edit,
    just_provisioned,
    lines,
    observed,
    stage_read,
    write,
)

type Seen = Mapping[ResourceKey, Observation]

HUB = ResourceKey("Profile", "ut1-hub")
HUB_1 = ResourceKey("Edge", "ut1-hub-1")
SPOKE = ResourceKey("Profile", "ut1-spoke")
SPOKE_1 = ResourceKey("Edge", "ut1-spoke-1")
SPOKE_2 = ResourceKey("Edge", "ut1-spoke-2")
MANAGED_AT_HUB_DESIGNATED = (ResourceKey("AddressGroup", "ut1-dc-servers"), HUB, HUB_1)
SPOKE_FILE = "profiles/ut1-spoke.yaml"
SPOKE_EDGE_FILES = ("edges/ut1-spoke-1.yaml", "edges/ut1-spoke-2.yaml")
GUEST_VLAN = (
    "  guest:\n    vlan_id: 20\n    segment: Global Segment\n"
    "    addressing: {mode: per_edge}\n    dhcp: {mode: server, lease: 4h}\n"
)
LAB_VLAN = GUEST_VLAN.replace("guest", "lab").replace("20", "40").replace("4h", "24h")
PROFILE_WRITE = "write Profile ut1-spoke deviceSettings"
EDGE_WRITES = [f"write Edge {e.name} deviceSettings" for e in (SPOKE_1, SPOKE_2)]


def load(root: Path) -> Documents:
    return check(load_documents(root))


def run(
    docs: Documents,
    recorded: Seen,
    unrecorded: Seen | None = None,
    foreign: Mapping[ResourceKey, frozenset[ResourceKey]] | None = None,
) -> Schedule:
    previous = {key: observed_flat(o) for key, o in recorded.items()}
    seen = {**recorded, **(unrecorded or {})}
    return schedule(plan_from(docs, previous, seen, tuple(seen)), docs, seen, foreign)


def scheduled(before: Documents, after: Documents) -> Schedule:
    p, seen = between(before, after)
    return schedule(p, after, seen)


def holding_spoke_2_vlans(before: Documents, after: Documents) -> Schedule:
    seen = observed(before)
    held = Observation(seen[SPOKE_2].value, {("vlans",): "r"})
    return run(after, {**seen, SPOKE_2: held})


def refused(
    docs: Documents,
    recorded: Seen,
    unrecorded: Seen | None = None,
    foreign: Mapping[ResourceKey, frozenset[ResourceKey]] | None = None,
) -> str:
    with pytest.raises(ScheduleRefused) as caught:
        _ = run(docs, recorded, unrecorded, foreign)
    return str(caught.value)


def without_files(root: Path, *files: str) -> Documents:
    for file in files:
        drop(root, file)
    return load(root)


def add_lab_vlan(root: Path) -> None:
    edit(root, SPOKE_FILE, "models:\n", f"{LAB_VLAN}models:\n")
    edit(root, SPOKE_FILE, "voice]", "voice, lab]")
    for n, file in enumerate(SPOKE_EDGE_FILES, 1):
        old = f"  guest: {{address: 10.{n}.20.1/24}}\n"
        edit(root, file, old, f"{old}  lab: {{address: 10.{n}.40.1/24}}\n")


def remove_guest_vlan(root: Path, profile: str = SPOKE_FILE) -> None:
    edit(root, profile, GUEST_VLAN, "")
    edit(root, profile, "[corp, guest, ", "[corp, ")


def remove_guest_addresses(root: Path, *files: str) -> None:
    for n, file in enumerate(files, 1):
        edit(root, file, f"  guest: {{address: 10.{n}.20.1/24}}\n", "")


def change_corp_vlan_id(root: Path) -> None:
    edit(root, SPOKE_FILE, "vlan_id: 10\n", "vlan_id: 11\n")


def add_spoke_b(root: Path) -> None:
    text = (root / SPOKE_FILE).read_text()
    write(root, "profiles/ut1-spoke-b.yaml", text.replace("ut1-spoke", "ut1-spoke-b"))


def move_spoke_1(root: Path) -> None:
    edit(root, SPOKE_EDGE_FILES[0], "profile: ut1-spoke\n", "profile: ut1-spoke-b\n")


def hub_files(root: Path, profile: str, hub: str, listed: str) -> None:
    text = (HUB_AND_SPOKES / "profiles/ut1-hub.yaml").read_text()
    text = text.replace("vpn: {}", f"vpn: {{hubs: [{listed}]}}")
    write(root, f"profiles/{profile}.yaml", text.replace("ut1-hub", profile))
    edge = (HUB_AND_SPOKES / "edges/ut1-hub-1.yaml").read_text()
    edge = edge.split("segments:")[0].replace("ut1-hub-1", hub)
    write(root, f"edges/{hub}.yaml", edge.replace("ut1-hub", profile))


def only_the_target(tmp_path: Path) -> Path:
    root = tmp_path / "files"
    write(root, "target.yaml", (HUB_AND_SPOKES / "target.yaml").read_text())
    return root


def two_hubs(tmp_path: Path) -> Documents:
    root = only_the_target(tmp_path)
    hub_files(root, "hub-a", "hub-a-1", "hub-b-1")
    hub_files(root, "hub-b", "hub-b-1", "hub-a-1")
    return load(root)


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
    result = run(docs, built, spoke_template())
    assert lines(result) == [
        "write Profile ut1-spoke firewall (creation settings)",
        "enable hub ut1-hub-1 on Profile ut1-spoke (Global Segment)",
        "enable backhaul ut1-hub-1 on Profile ut1-spoke (Global Segment)",
        PROFILE_WRITE,
        "write Profile ut1-spoke QOS",
        "write Profile ut1-spoke firewall",
    ]
    settings = result.steps[3]
    assert isinstance(settings, Write)
    corporate = [c for c in settings.changes if c.path[:2] == ("vlans", "Corporate")]
    assert corporate
    assert all(c.desired is ABSENT for c in corporate)
    ports = {c.path[3] for c in settings.changes if c.path[:1] == ("models",)}
    assert {"GE1", "GE2"} <= ports


def test_adding_a_vlan_writes_the_profile_then_the_edges(
    before: Documents, root: Path
) -> None:
    add_lab_vlan(root)
    assert lines(scheduled(before, load(root))) == [PROFILE_WRITE, *EDGE_WRITES]


def test_removing_a_vlan_is_the_profile_write_alone(
    before: Documents, root: Path
) -> None:
    remove_guest_vlan(root)
    remove_guest_addresses(root, *SPOKE_EDGE_FILES)
    assert lines(scheduled(before, load(root))) == [PROFILE_WRITE]


def test_adding_and_removing_a_vlan_together(before: Documents, root: Path) -> None:
    add_lab_vlan(root)
    remove_guest_vlan(root)
    remove_guest_addresses(root, *SPOKE_EDGE_FILES)
    result = scheduled(before, load(root))
    assert lines(result) == [PROFILE_WRITE, *EDGE_WRITES]
    for step in result.steps[1:]:
        assert isinstance(step, Write)
        assert step.changes
        assert all(c.path[:2] == ("vlans", "lab") for c in step.changes)


def test_adding_a_vlan_skips_an_edge_whose_vlans_are_held(
    before: Documents, root: Path
) -> None:
    add_lab_vlan(root)
    result = holding_spoke_2_vlans(before, load(root))
    assert lines(result) == [PROFILE_WRITE, EDGE_WRITES[0]]
    assert [(k, c.path, c.reason) for k, c in result.held] == [
        (SPOKE_2, ("vlans", name, "address"), "r") for name in ("corp", "guest", "lab")
    ]


def test_vlan_id_change_skips_an_edge_whose_vlans_are_held(
    before: Documents, root: Path
) -> None:
    change_corp_vlan_id(root)
    result = holding_spoke_2_vlans(before, load(root))
    assert lines(result) == [PROFILE_WRITE, EDGE_WRITES[0]]
    assert [(k, c.path, c.reason) for k, c in result.held] == [
        (SPOKE_2, ("vlans", name, "address"), "r") for name in ("corp", "guest")
    ]


def test_vlan_id_change_on_a_trunk_rewrites_the_edges(
    before: Documents, root: Path
) -> None:
    change_corp_vlan_id(root)
    result = scheduled(before, load(root))
    assert lines(result) == [PROFILE_WRITE, *EDGE_WRITES]
    assert [w.changes for w in result.steps[1:] if isinstance(w, Write)] == [(), ()]


def test_moving_an_edge_to_another_profile(root: Path) -> None:
    add_spoke_b(root)
    before = load(root)
    move_spoke_1(root)
    result = scheduled(before, load(root))
    assert lines(result) == [
        "assign Edge ut1-spoke-1 to ut1-spoke-b",
        "write Edge ut1-spoke-1 deviceSettings",
    ]
    assert result.steps[1] == Write(SPOKE_1, "deviceSettings", (), "build")


def test_moving_an_edge_to_a_profile_without_its_vlans_is_refused(root: Path) -> None:
    add_spoke_b(root)
    remove_guest_vlan(root, "profiles/ut1-spoke-b.yaml")
    before = load(root)
    move_spoke_1(root)
    remove_guest_addresses(root, SPOKE_EDGE_FILES[0])
    assert refused(load(root), observed(before)) == (
        "step 1 (assign Edge ut1-spoke-1 to ut1-spoke-b): Edge ut1-spoke-1 vlans"
        " names guest, which Profile ut1-spoke-b vlans lacks after this step"
    )


def test_swapping_a_spoke_profiles_hub(root: Path) -> None:
    hub = (root / "edges/ut1-hub-1.yaml").read_text().replace("2.2/30", "2.6/30")
    write(root, "edges/ut1-hub-2.yaml", hub.replace("ut1-hub-1", "ut1-hub-2"))
    before = load(root)
    edit(root, SPOKE_FILE, "hubs: [ut1-hub-1]", "hubs: [ut1-hub-2]")
    edit(root, SPOKE_FILE, "backhaul: [ut1-hub-1]", "backhaul: [ut1-hub-2]")
    result = scheduled(before, load(root))
    assert lines(result) == [
        "enable hub ut1-hub-2 on Profile ut1-spoke (Global Segment)",
        "enable backhaul ut1-hub-2 on Profile ut1-spoke (Global Segment)",
        PROFILE_WRITE,
        "disable backhaul ut1-hub-1 on Profile ut1-spoke (Global Segment)",
        "disable hub ut1-hub-1 on Profile ut1-spoke (Global Segment)",
    ]
    assert [s.phase for s in result.steps] == [*["build"] * 3, *["remove"] * 2]


def test_two_hubs_listed_on_each_others_profiles(tmp_path: Path) -> None:
    docs = two_hubs(tmp_path)
    profile_writes = [
        f"write Profile {p} {s}"
        for p in ("hub-a", "hub-b")
        for s in ("deviceSettings", "QOS", "firewall")
    ]
    assert lines(schedule(plan_offline(docs), docs, {})) == [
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
        "write Edge hub-a-1 deviceSettings",
        "write Edge hub-b-1 deviceSettings",
    ]


def test_a_hub_on_the_profile_that_lists_it(tmp_path: Path) -> None:
    root = only_the_target(tmp_path)
    hub_files(root, "solo", "solo-1", "solo-1")
    docs = load(root)
    assert lines(schedule(plan_offline(docs), docs, {})) == [
        "create Profile solo",
        "write Profile solo firewall (creation settings)",
        "provision Edge solo-1 on solo (edge6X0, licence lab-licence)",
        "turn device secrets off on Edge solo-1",
        "enable hub solo-1 on Profile solo (Global Segment)",
        "write Profile solo deviceSettings",
        "write Profile solo QOS",
        "write Profile solo firewall",
        "write Edge solo-1 deviceSettings",
    ]


def test_retiring_hubs_that_list_each_other_is_refused(tmp_path: Path) -> None:
    before = two_hubs(tmp_path / "before")
    after = load(only_the_target(tmp_path / "after"))
    assert refused(after, observed(before)) == (
        "step 1 (delete Profile hub-a): Edge hub-a-1 refers to Profile hub-a,"
        " which does not exist after this step"
    )


def test_removing_a_firewall_rule_and_its_address_group(
    before: Documents, root: Path
) -> None:
    rule = (
        "    firewall:\n      - name: block-x\n        match:\n"
        "          destination: {address_group: ut1-dc-servers}\n"
        "        action: deny\n"
    )
    edit(root, SPOKE_FILE, rule, "")
    after = without_files(root, "objects/address-groups/ut1-dc-servers.yaml")
    result = scheduled(before, after)
    assert lines(result) == [
        "write Profile ut1-spoke firewall",
        "delete AddressGroup ut1-dc-servers",
    ]
    assert [s.phase for s in result.steps] == ["remove", "remove"]


def test_an_abandoned_profile_is_deleted(tmp_path: Path) -> None:
    docs = without_spoke_profile(tmp_path)
    result = run(docs, observed(docs), spoke_template())
    assert lines(result) == ["delete Profile ut1-spoke"]
    assert [s.phase for s in result.steps] == ["remove"]


def test_an_abandoned_profile_is_deleted_after_its_abandoned_edges(
    before: Documents, tmp_path: Path
) -> None:
    docs = without_spoke_profile(tmp_path)
    record = Observation(
        just_provisioned(with_defaults(before, {}).edges[SPOKE_1.name]), {}
    )
    result = run(docs, observed(docs), {**spoke_template(), SPOKE_1: record})
    assert lines(result) == ["delete Edge ut1-spoke-1", "delete Profile ut1-spoke"]
    assert [s.phase for s in result.steps] == ["remove", "remove"]


def test_an_edge_file_on_an_abandoned_profile_is_invalid(root: Path) -> None:
    drop(root, SPOKE_FILE)
    drop(root, SPOKE_EDGE_FILES[1])
    assert Problem(
        PurePosixPath(SPOKE_EDGE_FILES[0]),
        "profile",
        "no Profile named ut1-spoke; name one of: ut1-hub",
    ) in validate(load_documents(root))


def test_an_abandoned_profile_under_an_unrecorded_edge_is_refused(
    tmp_path: Path,
) -> None:
    docs = without_spoke_profile(tmp_path)
    foreign = {SPOKE_1: frozenset({SPOKE})}
    assert refused(docs, observed(docs), spoke_template(), foreign) == (
        "step 1 (delete Profile ut1-spoke): Profile ut1-spoke is still used in the"
        " VCO by Edge ut1-spoke-1, which these files do not manage"
    )


def test_an_abandoned_hub_edge_still_listed_is_refused(root: Path) -> None:
    docs = without_files(root, SPOKE_FILE, *SPOKE_EDGE_FILES, "edges/ut1-hub-1.yaml")
    stage = "08-hub-designated"
    hub_1 = {HUB_1: stage_read(stage, HUB_1)}
    foreign = foreign_references(snapshot(stage), MANAGED_AT_HUB_DESIGNATED)
    assert refused(docs, observed(docs), hub_1, foreign) == (
        "step 1 (delete Edge ut1-hub-1): Edge ut1-hub-1 is still used in the VCO"
        " by Profile ut1-spoke, which these files do not manage"
    )
