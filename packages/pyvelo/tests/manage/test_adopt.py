from pathlib import Path, PurePosixPath
from typing import Final

import pytest
import yaml
from adopt_helpers import recorded_as_converged
from execute_helpers import (
    built_then_edited,
    converged,
    edge_configuration,
    edit_corp_address,
    ids_of,
    rename_group,
    run,
    store_text,
    u1_applied,
    writes,
)
from fake_vco import FakeVco, held
from fake_vco_ui import ui_rename_profile
from fill_helpers import row_named
from pyvelo.core.json import ABSENT, Json, Value, is_dict
from pyvelo.manage.adopt import Adopted, adopt
from pyvelo.manage.adopt_edits import adopted_edits, with_references_renamed
from pyvelo.manage.bindings.override_rows import override_row
from pyvelo.manage.compare import same_value
from pyvelo.manage.flatten import FieldPath, flatten, starts_with
from pyvelo.manage.load import Documents, document_files, folder_of
from pyvelo.manage.model import Profile, ResourceKey
from pyvelo.manage.model.common import GLOBAL_SEGMENT, NAME, RENAMED_FROM
from pyvelo.manage.model.edge_overrides import RoutedLanOverride
from pyvelo.manage.model.policy import BusinessPolicyRule
from pyvelo.manage.model.profile import FirewallRule
from pyvelo.manage.model.vlan import Vlan
from pyvelo.manage.run_report import RunReport, render_report
from pyvelo.manage.selection import Named, SelectionRefused
from pyvelo.manage.yaml_write import WriteRefused
from schedule_documents import DOCS, leaving, retiring, with_guest_lease
from schedule_helpers import (
    GROUP,
    HUB,
    HUB_1,
    SPOKE,
    SPOKE_1,
    SPOKE_2,
    copy_hub_and_spokes,
    edit,
    load,
    renamed,
    write,
)
from state_helpers import stored
from vlan_override_helpers import (
    edge_device_settings,
    spoke_2_networks,
    spoke_profile_family,
    stated,
)
from yaml_files import write_yaml

ADDRESS: Final = ("vlans", "10", "address")
DHCP: Final = ("vlans", "20", "dhcp")
SPOKE_FILE: Final = PurePosixPath("profiles/ut1-spoke.yaml")
SPOKE_1_FILE: Final = PurePosixPath("edges/ut1-spoke-1.yaml")
SPOKE_2_FILE: Final = PurePosixPath("edges/ut1-spoke-2.yaml")
POLICY: Final = ("segments", GLOBAL_SEGMENT, "business_policy")


async def adopted(
    fake: FakeVco, docs: Documents, folder: Path, state: Path, *named: Named
) -> Adopted:
    sent, given = len(writes(fake)), stored(state)
    result = await adopt(
        docs, fake.client(), given, named, directory=folder, version=lambda: "v"
    )
    assert len(writes(fake)) == sent
    assert given == stored(state)
    assert isinstance(result, Adopted)
    return result


async def test_adopting_drift_writes_the_vcos_value_into_the_files(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    edit_corp_address(fake, edge_configuration(fake, state, SPOKE_2), "10.2.10.5")
    before = (folder / SPOKE_2_FILE).read_text()
    result = await adopted(fake, DOCS, folder, state, Named(SPOKE_2, ADDRESS))
    assert result.files == {SPOKE_2_FILE: (ADDRESS,)}
    assert (folder / SPOKE_2_FILE).read_text() == before.replace(
        "10: {address: 10.2.10.1/24}", "10: {address: 10.2.10.5/24}"
    )
    stored = await recorded_as_converged(fake, folder, state, SPOKE_2, ADDRESS)
    assert stored == "10.2.10.5/24"


async def test_adopting_a_conflict_writes_the_vcos_value_over_the_files_change(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    edit(folder, SPOKE_2_FILE, "10.2.10.1/24", "10.2.10.9/24")
    edit_corp_address(fake, edge_configuration(fake, state, SPOKE_2), "10.2.10.5")
    docs = load(folder)
    assert not (await run(fake, docs, state)).ok
    before = (folder / SPOKE_2_FILE).read_text()
    result = await adopted(fake, docs, folder, state, Named(SPOKE_2))
    assert result.files == {SPOKE_2_FILE: (ADDRESS,)}
    assert (folder / SPOKE_2_FILE).read_text() == before.replace(
        "10.2.10.9/24", "10.2.10.5/24"
    )
    stored = await recorded_as_converged(fake, folder, state, SPOKE_2, ADDRESS)
    assert stored == "10.2.10.5/24"


async def test_adopting_a_ui_made_lan_port_states_what_differs(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    family = spoke_profile_family(fake, state)
    lan: dict[str, Json] = {
        "wanOverlay": "DISABLED",
        "segmentId": 0,
        "advertise": True,
        "natDirect": True,
        "edgeToEdgeEncryption": True,
        "underlayAccounting": True,
    }
    row_named(family["routedInterfaces"], "GE6").update(lan)
    before = (folder / SPOKE_FILE).read_text()
    port = Named(SPOKE, ("models", "edge6X0", "interfaces", "GE6"))
    _ = await adopted(fake, DOCS, folder, state, port)
    assert (folder / SPOKE_FILE).read_text() == before.replace(
        "GE6: {mode: wan, addressing: dhcp, advertise: false}",
        "GE6: {mode: lan, addressing: dhcp, advertise: true,"
        " nat_direct: true, edge_to_edge_encryption: true,"
        " underlay_accounting: true}",
    )


CAMS: Final = "  40: {name: cams, address: 10.2.40.1/26, advertise: true}\n"
DOORS: Final = "  41: {name: doors, address: 10.2.41.1/26, advertise: true}\n"
ISP: Final = "  isp: {mode: public, interfaces: [GE3]}\n"


@pytest.mark.parametrize(
    ("before", "gone", "after"),
    [
        (f"local_vlans:\n{CAMS}", "cams", ""),
        (f"local_vlans:\n{CAMS}{DOORS}", "cams", f"local_vlans:\n{DOORS}"),
        (f"wan_links:\n{ISP}", "isp", ""),
    ],
    ids=["the only local vlan", "one of two local vlans", "wan link"],
)
@pytest.mark.parametrize("whole_edge", [True, False])
async def test_adopting_the_deletion_of_an_edges_entry_removes_it_from_the_file(
    tmp_path: Path, before: str, gone: str, after: str, *, whole_edge: bool
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    without = (folder / SPOKE_2_FILE).read_text()
    docs = stated(folder, add=before)
    assert (await run(fake, docs, state)).ok
    if gone == "isp":
        wan = held(fake, edge_configuration(fake, state, SPOKE_2), "WAN")
        rows = wan["data"]["links"]
    else:
        rows = spoke_2_networks(fake, state)
    rows.remove(row_named(rows, gone))
    entry = ("wan_links", gone) if gone == "isp" else ("local_vlans", "40")
    named = Named(SPOKE_2, () if whole_edge else entry)
    _ = await adopted(fake, docs, folder, state, named)
    assert (folder / SPOKE_2_FILE).read_text() == without + after
    sent = len(writes(fake))
    assert (await run(fake, load(folder), state)).ok
    assert len(writes(fake)) == sent
    assert await converged(fake, load(folder), state)


async def test_adopting_a_ports_change_of_side_keeps_the_edits_beside_it(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    ports = spoke_profile_family(fake, state)["routedInterfaces"]
    row_named(ports, "GE6").update(segmentId=0, wanOverlay="DISABLED")
    wan = "GE4: {mode: wan, addressing: dhcp, advertise: false"
    edit(folder, SPOKE_FILE, f"{wan}}}", f"{wan}, lldp: true}}")
    before = (folder / SPOKE_FILE).read_text()
    port = Named(SPOKE, ("models", "edge6X0", "interfaces", "GE6"))
    _ = await adopted(fake, load(folder), folder, state, port)
    assert (folder / SPOKE_FILE).read_text() == before.replace(
        "GE6: {mode: wan, addressing: dhcp, advertise: false}",
        "GE6: {mode: lan, addressing: dhcp, advertise: false,"
        " nat_direct: true, edge_to_edge_encryption: true,"
        " underlay_accounting: true}",
    )


async def test_adopting_a_ui_made_lan_override_states_what_differs(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    profile = spoke_profile_family(fake, state)["routedInterfaces"]
    rows = edge_device_settings(fake, state)["routedInterfaces"]
    stored_row = row_named(rows, "GE6")
    lan = RoutedLanOverride(
        mode="lan",
        addressing="dhcp",
        advertise=True,
        nat_direct=True,
        edge_to_edge_encryption=True,
        underlay_accounting=True,
    )
    rows[rows.index(stored_row)] = override_row(
        row_named(profile, "GE6"), lan, 0, of="wired", stored=stored_row
    )
    _ = await adopted(fake, DOCS, folder, state, Named(SPOKE_2, ("interfaces", "GE6")))
    assert yaml.safe_load((folder / SPOKE_2_FILE).read_text())["overrides"] == {
        "interfaces": {
            "GE6": {
                "mode": "lan",
                "addressing": "dhcp",
                "advertise": True,
                "nat_direct": True,
                "edge_to_edge_encryption": True,
                "underlay_accounting": True,
            }
        }
    }


def test_adopting_writes_no_value_the_model_gives_unless_the_files_state_it(
    tmp_path: Path,
) -> None:
    spoke = DOCS.profiles[SPOKE.name]
    stated: object = spoke.model_dump(mode="json", exclude_unset=True)
    assert is_dict(stated)
    rule = BusinessPolicyRule.model_validate(
        {
            "name": "bulk-app",
            "match": {"application": "Dropbox"},
            "action": {"priority": "low"},
        }
    )
    data: Json = {
        "name": "data",
        "addressing": {"mode": "shared", "address": "172.16.40.1/24"},
        "advertise": True,
    }
    changed = with_guest_lease(spoke, 1)
    segment = changed.segments[GLOBAL_SEGMENT]
    policy = (rule, *segment.business_policy)
    in_vco = changed.model_copy(
        update={
            "segments": {
                GLOBAL_SEGMENT: segment.model_copy(
                    update={"firewall": (), "business_policy": policy}
                )
            },
            "vlans": {**changed.vlans, 40: Vlan.model_validate(data)},
        }
    )
    files, vco = flatten(spoke).leaves, flatten(in_vco).leaves
    observed: dict[FieldPath, Value] = {
        p: vco.get(p, ABSENT)
        for p in files.keys() | vco.keys()
        if not same_value(vco.get(p, ABSENT), files.get(p, ABSENT))
    }
    edits = adopted_edits(Profile, stated, observed)
    assert edits == {
        DHCP: {"mode": "server", "lease": "1h"},
        (*POLICY, "bulk-app"): {
            "name": "bulk-app",
            "match": {"application": "Dropbox"},
            "action": {"priority": "low"},
        },
        POLICY: ["bulk-app", "critical-app"],
        ("segments", GLOBAL_SEGMENT, "firewall"): ABSENT,
        ("vlans", "40"): data,
    }
    folder = copy_hub_and_spokes(tmp_path)
    write_yaml(folder / SPOKE_FILE, Profile, edits)
    assert flatten(load(folder).profiles[SPOKE.name]).leaves == vco
    lines = (folder / SPOKE_FILE).read_text().splitlines()
    assert "  40:" in lines[lines.index("  30:") :]


def test_adopted_entries_named_by_digits_are_written_in_number_order() -> None:
    stated: dict[str, Json] = {"kind": "Profile", "name": "p", "segments": {}}
    ten, two = ("segments", "10"), ("segments", "2")
    backhaul = ("vpn", "conditional_backhaul")
    observed: dict[FieldPath, Value] = {
        (*ten, *backhaul): True,
        (*two, *backhaul): True,
    }
    assert list(adopted_edits(Profile, stated, observed)) == [two, ten]
    del stated["segments"]
    segments = adopted_edits(Profile, stated, observed)["segments",]
    assert is_dict(segments)
    assert list(segments) == ["2", "10"]


def test_adopting_a_field_the_vco_cleared_leaves_its_key_out(
    tmp_path: Path,
) -> None:
    spoke = DOCS.profiles[SPOKE.name]
    stated: object = spoke.model_dump(mode="json", exclude_unset=True)
    assert is_dict(stated)
    cleared = FirewallRule.model_validate(
        {"name": "block-x", "match": {}, "action": "deny"}
    )
    rule = (*FIREWALL, "block-x")
    edits = adopted_edits(Profile, stated, {rule: cleared.model_dump(mode="json")})
    assert edits == {rule: {"name": "block-x", "match": {}, "action": "deny"}}
    folder = copy_hub_and_spokes(tmp_path)
    write_yaml(folder / SPOKE_FILE, Profile, edits)
    segment = load(folder).profiles[SPOKE.name].segments[GLOBAL_SEGMENT]
    assert segment.firewall == (cleared,)


async def test_adopting_a_resource_guarded_while_being_built_is_refused_by_adopt(
    tmp_path: Path,
) -> None:
    fake, _ = await built_then_edited(tmp_path)
    with pytest.raises(SelectionRefused) as refused:
        _ = await adopted(fake, DOCS, tmp_path / "unused", tmp_path, Named(SPOKE))
    assert str(refused.value) == (
        "refused: Profile ut1-spoke: being built and changed outside the run; roll it"
        " back or undo the edit in the VCO"
    )


async def test_adopting_a_retired_resource_changed_in_the_vco_is_refused_by_adopt(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    edit_corp_address(fake, edge_configuration(fake, state, SPOKE_2), "10.2.10.5")
    docs = retiring(DOCS, SPOKE_2)
    with pytest.raises(SelectionRefused) as refused:
        _ = await adopted(fake, docs, tmp_path / "unused", state, Named(SPOKE_2))
    assert str(refused.value) == (
        "refused: Edge ut1-spoke-2: retired; to keep it, restore its file"
    )


PROFILE_LINE: Final = "profile: ut1-spoke\n"
RENAMES: Final = (
    (
        SPOKE,
        "spoke-elsewhere",
        ((SPOKE_1_FILE, PROFILE_LINE), (SPOKE_2_FILE, PROFILE_LINE)),
    ),
    (
        HUB_1,
        "hub-elsewhere",
        ((SPOKE_FILE, "hubs: [ut1-hub-1]"), (SPOKE_FILE, "backhaul: [ut1-hub-1]")),
    ),
    (GROUP, "group-elsewhere", ((SPOKE_FILE, "{address_group: ut1-dc-servers}"),)),
    (GROUP, "../DC & Co", ((SPOKE_FILE, "{address_group: ut1-dc-servers}"),)),
)


async def rename_outside(
    fake: FakeVco, state: Path, key: ResourceKey, name: str
) -> None:
    if key.kind == "AddressGroup":
        await rename_group(fake, name)
        return
    if key.kind == "Profile":
        ui_rename_profile(fake.store, ids_of(state)[key], name)
        return
    fake.store.edges[ids_of(state)[key]]["name"] = name


@pytest.mark.parametrize(("key", "name", "references"), RENAMES)
async def test_adopting_a_rename_made_in_the_vco_moves_the_file_and_its_references(
    tmp_path: Path,
    key: ResourceKey,
    name: str,
    references: tuple[tuple[PurePosixPath, str], ...],
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    expected = copy_hub_and_spokes(tmp_path / "expected")
    new = ResourceKey(key.kind, name)
    renamed(expected, key, new)
    for file, text in references:
        edit(expected, file, text, text.replace(key.name, name))
    await rename_outside(fake, state, key, name)
    result = await adopted(fake, DOCS, folder, state, Named(key))
    assert store_text(folder) == store_text(expected)
    moved = document_files(new).plain
    assert result.files.keys() == {moved, *(file for file, _ in references)}
    assert result.files[moved] == (NAME, RENAMED_FROM)
    assert result.moved == {folder_of(key.kind) / f"{key.name}.yaml": moved}
    made = ids_of(state)[key]
    _ = await recorded_as_converged(fake, folder, state, new, NAME)
    assert (key in ids_of(state), ids_of(state)[new]) == (False, made)
    docs, sent = load(folder), len(writes(fake))
    again = await run(fake, docs, state)
    assert again.ok
    assert again.plan is not None
    assert again.plan.resources == ()
    assert len(writes(fake)) == sent
    removable = f"renamed_from on {new.label} is applied and can be removed\n"
    assert removable in render_report(again)


async def test_adopting_a_rename_with_other_fields_writes_both_into_the_moved_file(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    expected = copy_hub_and_spokes(tmp_path / "expected")
    new = ResourceKey("Edge", "spoke-2-elsewhere")
    edit(expected, SPOKE_2_FILE, "10.2.10.1/24", "10.2.10.5/24")
    renamed(expected, SPOKE_2, new)
    made = ids_of(state)[SPOKE_2]
    edit_corp_address(fake, fake.store.stacks[made].edge, "10.2.10.5")
    await rename_outside(fake, state, SPOKE_2, new.name)
    result = await adopted(fake, DOCS, folder, state, Named(SPOKE_2))
    assert store_text(folder) == store_text(expected)
    assert result.files == {
        PurePosixPath("edges/spoke-2-elsewhere.yaml"): (NAME, ADDRESS, RENAMED_FROM)
    }


async def test_a_reference_inside_an_adopted_change_names_the_renamed_resource(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    expected = copy_hub_and_spokes(tmp_path / "expected")
    new = ResourceKey(GROUP.kind, "group-elsewhere")
    renamed(expected, GROUP, new)
    rule = "{address_group: ut1-dc-servers}\n        action: deny"
    edit(
        expected,
        SPOKE_FILE,
        rule,
        "{address_group: group-elsewhere}\n        action: allow",
    )
    firewall = fake.store.module_row(ids_of(state)[SPOKE], "firewall")
    (row,) = firewall["data"]["segments"][0]["outbound"]
    row["action"]["allow_or_deny"] = "allow"
    await rename_outside(fake, state, GROUP, new.name)
    _ = await adopted(fake, DOCS, folder, state, Named(GROUP), Named(SPOKE))
    assert store_text(folder) == store_text(expected)


def test_a_reference_under_an_edit_is_renamed_in_that_edit() -> None:
    stated: object = DOCS.profiles[SPOKE.name].model_dump(
        mode="json", exclude_unset=True
    )
    assert is_dict(stated)
    vpn = ("segments", GLOBAL_SEGMENT, "vpn")
    edits: dict[FieldPath, Value] = {vpn: {"hubs": [HUB_1.name]}}
    moved = {HUB_1: ResourceKey(HUB_1.kind, "hub-elsewhere")}
    assert with_references_renamed(Profile, stated, edits, moved) == {
        vpn: {"hubs": ["hub-elsewhere"]}
    }


FIREWALL: Final = ("segments", GLOBAL_SEGMENT, "firewall")
OTHER_RULE: Final = {"name": "allow-y", "match": {}, "action": "allow"}
GROUP_RULE: Final = {
    "name": "block-x",
    "match": {"destination": {"address_group": "group-elsewhere"}},
    "action": "deny",
}
REORDERS: Final = (
    (
        ("segments", GLOBAL_SEGMENT, "vpn", "hubs"),
        ["hub-2", HUB_1.name],
        {("segments", GLOBAL_SEGMENT, "vpn", "hubs"): ["hub-2", "hub-elsewhere"]},
    ),
    (
        FIREWALL,
        ["allow-y", "block-x"],
        {FIREWALL: ["allow-y", "block-x"], (*FIREWALL, "block-x"): GROUP_RULE},
    ),
)


@pytest.mark.parametrize(("path", "order", "expected"), REORDERS)
def test_a_reordered_list_holding_a_renamed_resource_keeps_the_order_and_renames(
    path: FieldPath, order: list[Json], expected: dict[FieldPath, Value]
) -> None:
    spoke = DOCS.profiles[SPOKE.name]
    segment = spoke.segments[GLOBAL_SEGMENT]
    assert segment.vpn is not None
    other = FirewallRule.model_validate(OTHER_RULE)
    update = {
        "vpn": segment.vpn.model_copy(update={"hubs": (HUB_1.name, "hub-2")}),
        "firewall": (*segment.firewall, other),
    }
    segments = {GLOBAL_SEGMENT: segment.model_copy(update=update)}
    profile = spoke.model_copy(update={"segments": segments})
    stated: object = profile.model_dump(mode="json", exclude_unset=True)
    assert is_dict(stated)
    moved = {
        HUB_1: ResourceKey(HUB_1.kind, "hub-elsewhere"),
        GROUP: ResourceKey(GROUP.kind, "group-elsewhere"),
    }
    found = with_references_renamed(Profile, stated, {path: order}, moved)
    assert {p: v for p, v in found.items() if starts_with(p, path)} == expected


async def test_adopting_one_of_a_chain_of_renames_is_refused_before_planning(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    before = store_text(folder)
    await rename_outside(fake, state, SPOKE, "spoke-elsewhere")
    await rename_outside(fake, state, HUB, SPOKE.name)
    sent = len(writes(fake))
    result = await adopt(
        DOCS,
        fake.client(),
        stored(state),
        (Named(SPOKE), Named(HUB)),
        directory=folder,
    )
    assert isinstance(result, RunReport)
    assert result.refused is not None
    assert "Profile ut1-spoke: replaced outside the run" in result.refused
    assert (store_text(folder), len(writes(fake))) == (before, sent)


async def test_adopting_a_rename_onto_an_existing_file_is_refused_and_writes_nothing(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    write(folder, "profiles/spoke-elsewhere.yaml", "kind: Profile\n")
    before = store_text(folder)
    await rename_outside(fake, state, SPOKE, "spoke-elsewhere")
    with pytest.raises(WriteRefused, match="a file with the VCO's name exists"):
        _ = await adopted(fake, DOCS, folder, state, Named(SPOKE))
    assert store_text(folder) == before


async def test_adopting_a_rename_that_keeps_the_file_name_moves_nothing(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    await rename_outside(fake, state, GROUP, "UT1 DC Servers")
    result = await adopted(fake, DOCS, folder, state, Named(GROUP))
    assert result.moved == {}
    [group] = load(folder).address_groups.values()
    assert (group.name, group.renamed_from) == ("UT1 DC Servers", GROUP.name)


async def test_adopting_a_rename_whose_file_another_object_has_uses_the_hashed_name(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    hub = folder / document_files(HUB).plain
    before = hub.read_text()
    new = ResourceKey("Profile", "UT1 Hub")
    assert document_files(new).plain == document_files(HUB).plain
    await rename_outside(fake, state, SPOKE, new.name)
    result = await adopted(fake, DOCS, folder, state, Named(SPOKE))
    assert result.moved == {SPOKE_FILE: document_files(new).hashed}
    assert hub.read_text() == before
    assert load(folder).profiles.keys() == {HUB.name, new.name}


async def test_adopting_two_renames_to_one_file_name_keeps_both_files(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    names = {SPOKE_1: "Site 9", SPOKE_2: "site-9"}
    for key, name in names.items():
        await rename_outside(fake, state, key, name)
    result = await adopted(fake, DOCS, folder, state, *map(Named, names))
    assert result.moved.keys() == {SPOKE_1_FILE, SPOKE_2_FILE}
    assert len(set(result.moved.values())) == 2
    assert load(folder).edges.keys() == {HUB_1.name, *names.values()}


async def test_adopting_a_rename_whose_two_file_names_are_taken_is_refused(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    before = store_text(folder)
    new = ResourceKey("Edge", "UT1 Hub 1")
    taken = document_files(new).hashed.stem
    await rename_outside(fake, state, SPOKE_1, taken)
    await rename_outside(fake, state, SPOKE_2, new.name)
    with pytest.raises(WriteRefused, match="a file with the VCO's name exists"):
        _ = await adopted(fake, DOCS, folder, state, Named(SPOKE_1), Named(SPOKE_2))
    assert store_text(folder) == before


async def test_a_refused_file_leaves_every_file_of_the_adopt_as_it_was(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    guest = "20: {address: 10.2.20.1/24}"
    edit(folder, SPOKE_2_FILE, guest, guest.replace("{", "{\n    # guests\n    "))
    ids = ids_of(state)
    for edge in (SPOKE_1, SPOKE_2):
        edit_corp_address(fake, fake.store.stacks[ids[edge]].edge, "10.2.10.5")
    files = [folder / SPOKE_1_FILE, folder / SPOKE_2_FILE]
    before = [file.read_text() for file in files]
    named = (Named(SPOKE_1, ADDRESS), Named(SPOKE_2, ADDRESS))
    with pytest.raises(WriteRefused, match="drop a comment line"):
        _ = await adopted(fake, load(folder), folder, state, *named)
    assert [file.read_text() for file in files] == before


async def test_adopting_an_object_no_longer_managed_is_refused(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    edit_corp_address(fake, edge_configuration(fake, state, SPOKE_2), "10.2.10.5")
    before = store_text(state)
    docs = leaving(DOCS, SPOKE_2)
    with pytest.raises(SelectionRefused) as refused:
        _ = await adopted(fake, docs, tmp_path / "unused", state, Named(SPOKE_2))
    assert str(refused.value) == (
        "refused: Edge ut1-spoke-2: listed under stop_managing, so it is not"
        " compared; nothing to adopt"
    )
    assert store_text(state) == before
