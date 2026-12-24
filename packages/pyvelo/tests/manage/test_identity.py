from dataclasses import replace
from typing import Final

from lab_stages import snapshot
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.identity import Found, Missing, Renamed, Replaced, followed, locate
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.read import read_snapshot
from pyvelo.manage.referrers import foreign_references
from pyvelo.manage.snapshot import Snapshot, vco_id, vco_name
from schedule_documents import DOCS

SPOKE: Final = ResourceKey("Profile", "ut1-spoke")
SPOKE_ID: Final = 11871
RENAMED: Final = "ut1-spoke-renamed"


def test_a_resource_without_a_recorded_id_is_found_by_name() -> None:
    found = snapshot("17-spoke-edges")
    assert locate(SPOKE, found, {}) == Found("ut1-spoke")
    assert locate(ResourceKey("Edge", "ut1-spoke-1"), found, {}) == Found("ut1-spoke-1")
    group = ResourceKey("AddressGroup", "ut1-dc-servers")
    assert locate(group, found, {}) == Found("ut1-dc-servers")


def test_a_resource_with_a_recorded_id_is_found_by_it() -> None:
    found = snapshot("17-spoke-edges")
    assert locate(SPOKE, found, {SPOKE: 11871}) == Found("ut1-spoke")


def test_a_recorded_id_under_another_name_is_a_rename() -> None:
    found = snapshot("17-spoke-edges")
    profiles = dict(found.profiles)
    profiles["ut1-spoke-renamed"] = profiles.pop("ut1-spoke")
    renamed = replace(found, profiles=profiles)
    assert locate(SPOKE, renamed, {SPOKE: 11871}) == Renamed(
        "ut1-spoke", "ut1-spoke-renamed"
    )


def test_a_recorded_id_that_is_gone_is_missing() -> None:
    found = snapshot("17-spoke-edges")
    gone = ResourceKey("Profile", "ut1-gone")
    assert locate(gone, found, {gone: 99999}) == Missing()


def test_a_name_held_under_another_id_is_a_replacement() -> None:
    found = snapshot("17-spoke-edges")
    assert locate(SPOKE, found, {SPOKE: 99999}) == Replaced(99999, 11871, None)
    hub = ResourceKey("Profile", "ut1-hub")
    assert locate(hub, found, {hub: 11871}) == Replaced(11871, 11869, SPOKE.name)


def spoke_renamed_to(new: str) -> Snapshot:
    found = snapshot("17-spoke-edges")
    profiles = dict(found.profiles)
    wire = profiles.pop(SPOKE.name)
    profiles[new] = replace(wire, record=wire.record | {"name": new})
    edges = {
        name: replace(edge, profile=profiles[new])
        if edge.profile is not None and vco_id(edge.profile.record) == SPOKE_ID
        else edge
        for name, edge in found.edges.items()
    }
    return replace(found, profiles=profiles, edges=edges)


def test_a_followed_snapshot_holds_a_renamed_object_under_its_recorded_name() -> None:
    after = followed(spoke_renamed_to(RENAMED), {SPOKE: SPOKE_ID})
    assert RENAMED not in after.profiles
    assert vco_name(after.profiles[SPOKE.name].record) == RENAMED
    assert {
        vco_name(edge.profile.record)
        for edge in after.edges.values()
        if edge.profile is not None and vco_id(edge.profile.record) == SPOKE_ID
    } == {SPOKE.name}
    assert locate(SPOKE, after, {SPOKE: SPOKE_ID}) == Renamed(SPOKE.name, RENAMED)


def test_names_give_a_renamed_edge_and_group_their_recorded_names() -> None:
    found = snapshot("17-spoke-edges")
    edge, group = found.edges["ut1-spoke-1"], found.address_groups["ut1-dc-servers"]
    edge_logical, group_logical = str(edge.record["logicalId"]), str(group["logicalId"])
    read = replace(
        found,
        edges={
            "edge-elsewhere": replace(
                edge, record=edge.record | {"name": "edge-elsewhere"}
            )
        },
        address_groups={"group-elsewhere": group | {"name": "group-elsewhere"}},
        edge_names={**found.edge_names, edge_logical: "edge-elsewhere"},
        address_group_names={group_logical: "group-elsewhere"},
    )
    ids = {
        ResourceKey("Edge", "ut1-spoke-1"): vco_id(edge.record),
        ResourceKey("AddressGroup", "ut1-dc-servers"): vco_id(group),
    }
    names = Names.of(followed(read, ids))
    assert names.edges[edge_logical] == "ut1-spoke-1"
    assert names.address_groups[group_logical] == "ut1-dc-servers"


def test_following_again_starts_from_the_read() -> None:
    read = spoke_renamed_to(RENAMED)
    moved = ResourceKey("Profile", "ut1-spoke-x")
    again = followed(followed(read, {SPOKE: SPOKE_ID}), {moved: SPOKE_ID})
    assert again == followed(read, {moved: SPOKE_ID})
    assert set(again.profiles) == {"ut1-hub", "ut1-spoke-x"}


def test_a_renamed_object_is_read_and_referred_to_once() -> None:
    after = followed(spoke_renamed_to(RENAMED), {SPOKE: SPOKE_ID})
    renamed_key = ResourceKey("Profile", RENAMED)
    assert renamed_key not in read_snapshot(after)
    stated = {key for key, _ in DOCS.resources()}
    foreign = foreign_references(after, stated | {SPOKE})
    assert all(renamed_key not in refs for refs in foreign.values())
    assert renamed_key not in foreign


def test_a_resource_neither_recorded_nor_found_is_none() -> None:
    found = snapshot("17-spoke-edges")
    assert locate(ResourceKey("Edge", "ut1-spoke-3"), found, {}) is None


def test_a_followed_profiles_shown_roles_are_filed_under_its_recorded_name() -> None:
    after = followed(spoke_renamed_to(RENAMED), {SPOKE: SPOKE_ID})
    shown = read_snapshot(after)[SPOKE].shown
    assert shown
    assert {op.resource for op in shown} == {SPOKE}
