from dataclasses import replace

from lab_stages import snapshot
from pyvelo.config.identity import Found, Missing, Renamed, Replaced, followed, locate
from pyvelo.config.model import ResourceKey
from pyvelo.config.read import read_snapshot

SPOKE = ResourceKey("Profile", "ut1-spoke")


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
    assert locate(SPOKE, found, {SPOKE: 99999}) == Replaced(99999, 11871)
    hub = ResourceKey("Profile", "ut1-hub")
    assert locate(hub, found, {hub: 11871}) == Replaced(11871, 11869)


def test_a_followed_snapshot_holds_a_renamed_object_under_both_names() -> None:
    found = snapshot("17-spoke-edges")
    profiles = dict(found.profiles)
    wire = profiles.pop("ut1-spoke")
    profiles["ut1-spoke-renamed"] = replace(
        wire, record=wire.record | {"name": "ut1-spoke-renamed"}
    )
    after = followed(replace(found, profiles=profiles), {SPOKE: 11871})
    assert after.profiles["ut1-spoke"] is profiles["ut1-spoke-renamed"]
    assert "ut1-spoke-renamed" in after.profiles
    assert locate(SPOKE, after, {SPOKE: 11871}) == Renamed(
        "ut1-spoke", "ut1-spoke-renamed"
    )


def test_a_resource_neither_recorded_nor_found_is_none() -> None:
    found = snapshot("17-spoke-edges")
    assert locate(ResourceKey("Edge", "ut1-spoke-3"), found, {}) is None


def test_a_followed_profiles_shown_roles_are_filed_under_its_recorded_name() -> None:
    found = snapshot("17-spoke-edges")
    profiles = dict(found.profiles)
    wire = profiles.pop("ut1-spoke")
    profiles["ut1-spoke-renamed"] = replace(
        wire, record=wire.record | {"name": "ut1-spoke-renamed"}
    )
    after = followed(replace(found, profiles=profiles), {SPOKE: 11871})
    shown = read_snapshot(after)[SPOKE].shown
    assert shown
    assert {op.resource for op in shown} == {SPOKE}
