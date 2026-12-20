from dataclasses import replace
from typing import Final

from lab_stages import SPOKE_EDGES_STAGE, renamed_in_vco, snapshot
from pyvelo.config.flatten import flatten
from pyvelo.config.identity import followed
from pyvelo.config.model import Edge, Profile, ResourceKey
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.operations import Operation
from pyvelo.config.operations.change import AssignProfile, SetDeviceSecretsOff
from pyvelo.config.operations.create import CreateProfile, ProvisionEdge
from pyvelo.config.operations.delete import DeleteEdge, DeleteProfile
from pyvelo.config.operations.rename import RenameProfile
from pyvelo.config.operations.roles import DisableBackhaul, EnableHub
from pyvelo.config.read import Seen, read_snapshot
from pyvelo.config.snapshot import Snapshot, vco_id
from pyvelo.config.verify import call_problems, write_problems
from schedule_documents import with_guest_lease
from schedule_helpers import HUB, HUB_1, SPOKE, SPOKE_1, stage_read

GONE: Final = ResourceKey("Profile", "ut1-gone")
SEEN: Final = read_snapshot(snapshot(SPOKE_EDGES_STAGE))
NOT_SHOWN: Final = ("the re-read does not show the call's effect",)
ENABLE_HUB_1: Final = EnableHub(SPOKE, HUB_1, GLOBAL_SEGMENT)
DISABLE_BACKHAUL_1: Final = DisableBackhaul(SPOKE, HUB_1, GLOBAL_SEGMENT)


def problems(
    op: Operation, new_id: int | None = None, seen: Seen = SEEN
) -> tuple[str, ...]:
    key = op.resource
    desired = flatten(SEEN[key].value).leaves if key in SEEN else {}
    return call_problems(
        op, snapshot(SPOKE_EDGES_STAGE), new_id, seen=seen, desired=desired
    )


def without(key: ResourceKey) -> Seen:
    return {k: found for k, found in SEEN.items() if k != key}


def test_a_matching_reading_has_no_write_problems() -> None:
    seen = stage_read(SPOKE_EDGES_STAGE, SPOKE)
    for source in ("deviceSettings", "QOS", "firewall"):
        assert write_problems(seen, seen.value, source, preserved=()) == ()


def test_write_problems_names_the_differing_paths() -> None:
    seen = stage_read(SPOKE_EDGES_STAGE, SPOKE)
    assert isinstance(seen.value, Profile)
    value = with_guest_lease(seen.value, 12)
    assert write_problems(seen, value, "deviceSettings", preserved=()) == (
        "vlans.guest.dhcp",
    )
    assert write_problems(seen, value, "QOS", preserved=()) == ()


def test_a_create_is_verified_by_its_named_object() -> None:
    assert problems(CreateProfile(SPOKE), 11871) == ()
    assert problems(CreateProfile(SPOKE), 11872) == (
        "Profile ut1-spoke reads with ID 11871, not 11872",
    )
    assert problems(CreateProfile(GONE), 11872) == (
        "no Profile named 'ut1-gone' is read",
    )
    provision = ProvisionEdge(SPOKE_1, SPOKE, "edge6X0", "lab-licence")
    assert problems(provision, 7591) == ()


def test_a_delete_is_verified_by_its_absence() -> None:
    assert problems(DeleteProfile(GONE)) == ()
    assert problems(DeleteProfile(SPOKE)) == ("Profile ut1-spoke is still read",)
    assert problems(DeleteEdge(SPOKE_1)) == ("Edge ut1-spoke-1 is still read",)


def test_a_written_call_is_verified_by_its_field() -> None:
    edge = SEEN[SPOKE_1]
    assert isinstance(edge.value, Edge)
    assign = AssignProfile(SPOKE_1, ResourceKey("Profile", edge.value.profile))
    assert problems(assign) == ()
    moved = edge.value.model_copy(update={"profile": HUB.name})
    assert problems(assign, seen={**SEEN, SPOKE_1: replace(edge, value=moved)}) == (
        "Edge ut1-spoke-1 reads differently after the call: profile",
    )
    held = replace(edge, held={("profile",): "not read yet"})
    assert problems(assign, seen={**SEEN, SPOKE_1: held}) == (
        "Edge ut1-spoke-1 reads differently after the call: profile",
    )
    assert problems(assign, seen=without(SPOKE_1)) == ("Edge ut1-spoke-1 is not read",)


def test_a_role_call_is_verified_by_what_the_reading_shows() -> None:
    assert problems(ENABLE_HUB_1) == ()
    assert problems(DISABLE_BACKHAUL_1) == NOT_SHOWN
    assert problems(ENABLE_HUB_1, seen=without(SPOKE)) == NOT_SHOWN
    assert problems(DISABLE_BACKHAUL_1, seen=without(SPOKE)) == ()


def test_an_unread_call_has_no_problems() -> None:
    assert problems(SetDeviceSecretsOff(SPOKE_1), seen={}) == ()


RENAMED: Final = ResourceKey("Profile", "ut1-spoke-x")
RENAME: Final = RenameProfile(RENAMED, SPOKE.name)


def rename_problems(found: Snapshot) -> tuple[str, ...]:
    return call_problems(RENAME, found, None, seen=SEEN, desired={})


def test_a_rename_reads_under_the_new_name() -> None:
    found = renamed_in_vco(snapshot(SPOKE_EDGES_STAGE), SPOKE, RENAMED.name)
    number = vco_id(found.profiles[RENAMED.name].record)
    assert rename_problems(found) == ()
    assert rename_problems(followed(found, {SPOKE: number})) == ()


def test_a_rename_still_read_under_the_old_name_is_a_problem() -> None:
    found = snapshot(SPOKE_EDGES_STAGE)
    number = vco_id(found.profiles[SPOKE.name].record)
    assert rename_problems(followed(found, {RENAMED: number})) == (
        "no Profile named 'ut1-spoke-x' is read",
        "Profile 'ut1-spoke' is still read",
    )


def test_a_port_that_becomes_unreadable_during_a_write_fails_verification() -> None:
    seen = SEEN[SPOKE_1]
    path = ("interfaces", "GE2")
    after = replace(seen, held={path: "unresolved VLAN"})
    assert write_problems(after, seen.value, "deviceSettings", preserved=()) == (
        "interfaces.GE2",
    )


def test_verification_allows_a_deliberately_preserved_port() -> None:
    seen = SEEN[SPOKE_1]
    path = ("interfaces", "GE2")
    after = replace(seen, held={path: "unsupported port"})
    assert write_problems(after, seen.value, "deviceSettings", preserved={path}) == ()
