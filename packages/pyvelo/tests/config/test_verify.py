from typing import Final

from lab_stages import SPOKE_EDGES_STAGE, snapshot
from pyvelo.config.model import Profile, ResourceKey
from pyvelo.config.operations.change import AssignProfile
from pyvelo.config.operations.create import CreateProfile, ProvisionEdge
from pyvelo.config.operations.delete import DeleteEdge, DeleteProfile
from pyvelo.config.verify import call_problems, write_problems
from schedule_documents import HUB, SPOKE, SPOKE_1, with_guest_lease
from schedule_helpers import stage_read

GONE: Final = ResourceKey("Profile", "ut1-gone")


def test_a_matching_reading_has_no_write_problems() -> None:
    seen = stage_read(SPOKE_EDGES_STAGE, SPOKE)
    for source in ("deviceSettings", "QOS", "firewall"):
        assert write_problems(seen, seen.value, source) == ()


def test_write_problems_names_the_differing_paths() -> None:
    seen = stage_read(SPOKE_EDGES_STAGE, SPOKE)
    assert isinstance(seen.value, Profile)
    value = with_guest_lease(seen.value, 8)
    assert write_problems(seen, value, "deviceSettings") == ("vlans.guest.dhcp.lease",)
    assert write_problems(seen, value, "QOS") == ()


def test_a_create_is_verified_by_its_named_object() -> None:
    found = snapshot(SPOKE_EDGES_STAGE)
    assert call_problems(CreateProfile(SPOKE), found, 11871) == ()
    assert call_problems(CreateProfile(SPOKE), found, 11872) == (
        "Profile ut1-spoke reads with ID 11871, not 11872",
    )
    assert call_problems(CreateProfile(GONE), found, 11872) == (
        "no Profile named 'ut1-gone' is read",
    )
    provision = ProvisionEdge(SPOKE_1, SPOKE, "edge6X0", "lab-licence")
    assert call_problems(provision, found, 7591) == ()


def test_a_delete_is_verified_by_its_absence() -> None:
    found = snapshot(SPOKE_EDGES_STAGE)
    assert call_problems(DeleteProfile(GONE), found, None) == ()
    assert call_problems(DeleteProfile(SPOKE), found, None) == (
        "Profile ut1-spoke is still read",
    )
    assert call_problems(DeleteEdge(SPOKE_1), found, None) == (
        "Edge ut1-spoke-1 is still read",
    )


def test_other_calls_are_verified_by_their_answer() -> None:
    assert (
        call_problems(AssignProfile(SPOKE_1, HUB), snapshot(SPOKE_EDGES_STAGE), None)
        == ()
    )
