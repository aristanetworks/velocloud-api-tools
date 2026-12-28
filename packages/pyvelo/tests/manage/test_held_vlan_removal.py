from pathlib import Path
from typing import Final

import pytest
from execute_helpers import (
    configuration_named,
    converged,
    device_settings_row,
    make_cloud_security_unreadable,
    run,
    u1_applied,
    writes,
)
from fake_vco import FakeVco
from pyvelo.core.json import ABSENT, Json
from pyvelo.manage.compare import FieldChange, FieldOutcome
from pyvelo.manage.draft.planning import draft_plan
from pyvelo.manage.flatten import Flat
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.plan import Plan
from pyvelo.manage.run_report import RunReport, render_report
from pyvelo.manage.schedule import Schedule
from pyvelo.manage.steps import Hold, HoldCause, KeptWith
from schedule_edits import (
    GUEST_VLAN,
    SPOKE_EDGE_FILES,
    SPOKE_FILE,
    add_spoke_b,
    move_spoke_1,
    remove_guest_addresses,
    remove_guest_vlan,
)
from schedule_helpers import (
    SPOKE,
    SPOKE_1,
    SPOKE_2,
    copy_hub_and_spokes,
    edit,
    load,
    write,
)
from vlan_override_helpers import (
    GUEST,
    GUEST_OVERRIDE,
    SPOKE_2_FILE,
    spoke_2_vlan,
    stated,
)

HELD_WITH: Final = (
    'segments["Global Segment"].cloud_security:'
    " cloud security: no service with logicalId None"
)
SPOKE_3_FILE: Final = "edges/ut1-spoke-3.yaml"
TRUNK: Final = "[corp, guest, voice]"


def make_readable(fake: FakeVco, provider: Json) -> None:
    settings = device_settings_row(fake, configuration_named(fake, SPOKE.name))
    settings["data"]["segments"][0]["css"]["provider"] = provider


def kept(edge: ResourceKey, setting: str) -> str:
    return (
        f"? {edge.label} {setting}: kept while Profile ut1-spoke keeps VLAN guest,"
        f" whose removal is held with {HELD_WITH}\n"
    )


def stuck(edge: ResourceKey, setting: str) -> str:
    return (
        f"{edge.label}: stuck: the files remove {setting}, which is kept until"
        " Profile ut1-spoke can be written\n"
    )


def remove_guest(files: Path) -> None:
    remove_guest_vlan(files)
    remove_guest_addresses(files, *SPOKE_EDGE_FILES)


def assert_address_kept(fake: FakeVco, state: Path, prefix: int = 24) -> None:
    row = spoke_2_vlan(fake, state, 20)
    assert (row["cidrIp"], row["cidrPrefix"]) == ("10.2.20.1", prefix)


@pytest.mark.parametrize("on_a_port", [True, False])
async def test_an_edge_keeps_its_address_while_the_profile_keeps_the_vlan(
    tmp_path: Path, *, on_a_port: bool
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    if not on_a_port:
        edit(files, SPOKE_FILE, TRUNK, "[corp, voice]")
        assert (await run(fake, load(files), state)).ok
        edit(files, SPOKE_FILE, GUEST_VLAN, "")
        remove_guest_addresses(files, *SPOKE_EDGE_FILES)
    else:
        remove_guest(files)
    provider = make_cloud_security_unreadable(fake, SPOKE.name)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert not report.ok
    assert writes(fake, since) == []
    assert_address_kept(fake, state)
    text = render_report(report)
    assert kept(SPOKE_2, "vlans.guest.address") in text
    assert stuck(SPOKE_2, "vlans.guest") in text
    assert stuck(SPOKE_1, "vlans.guest") in text
    make_readable(fake, provider)
    assert (await run(fake, load(files), state)).ok
    assert await converged(fake, load(files), state)


async def test_an_edge_keeps_its_take_over_while_the_profile_keeps_the_vlan(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    assert (await run(fake, stated(files, remove=GUEST, add=GUEST_OVERRIDE), state)).ok
    edit(files, SPOKE_2_FILE, GUEST_OVERRIDE, "")
    remove_guest_vlan(files)
    remove_guest_addresses(files, SPOKE_EDGE_FILES[0])
    provider = make_cloud_security_unreadable(fake, SPOKE.name)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert not report.ok
    assert writes(fake, since) == []
    assert_address_kept(fake, state, 25)
    assert spoke_2_vlan(fake, state, 20)["override"] is True
    text = render_report(report)
    assert kept(SPOKE_2, "overrides.vlans.guest.address") in text
    assert stuck(SPOKE_2, "overrides.vlans.guest") in text
    make_readable(fake, provider)
    refused = (await run(fake, load(files), state)).refused or ""
    assert "takes it over in the VCO" in refused
    assert "give it back on the edge first" in refused


async def test_an_edge_with_an_unreadable_take_over_of_a_kept_vlan_is_written(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    own = stated(files, remove=GUEST, add=GUEST_OVERRIDE)
    assert (await run(fake, own, state)).ok
    edit(files, SPOKE_2_FILE, GUEST_OVERRIDE, "")
    remove_guest_vlan(files)
    remove_guest_addresses(files, SPOKE_EDGE_FILES[0])
    edit(files, SPOKE_2_FILE, "10.2.10.1/24", "10.2.11.1/24")
    spoke_2_vlan(fake, state, 20)["unknown"] = 1
    _ = make_cloud_security_unreadable(fake, SPOKE.name)
    report = await run(fake, load(files), state)
    assert report.refused is None
    assert spoke_2_vlan(fake, state, 10)["cidrIp"] == "10.2.11.1"
    assert_address_kept(fake, state, 25)


async def test_the_other_changes_of_an_edge_are_written_beside_a_kept_address(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    remove_guest(files)
    edit(files, SPOKE_2_FILE, "10.2.10.1/24", "10.2.11.1/24")
    provider = make_cloud_security_unreadable(fake, SPOKE.name)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert writes(fake, since) == ["configuration/updateConfigurationModule"]
    assert spoke_2_vlan(fake, state, 10)["cidrIp"] == "10.2.11.1"
    assert_address_kept(fake, state)
    assert not report.ok
    assert stuck(SPOKE_2, "vlans.guest") in render_report(report)
    make_readable(fake, provider)
    assert (await run(fake, load(files), state)).ok
    assert await converged(fake, load(files), state)


async def test_renaming_a_vlan_that_the_profile_keeps_is_still_refused(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    for file in (SPOKE_FILE, *SPOKE_EDGE_FILES):
        write(files, file, (files / file).read_text().replace("guest", "visitors"))
    _ = make_cloud_security_unreadable(fake, SPOKE.name)
    since = len(fake.calls)
    refused = (await run(fake, load(files), state)).refused or ""
    assert "vlans names visitors, which Profile ut1-spoke vlans lacks" in refused
    assert writes(fake, since) == []


def add_spoke_3(files: Path) -> None:
    text = (files / SPOKE_2_FILE).read_text()
    write(files, SPOKE_3_FILE, text.replace("spoke-2", "spoke-3"))


def unaddressed(file: str, profile: str = SPOKE.name) -> str:
    return (
        f"refused: {file}:vlans.guest: profile {profile} keeps VLAN guest (VLAN ID"
        " 20), whose removal is held, and this edge has no address for it; make the"
        " profile readable first"
    )


async def test_a_new_edge_that_would_get_a_kept_vlan_unaddressed_is_refused(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    remove_guest(files)
    add_spoke_3(files)
    _ = make_cloud_security_unreadable(fake, SPOKE.name)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.refused == unaddressed(SPOKE_3_FILE)
    assert writes(fake, since) == []


async def test_an_edge_moving_onto_a_kept_vlan_with_no_address_is_refused(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    add_spoke_b(files)
    assert (await run(fake, load(files), state)).ok
    remove_guest_vlan(files, "profiles/ut1-spoke-b.yaml")
    move_spoke_1(files)
    remove_guest_addresses(files, SPOKE_EDGE_FILES[0])
    _ = make_cloud_security_unreadable(fake, "ut1-spoke-b")
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.refused == unaddressed(SPOKE_EDGE_FILES[0], "ut1-spoke-b")
    assert writes(fake, since) == []


async def new_edge_beside_a_kept_vlan(
    fake: FakeVco, files: Path, state: Path
) -> RunReport:
    add_spoke_3(files)
    _ = make_cloud_security_unreadable(fake, SPOKE.name)
    report = await run(fake, load(files), state)
    assert report.refused is None
    assert report.executed is not None
    assert report.executed.stop is None
    return report


async def test_a_new_edge_with_the_kept_vlan_on_no_port_is_not_refused(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, TRUNK, "[corp, voice]")
    assert (await run(fake, load(files), state)).ok
    edit(files, SPOKE_FILE, GUEST_VLAN, "")
    remove_guest_addresses(files, *SPOKE_EDGE_FILES)
    _ = await new_edge_beside_a_kept_vlan(fake, files, state)


async def test_a_new_edge_that_takes_over_the_port_of_the_kept_vlan_is_not_refused(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_2_FILE, "  GE2: {}\n", "")
    own = "overrides:\n  interfaces:\n    GE2: {mode: access, vlan: corp}\n"
    assert (await run(fake, stated(files, add=own), state)).ok
    remove_guest(files)
    _ = await new_edge_beside_a_kept_vlan(fake, files, state)


def test_a_draft_names_the_profile_that_keeps_the_vlan() -> None:
    address, held_field = ("vlans", "guest", "address"), ("segments", "a", "firewall")
    change = FieldChange(
        address, FieldOutcome.HELD, "10.2.20.1/24", ABSENT, "10.2.20.1/24", "no rule"
    )
    hold = Hold(
        SPOKE_2,
        change,
        HoldCause.KEPT_WITH_OTHER,
        held_field,
        kept_with=KeptWith(SPOKE, ("vlans", "guest")),
    )
    edited = {SPOKE_2: Flat({}, frozenset())}
    (refused,) = draft_plan(Plan(()), Schedule((), (hold,), ()), edited).refused
    assert refused == (
        'edge ut1-spoke-2: vlans["guest"].address cannot be removed while profile'
        ' ut1-spoke keeps VLAN guest: its segments["a"].firewall cannot be read:'
        " no rule"
    )
