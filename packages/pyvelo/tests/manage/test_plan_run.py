from pathlib import Path

from execute_helpers import (
    GROUP_X,
    group_applied,
    rename_group,
    run,
    u1_applied,
    with_group,
)
from pyvelo.manage.plan_run import Planned, plan_unwritten
from schedule_documents import GROUP_ONLY, leaving
from schedule_edits import (
    SPOKE_EDGE_FILES,
    SPOKE_FILE,
    remove_guest_addresses,
    remove_guest_vlan,
)
from schedule_helpers import GROUP, copy_hub_and_spokes, edit
from state_helpers import stored
from vlan_override_helpers import spoke_2_vlan, stated


async def test_planning_a_rename_in_the_files_leaves_the_given_state_unchanged(
    tmp_path: Path,
) -> None:
    fake, _ = await group_applied(tmp_path)
    docs = with_group(GROUP_ONLY, GROUP_X.name, GROUP.name)
    given = stored(tmp_path)
    planned = await plan_unwritten(docs, fake.client(), given)
    assert isinstance(planned, Planned)
    assert planned.renames.moved == {GROUP: GROUP_X}
    assert given == stored(tmp_path)
    assert (await run(fake, docs, tmp_path)).ok
    assert given != stored(tmp_path)


async def test_planning_without_a_listed_object_leaves_the_given_state_unchanged(
    tmp_path: Path,
) -> None:
    fake, _ = await group_applied(tmp_path)
    await rename_group(fake, "elsewhere")
    given = stored(tmp_path)
    planned = await plan_unwritten(leaving(GROUP_ONLY, GROUP), fake.client(), given)
    assert isinstance(planned, Planned)
    assert planned.forgotten == (GROUP,)
    assert planned.plan.resources == ()
    assert given == stored(tmp_path)


async def test_a_run_wrong_in_several_ways_is_refused_for_all_of_them_in_order(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    spoke_2_vlan(fake, state, 20)["override"] = True
    files = copy_hub_and_spokes(tmp_path)
    remove_guest_vlan(files)
    remove_guest_addresses(files, *SPOKE_EDGE_FILES)
    edit(files, SPOKE_FILE, "application: Salesforce", "application: Salesforse")
    routed = "GE3: {mode: routed, role: wan, addressing: dhcp, advertise: false}"
    edit(files, SPOKE_FILE, routed, "GE3: {mode: disabled}")
    access = "overrides:\n  interfaces:\n    GE3: {mode: access, vlan: corp}\n"
    docs = stated(files, remove="  GE3: {}\n", add=access)
    planned = await plan_unwritten(docs, fake.client(), stored(state))
    assert not isinstance(planned, Planned)
    ports = "refused: edges/ut1-spoke-2.yaml:overrides.interfaces.GE3: port GE3: "
    spoke = "refused: profiles/ut1-spoke.yaml:"
    rule = 'segments["Global Segment"].business_policy.critical-app.match.application'
    refused = (planned.refused or "").splitlines()
    assert [line.partition(";")[0] for line in refused] == [
        f"{ports}the profile's port is routed",
        f"{spoke}{rule}: no application named 'Salesforse'",
        (
            f"{spoke}vlans.guest: removing VLAN guest (VLAN ID 20) is refused while"
            " edge ut1-spoke-2 takes it over in the VCO, which would keep it as a"
            " local VLAN of the edge"
        ),
    ]
