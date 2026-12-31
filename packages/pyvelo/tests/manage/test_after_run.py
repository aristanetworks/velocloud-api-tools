from collections.abc import Mapping
from pathlib import Path
from typing import Final, NamedTuple

from execute_helpers import (
    configuration_named,
    device_settings_row,
    make_cloud_security_unreadable,
    make_segments_unreadable,
    make_vlan_unreadable,
    run,
    shorten_guest_lease,
    u1_applied,
)
from fake_vco import FakeVco
from held_vlan_helpers import remove_guest
from pyvelo.core.json import ABSENT
from pyvelo.manage.checks.after_run import AfterRun
from pyvelo.manage.flatten import flatten, starts_with
from pyvelo.manage.load import Documents
from pyvelo.manage.model import Profile
from pyvelo.manage.model.common import Family
from pyvelo.manage.model.profile import ModelSettings
from pyvelo.manage.model.vlan import Vlan
from pyvelo.manage.plan_run import Planned, plan_unwritten
from pyvelo.manage.read import Seen, observed_flat, read_snapshot
from pyvelo.manage.snapshot import Snapshot
from schedule_documents import with_profile
from schedule_edits import add_spoke_b, make_ge3_access, move_spoke_1
from schedule_helpers import SPOKE, SPOKE_1, SPOKE_2, copy_hub_and_spokes, load
from state_helpers import stored

GE3: Final = ("models", "edge6X0", "interfaces", "GE3")
GE4: Final = (*GE3[:-1], "GE4")
VOICE: Final = ("vlans", "voice")
GUEST_LEASE: Final = ("vlans", "guest", "dhcp", "lease")
ACCESS: Final = {"mode": "access", "vlan": "corp"}


class Read(NamedTuple):
    documents: Documents
    planned: Planned
    snapshot: Snapshot
    seen: Seen

    @property
    def after(self) -> AfterRun:
        return AfterRun.of_plan(
            self.planned.plan, self.documents, self.snapshot, self.seen
        )


async def read(fake: FakeVco, docs: Documents, root: Path) -> Read:
    planned = await plan_unwritten(docs, fake.client(), stored(root))
    assert isinstance(planned, Planned)
    snapshot = planned.context.snapshot
    return Read(docs, planned, snapshot, read_snapshot(snapshot))


def with_ge3_access(files: Path) -> Documents:
    make_ge3_access(files)
    return load(files)


def as_read(
    found: Read,
    models: Mapping[Family, ModelSettings],
    vlans: Mapping[str, Vlan] | None = None,
) -> Profile:
    profile = found.seen[SPOKE].value
    assert isinstance(profile, Profile)
    changed = {"models": models} | ({} if vlans is None else {"vlans": vlans})
    return profile.model_copy(update=changed)


async def test_the_view_leaves_out_a_change_in_a_module_that_the_run_holds(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)
    make_vlan_unreadable(
        device_settings_row(fake, configuration_named(fake, SPOKE.name))
    )
    docs = with_ge3_access(copy_hub_and_spokes(tmp_path))
    found = await read(fake, docs, root)
    drafted = with_profile(
        docs, as_read(found, models=docs.profiles[SPOKE.name].models)
    )
    of_documents = AfterRun.of_documents(drafted, found.snapshot, found.seen)
    for after in (found.after, of_documents):
        assert after.changes(SPOKE) == ()
        assert after.settings(SPOKE) == observed_flat(found.seen[SPOKE])
        assert not after.writes(SPOKE, GE3)


async def test_the_view_keeps_what_the_vco_holds_and_the_files_do_not(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)
    shorten_guest_lease(fake, configuration_named(fake, SPOKE.name))
    found = await read(fake, with_ge3_access(copy_hub_and_spokes(tmp_path)), root)
    leaves = observed_flat(found.seen[SPOKE]).leaves
    assert found.after.settings(SPOKE).leaves == {**leaves, GE3: ACCESS}
    assert found.after.writes(SPOKE, GE4)
    assert not found.after.writes(SPOKE, GUEST_LEASE)
    profile = found.after.profile(SPOKE.name)
    assert (profile.before, profile.after[GE3]) == (leaves, ACCESS)


async def test_the_view_of_documents_holds_each_value_that_differs(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    found = await read(fake, load(files), root)
    file = with_ge3_access(files).profiles[SPOKE.name]
    vlans = {name: vlan for name, vlan in file.vlans.items() if name != "voice"}
    profile = as_read(found, models=file.models, vlans=vlans)
    docs = with_profile(load(files), profile)
    after = AfterRun.of_documents(docs, found.snapshot, found.seen)
    leaves = observed_flat(found.seen[SPOKE]).leaves
    voice = {path: ABSENT for path in leaves if starts_with(path, VOICE)}
    assert voice
    changed = {change.path: change.desired for change in after.changes(SPOKE)}
    assert after.writes(SPOKE, GUEST_LEASE)
    assert after.writes(SPOKE, ("segments", "Global Segment", "vpn"))
    assert changed == {GE3: ACCESS, **voice}
    wanted = flatten(profile).leaves
    assert list(after.settings(SPOKE).leaves.items()) == list(wanted.items())


async def test_the_view_says_which_edges_move(tmp_path: Path) -> None:
    fake, root = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    add_spoke_b(files)
    move_spoke_1(files)
    after = (await read(fake, load(files), root)).after
    assert [after.moves(edge.name) for edge in (SPOKE_1, SPOKE_2)] == [True, False]


async def test_an_edge_whose_move_the_run_holds_does_not_move(tmp_path: Path) -> None:
    fake, root = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    add_spoke_b(files)
    assert (await run(fake, load(files), root)).ok
    make_segments_unreadable(fake, SPOKE_1.name)
    move_spoke_1(files)
    after = (await read(fake, load(files), root)).after
    assert not after.moves(SPOKE_1.name)


async def test_the_view_leaves_out_what_an_edge_keeps_with_its_profile(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)
    _ = make_cloud_security_unreadable(fake, SPOKE.name)
    files = copy_hub_and_spokes(tmp_path)
    remove_guest(files)
    found = await read(fake, load(files), root)
    assert found.after.changes(SPOKE_2) == ()
    assert found.after.settings(SPOKE_2) == observed_flat(found.seen[SPOKE_2])
