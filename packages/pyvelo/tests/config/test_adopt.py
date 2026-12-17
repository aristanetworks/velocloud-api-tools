from pathlib import Path, PurePosixPath
from typing import Final

import pytest
from execute_helpers import (
    built_then_edited,
    converged,
    edit_corp_address,
    ids_of,
    run,
    store_text,
    u1_applied,
    writes,
)
from fake_vco import FakeVco
from pyvelo.config.adopt import Adopted, adopt, adopted_edits
from pyvelo.config.compare import FieldOutcome, same_value
from pyvelo.config.flatten import FieldPath, flatten
from pyvelo.config.load import Documents
from pyvelo.config.model import Profile, ResourceKey
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.model.policy import BusinessPolicyRule
from pyvelo.config.model.profile import Vlan
from pyvelo.config.selection import Named, SelectionRefused
from pyvelo.config.state_folder import FolderStore
from pyvelo.config.yaml_write import WriteRefused, write_yaml
from pyvelo.core.json import ABSENT, Json, Value, is_dict
from schedule_documents import DOCS, retiring, with_guest_lease
from schedule_helpers import SPOKE, SPOKE_1, SPOKE_2, copy_hub_and_spokes, edit, load

ADDRESS: Final = ("vlans", "corp", "address")
LEASE: Final = ("vlans", "guest", "dhcp", "lease")
SPOKE_FILE: Final = PurePosixPath("profiles/ut1-spoke.yaml")
SPOKE_1_FILE: Final = PurePosixPath("edges/ut1-spoke-1.yaml")
SPOKE_2_FILE: Final = PurePosixPath("edges/ut1-spoke-2.yaml")
POLICY: Final = ("segments", GLOBAL_SEGMENT, "business_policy")


async def adopted(
    fake: FakeVco, docs: Documents, folder: Path, state: Path, *named: Named
) -> Adopted:
    sent, stored = len(writes(fake)), store_text(state)
    result = await adopt(
        docs, fake.client(), state, named, directory=folder, version=lambda: "v"
    )
    assert len(writes(fake)) == sent
    assert store_text(state) == stored
    assert isinstance(result, Adopted)
    return result


async def recorded_as_converged(
    fake: FakeVco, folder: Path, state: Path, key: ResourceKey, path: FieldPath
) -> Json:
    docs, sent = load(folder), len(writes(fake))
    report = await run(fake, docs, state)
    assert report.ok
    assert report.plan is not None
    assert len(writes(fake)) == sent
    (comparison,) = (c for c in report.plan.resources if c.key == key)
    assert [(c.path, c.outcome) for c in comparison.changes] == [
        (path, FieldOutcome.CONVERGED)
    ]
    assert await converged(fake, docs, state)
    return FolderStore(state, "lab").load().previous[key].leaves[path]


async def test_adopting_drift_writes_the_vcos_value_into_the_files(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    edit_corp_address(fake, fake.store.stacks[ids_of(state)[SPOKE_2]][0], "10.2.10.5")
    before = (folder / SPOKE_2_FILE).read_text()
    result = await adopted(fake, DOCS, folder, state, Named(SPOKE_2, ADDRESS))
    assert result.files == {SPOKE_2_FILE: (ADDRESS,)}
    assert (folder / SPOKE_2_FILE).read_text() == before.replace(
        "corp: {address: 10.2.10.1/24}", "corp: {address: 10.2.10.5/24}"
    )
    stored = await recorded_as_converged(fake, folder, state, SPOKE_2, ADDRESS)
    assert stored == "10.2.10.5/24"


async def test_adopting_a_conflict_writes_the_vcos_value_over_the_files_change(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    edit(folder, SPOKE_2_FILE, "10.2.10.1/24", "10.2.10.9/24")
    edit_corp_address(fake, fake.store.stacks[ids_of(state)[SPOKE_2]][0], "10.2.10.5")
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
        "vlan_id": 40,
        "addressing": {"mode": "shared", "address": "172.16.40.1/24"},
    }
    changed = with_guest_lease(spoke, 2)
    segment = changed.segments[GLOBAL_SEGMENT]
    policy = (rule, *segment.business_policy)
    in_vco = changed.model_copy(
        update={
            "segments": {
                GLOBAL_SEGMENT: segment.model_copy(
                    update={"firewall": (), "business_policy": policy}
                )
            },
            "vlans": {**changed.vlans, "data": Vlan.model_validate(data)},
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
        LEASE: "2h",
        (*POLICY, "bulk-app"): {
            "name": "bulk-app",
            "match": {"application": "Dropbox"},
            "action": {"priority": "low"},
        },
        POLICY: ["bulk-app", "critical-app"],
        ("segments", GLOBAL_SEGMENT, "firewall"): ABSENT,
        ("vlans", "data"): data,
    }
    folder = copy_hub_and_spokes(tmp_path)
    write_yaml(folder / SPOKE_FILE, Profile, edits)
    assert flatten(load(folder).profiles[SPOKE.name]).leaves == vco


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
    edit_corp_address(fake, fake.store.stacks[ids_of(state)[SPOKE_2]][0], "10.2.10.5")
    docs = retiring(DOCS, SPOKE_2)
    with pytest.raises(SelectionRefused) as refused:
        _ = await adopted(fake, docs, tmp_path / "unused", state, Named(SPOKE_2))
    assert str(refused.value) == (
        "refused: Edge ut1-spoke-2: retired; to keep it, restore its file"
    )


async def test_adopting_a_rename_made_in_the_vco_is_refused_and_writes_nothing(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    fake.store.configurations[ids_of(state)[SPOKE]]["name"] = "spoke-elsewhere"
    before = (folder / SPOKE_FILE).read_text()
    with pytest.raises(SelectionRefused) as refused:
        _ = await adopted(fake, DOCS, folder, state, Named(SPOKE))
    assert str(refused.value) == (
        "refused: Profile ut1-spoke: renamed in the VCO; adopting a rename is not"
        " supported yet"
    )
    assert (folder / SPOKE_FILE).read_text() == before


async def test_a_refused_file_leaves_every_file_of_the_adopt_as_it_was(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    guest = "guest: {address: 10.2.20.1/24}"
    edit(folder, SPOKE_2_FILE, guest, guest.replace("{", "{\n    # guests\n    "))
    ids = ids_of(state)
    for edge in (SPOKE_1, SPOKE_2):
        edit_corp_address(fake, fake.store.stacks[ids[edge]][0], "10.2.10.5")
    files = [folder / SPOKE_1_FILE, folder / SPOKE_2_FILE]
    before = [file.read_text() for file in files]
    named = (Named(SPOKE_1, ADDRESS), Named(SPOKE_2, ADDRESS))
    with pytest.raises(WriteRefused, match="drop a comment line"):
        _ = await adopted(fake, load(folder), folder, state, *named)
    assert [file.read_text() for file in files] == before
