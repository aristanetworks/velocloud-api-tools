from dataclasses import replace
from ipaddress import IPv4Network
from pathlib import Path
from typing import Final

from execute_helpers import store_text, writes
from fake_vco import CLONE, FakeVco
from pyvelo.client.enums.enterprise import ObjectGroupType
from pyvelo.client.schemas.enterprise import (
    DeleteObjectGroup,
    GetObjectGroups,
    InsertObjectGroup,
    UpdateObjectGroup,
)
from pyvelo.config.compare import Action, FieldOutcome
from pyvelo.config.load import Documents
from pyvelo.config.run import RunReport, apply, render_report
from pyvelo.config.state_folder import FolderStore
from pyvelo.core.json import Json
from schedule_documents import DOCS, GROUP, SPOKE

GROUP_ONLY: Final = replace(DOCS, profiles={}, edges={})
INSERT: Final = "enterprise/insertObjectGroup"
UPDATE: Final = "enterprise/updateObjectGroup"


async def run(fake: FakeVco, docs: Documents, root: Path, **knobs: int) -> RunReport:
    store = FolderStore(root, "lab")
    return await apply(
        docs, fake.client(), store, commit="c1", version=lambda: "v", **knobs
    )


async def group_row(fake: FakeVco, name: str) -> tuple[int, list[dict[str, Json]]]:
    rows = await fake.client().get_object_group_rows(
        GetObjectGroups(enterprise_id=1, type_=ObjectGroupType.ADDRESS_GROUP)
    )
    row = next(row for row in rows if row["name"] == name)
    return row["id"], row["data"]


async def rename_group(fake: FakeVco, new: str) -> None:
    number, data = await group_row(fake, GROUP.name)
    _ = await fake.client().update_object_group(
        UpdateObjectGroup(id_=number, name=new, data=data, enterprise_id=1)
    )


async def applied_group(fake: FakeVco, root: Path) -> int:
    first = await run(fake, GROUP_ONLY, root)
    assert first.ok
    return FolderStore(root, "lab").load().ids[GROUP]


def with_prefix(prefix: str) -> Documents:
    group = GROUP_ONLY.address_groups[GROUP.name]
    changed = group.model_copy(
        update={"prefixes": (*group.prefixes, IPv4Network(prefix))}
    )
    return replace(GROUP_ONLY, address_groups={GROUP.name: changed})


async def test_a_recorded_group_renamed_outside_is_read_by_its_id_as_drift(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    made = await applied_group(fake, tmp_path)
    await rename_group(fake, "elsewhere")
    report = await run(fake, GROUP_ONLY, tmp_path)
    assert report.plan is not None
    (comparison,) = report.plan.resources
    assert (comparison.key, comparison.action) == (GROUP, Action.DRIFT)
    assert [(c.path, c.outcome, c.observed) for c in comparison.changes] == [
        (("name",), FieldOutcome.DRIFT, "elsewhere")
    ]
    assert writes(fake) == [INSERT, UPDATE]
    assert FolderStore(tmp_path, "lab").load().ids == {GROUP: made}


async def test_a_change_to_a_group_renamed_outside_is_sent_to_its_recorded_id(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    made = await applied_group(fake, tmp_path)
    await rename_group(fake, "elsewhere")
    report = await run(fake, with_prefix("10.9.0.0/16"), tmp_path)
    assert report.executed is not None
    assert report.executed.stop is None
    assert writes(fake) == [INSERT, UPDATE, UPDATE]
    assert [p["id"] for m, p in fake.calls if m == UPDATE][-1] == made
    assert (await group_row(fake, "elsewhere"))[0] == made


async def test_a_group_renamed_outside_and_dropped_from_the_files_is_not_deleted(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    _ = await applied_group(fake, tmp_path)
    await rename_group(fake, "elsewhere")
    report = await run(fake, replace(GROUP_ONLY, address_groups={}), tmp_path)
    assert report.refused is not None
    assert writes(fake) == [INSERT, UPDATE]


async def test_a_recorded_group_replaced_outside_refuses_the_run_naming_both_ids(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    made = await applied_group(fake, tmp_path)
    _, data = await group_row(fake, GROUP.name)
    client = fake.client()
    for name in ("unrelated", GROUP.name):
        if name == GROUP.name:
            _ = await client.delete_object_group(
                DeleteObjectGroup(id_=made, enterprise_id=1)
            )
        other = await client.insert_object_group(
            InsertObjectGroup(
                name=name,
                type_=ObjectGroupType.ADDRESS_GROUP,
                data=data,
                enterprise_id=1,
            )
        )
    stored = store_text(tmp_path)
    report = await run(fake, GROUP_ONLY, tmp_path)
    assert report.refused == (
        f"AddressGroup ut1-dc-servers: replaced outside the run: its ID line holds"
        f" {made}, but the VCO object with its name has ID {other.id_}; restore the"
        " object or drop its line"
    )
    assert writes(fake) == [INSERT, INSERT, "enterprise/deleteObjectGroup", INSERT]
    assert store_text(tmp_path) == stored


async def test_a_profile_renamed_outside_while_being_built_is_guarded(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    first = await run(fake, DOCS, tmp_path, limit=11)
    assert not first.ok
    made = FolderStore(tmp_path, "lab").load().ids[SPOKE]
    fake.store.configurations[made]["name"] = "spoke-elsewhere"
    sent = len(writes(fake))
    report = await run(fake, DOCS, tmp_path)
    assert [g.key for g in report.guarded if g.needs is None] == [SPOKE]
    assert (
        "Profile ut1-spoke: renamed outside the run to 'spoke-elsewhere';"
        " not overwritten\n"
    ) in render_report(report)
    assert fake.count(CLONE) == 2
    assert not any(
        params.get("configurationId") == made
        for _, params in fake.calls[sent:]
        if params
    )


async def test_a_create_over_an_id_line_whose_object_is_gone_is_refused(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    FolderStore(tmp_path, "lab").set_id(GROUP, 4242)
    report = await run(fake, GROUP_ONLY, tmp_path)
    assert report.refused == (
        "AddressGroup ut1-dc-servers: the object this run created (ID 4242) is gone"
        " or renamed; restore it or drop its line"
    )
    assert writes(fake) == []
    assert FolderStore(tmp_path, "lab").id_lines() == {GROUP: 4242}
