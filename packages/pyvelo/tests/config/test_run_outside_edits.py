from dataclasses import replace
from ipaddress import IPv4Network
from pathlib import Path
from typing import Final

from execute_helpers import (
    converged,
    fail_read_after,
    run,
    store_text,
    u1_applied,
    writes,
)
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
from pyvelo.config.model import ResourceKey
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.plan import Plan, render_plan
from pyvelo.config.run_report import render_report
from pyvelo.config.state_folder import FolderStore
from pyvelo.core.json import Json
from schedule_documents import (
    DOCS,
    GROUP_ONLY,
    retiring,
    with_guest_lease,
    with_profile,
)
from schedule_helpers import GROUP, HUB, SPOKE

INSERT: Final = "enterprise/insertObjectGroup"
UPDATE: Final = "enterprise/updateObjectGroup"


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
    _ = await client.insert_object_group(
        InsertObjectGroup(
            name="unrelated",
            type_=ObjectGroupType.ADDRESS_GROUP,
            data=data,
            enterprise_id=1,
        )
    )
    _ = await client.delete_object_group(DeleteObjectGroup(id_=made, enterprise_id=1))
    other = await client.insert_object_group(
        InsertObjectGroup(
            name=GROUP.name,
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
        "AddressGroup ut1-dc-servers: the object this run created (ID 4242) is gone;"
        " restore it or drop its line"
    )
    assert writes(fake) == []
    assert FolderStore(tmp_path, "lab").id_lines() == {GROUP: 4242}


async def test_held_drift_is_printed_and_the_run_is_not_ok(tmp_path: Path) -> None:
    fake = FakeVco()
    _ = await applied_group(fake, tmp_path)
    await rename_group(fake, "elsewhere")
    stored = store_text(tmp_path)
    report = await run(fake, GROUP_ONLY, tmp_path)
    assert not report.ok
    assert render_report(report) == (
        "AddressGroup ut1-dc-servers: renamed outside the run to 'elsewhere'; held\n"
    )
    assert store_text(tmp_path) == stored


async def test_a_held_field_change_is_printed_with_both_values(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    _ = await applied_group(fake, tmp_path)
    number, data = await group_row(fake, GROUP.name)
    edited = [{**data[0], "ip": "10.7.0.0"}, *data[1:]]
    _ = await fake.client().update_object_group(
        UpdateObjectGroup(id_=number, name=GROUP.name, data=edited, enterprise_id=1)
    )
    report = await run(fake, GROUP_ONLY, tmp_path)
    assert not report.ok
    assert "changed outside the run; held: the VCO has" in render_report(report)


async def test_a_claimed_create_is_reported_as_read_unverified(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    store = FolderStore(tmp_path, "lab")
    _ = await run(fake, GROUP_ONLY, tmp_path, limit=1)
    store.drop_resource(GROUP)
    store.drop_id(GROUP)
    store.set_pending(GROUP)
    report = await run(fake, GROUP_ONLY, tmp_path)
    assert report.unverified == (GROUP,)
    assert (
        "AddressGroup ut1-dc-servers: first reading taken unverified\n"
        in render_report(report)
    )


async def test_a_create_whose_reread_failed_is_reported_as_read_unverified(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    fail_read_after(fake, INSERT, 1)
    first = await run(fake, GROUP_ONLY, tmp_path)
    assert first.executed is not None
    assert first.executed.stop is not None
    report = await run(fake, GROUP_ONLY, tmp_path)
    assert report.unverified == (GROUP,)
    assert report.claims.claimed == {}
    assert (
        "AddressGroup ut1-dc-servers: first reading taken unverified\n"
        in render_report(report)
    )


async def test_a_recorded_group_held_unread_with_no_step_is_stuck(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    _ = await applied_group(fake, tmp_path)
    number, data = await group_row(fake, GROUP.name)
    edited = [{**data[0], "rule_type": "range"}, *data[1:]]
    _ = await fake.client().update_object_group(
        UpdateObjectGroup(id_=number, name=GROUP.name, data=edited, enterprise_id=1)
    )
    report = await run(fake, with_prefix("10.9.0.0/16"), tmp_path)
    assert [s.key for s in report.stuck] == [GROUP]
    assert not report.ok
    assert (
        "AddressGroup ut1-dc-servers: stuck: the files change prefixes, which"
        " cannot be read, and no step is planned for it\n"
    ) in render_report(report)


async def test_a_recorded_profile_renamed_outside_is_not_named_as_unmanaged(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)
    made = FolderStore(root, "lab").load().ids[SPOKE]
    fake.store.configurations[made]["name"] = "spoke-elsewhere"
    spoke = DOCS.profiles[SPOKE.name]
    segment = spoke.segments[GLOBAL_SEGMENT].model_copy(update={"firewall": ()})
    unruled = spoke.model_copy(update={"segments": {GLOBAL_SEGMENT: segment}})
    docs = replace(DOCS, profiles={**DOCS.profiles, SPOKE.name: unruled})
    report = await run(fake, docs.without((GROUP,)), root)
    assert "which these files do not manage" not in (report.refused or "")


async def test_a_conflicting_change_is_printed_as_the_refusal_alone(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)
    made = FolderStore(root, "lab").load().ids[SPOKE]
    (settings,) = (
        row
        for row in fake.store.rows.values()
        if row["configurationId"] == made and row["name"] == "deviceSettings"
    )
    for network in settings["data"]["lan"]["networks"]:
        if network["name"] == "guest":
            network["dhcp"]["leaseTimeSeconds"] = 3600
    docs = with_profile(DOCS, with_guest_lease(DOCS.profiles[SPOKE.name], 8))
    report = await run(fake, docs, root)
    assert report.refused == (
        "refused: Profile ut1-spoke vlans.guest.dhcp.lease: last applied, files and"
        " VCO all differ"
    )
    assert render_report(report) == f"{report.refused}\n"


SPOKE_2: Final = ResourceKey("Edge", "ut1-spoke-2")
SPOKE_EDGES: Final = (ResourceKey("Edge", "ut1-spoke-1"), SPOKE_2)


async def test_a_retired_edge_renamed_outside_is_deleted_and_its_rename_shown(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    made = FolderStore(state, "lab").load().ids[SPOKE_2]
    fake.store.edges[made]["name"] = "spoke-elsewhere"
    docs = retiring(DOCS, SPOKE_2)
    report = await run(fake, docs, state)
    assert report.ok
    assert report.plan is not None
    (removed,) = [c for c in report.plan.resources if c.key == SPOKE_2]
    text = render_plan(Plan((removed,))).splitlines()
    assert text[0] == (
        "remove Edge ut1-spoke-2: renamed outside the run to 'spoke-elsewhere';"
        " retired, so deleted"
    )
    assert '  - name (was "spoke-elsewhere")' in text
    assert made not in fake.store.edges
    assert SPOKE_2 not in FolderStore(state, "lab").load().ids
    assert await converged(fake, docs, state)


async def test_a_retired_profile_renamed_outside_is_deleted(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    assert (await run(fake, retiring(DOCS, *SPOKE_EDGES), state)).ok
    made = FolderStore(state, "lab").load().ids[SPOKE]
    fake.store.configurations[made]["name"] = "spoke-elsewhere"
    docs = retiring(DOCS, SPOKE, *SPOKE_EDGES)
    report = await run(fake, docs, state)
    assert report.ok
    assert made not in fake.store.configurations
    assert await converged(fake, docs, state)


async def test_retiring_the_edges_of_a_profile_renamed_outside_is_refused(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    made = FolderStore(state, "lab").load().ids[SPOKE]
    fake.store.configurations[made]["name"] = "spoke-elsewhere"
    sent = writes(fake)
    report = await run(fake, retiring(DOCS, SPOKE, *SPOKE_EDGES), state)
    assert report.refused is not None
    assert "Edge ut1-spoke-1 profile: last applied, files and VCO all differ" in (
        report.refused
    )
    assert writes(fake) == sent


async def test_a_retired_edge_renamed_and_moved_outside_is_refused(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ids = FolderStore(state, "lab").load().ids
    made = ids[SPOKE_2]
    fake.store.edges[made]["name"] = "spoke-elsewhere"
    config, _ = fake.store.stacks[made]
    fake.store.stacks[made] = (config, ids[HUB])
    sent = writes(fake)
    report = await run(fake, retiring(DOCS, SPOKE_2), state)
    assert report.refused is not None
    assert [
        line for line in report.refused.splitlines() if line.endswith("all differ")
    ] == [
        f"refused: Edge ut1-spoke-2 {field}: last applied, files and VCO all differ"
        for field in ("name", "profile")
    ]
    assert writes(fake) == sent
