from dataclasses import replace
from ipaddress import IPv4Network
from pathlib import Path
from typing import Final

import pytest
from execute_helpers import (
    GROUP_FILE,
    converged,
    fail_read_after,
    group_row,
    ids_of,
    rename_group,
    run,
    shorten_guest_lease,
    store_text,
    u1_applied,
    writes,
)
from fake_vco import CLONE, FakeVco
from fake_vco_groups import DELETE_GROUP
from fake_vco_ui import ui_rename_profile
from pyvelo.client.enums.enterprise import ObjectGroupType
from pyvelo.client.schemas.enterprise import (
    DeleteObjectGroup,
    InsertObjectGroup,
    UpdateObjectGroup,
)
from pyvelo.manage.compare import Action, FieldOutcome, RefusalKind
from pyvelo.manage.life import Life
from pyvelo.manage.lifecycle import Refusal
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.plan import Plan, render_plan
from pyvelo.manage.run_report import Written, render_report
from pyvelo.manage.state_files import opened_store
from schedule_documents import (
    DOCS,
    GROUP_OF_EACH_KIND,
    GROUP_ONLY,
    MEMBERS_ADDED,
    WEB_GROUP_KEY,
    retiring,
    with_guest_lease,
    with_profile,
)
from schedule_helpers import GROUP, HUB, SPOKE, SPOKE_1, SPOKE_2
from state_helpers import assigned, stored

INSERT: Final = "enterprise/insertObjectGroup"
UPDATE: Final = "enterprise/updateObjectGroup"


async def applied_group(fake: FakeVco, root: Path) -> int:
    first = await run(fake, GROUP_ONLY, root)
    assert first.ok
    return ids_of(root)[GROUP]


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
    assert ids_of(tmp_path) == {GROUP: made}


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
    assert report.refused == f"refused: {GROUP.label}: {RefusalKind.NOT_RETIRED}"
    assert writes(fake) == [INSERT, UPDATE]


@pytest.mark.parametrize("key", [GROUP, WEB_GROUP_KEY], ids=lambda key: key.kind)
async def test_a_retired_group_renamed_outside_is_deleted(
    tmp_path: Path, key: ResourceKey
) -> None:
    fake = FakeVco()
    assert (await run(fake, GROUP_OF_EACH_KIND, tmp_path)).ok
    made, since = ids_of(tmp_path)[key], len(fake.calls)
    fake.store.objects[made]["name"] = "elsewhere"
    docs = retiring(GROUP_OF_EACH_KIND, key)
    report = await run(fake, docs, tmp_path)
    assert report.ok
    assert report.plan is not None
    (removed,) = report.plan.resources
    assert removed.reason == "renamed outside the run to elsewhere; retired, so deleted"
    assert writes(fake, since) == [DELETE_GROUP]
    assert made not in fake.store.objects
    assert await converged(fake, docs, tmp_path)


@pytest.mark.parametrize("key", [GROUP, WEB_GROUP_KEY], ids=lambda key: key.kind)
async def test_a_retired_group_with_a_member_added_outside_is_refused(
    tmp_path: Path, key: ResourceKey
) -> None:
    fake = FakeVco()
    assert (await run(fake, GROUP_OF_EACH_KIND, tmp_path)).ok
    made, since = ids_of(tmp_path)[key], len(fake.calls)
    fake.store.objects[made]["data"].append(MEMBERS_ADDED[key])
    report = await run(fake, retiring(GROUP_OF_EACH_KIND, key), tmp_path)
    assert report.refused is not None
    refusal = f"refused: {key.label}: {RefusalKind.RETIRED_CHANGED}"
    assert refusal in report.refused.splitlines()
    assert writes(fake, since) == []
    assert made in fake.store.objects


async def test_a_recorded_group_replaced_outside_refuses_the_run_naming_both_ids(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    made = await applied_group(fake, tmp_path)
    _, data = await group_row(fake, GROUP.name)
    client = fake.client()
    _ = await client.enterprise.insert_object_group.send(
        InsertObjectGroup(
            name="unrelated",
            type_=ObjectGroupType.ADDRESS_GROUP,
            data=data,
            enterprise_id=1,
        )
    )
    _ = await client.enterprise.delete_object_group.send(
        DeleteObjectGroup(id_=made, enterprise_id=1)
    )
    other = await client.enterprise.insert_object_group.send(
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
        " object, or take it out of the files and list it under stop_managing"
    )
    assert report.refusals == (Refusal(GROUP, Life.REPLACED, made, other.id_),)
    assert writes(fake) == [INSERT, INSERT, DELETE_GROUP, INSERT]
    assert store_text(tmp_path) == stored


async def test_a_profile_renamed_outside_while_being_built_is_guarded(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    first = await run(fake, DOCS, tmp_path, limit=11)
    assert not first.ok
    made = ids_of(tmp_path)[SPOKE]
    ui_rename_profile(fake.store, made, "spoke-elsewhere")
    sent = len(writes(fake))
    report = await run(fake, DOCS, tmp_path)
    assert [g.key for g in report.guarded if g.needs is None] == [SPOKE]
    assert (
        "Profile ut1-spoke: renamed outside the run to spoke-elsewhere;"
        " not overwritten\n"
    ) in render_report(report)
    assert fake.count(CLONE) == 2
    assert not any(
        params.get("configurationId") == made
        for _, params in fake.calls[sent:]
        if params
    )


@pytest.mark.parametrize("marked", [True, False])
async def test_a_create_over_an_id_line_whose_object_is_gone_is_refused(
    tmp_path: Path, *, marked: bool
) -> None:
    fake = FakeVco()
    with opened_store(tmp_path, "lab") as store:
        assigned(store).set_id(GROUP, 4242)
    if not marked:
        ids = tmp_path / "lab" / "ids.yaml"
        _ = ids.write_text(ids.read_text().replace(" unfinished", ""))
    assert (GROUP in stored(tmp_path).unfinished) is marked
    report = await run(fake, GROUP_ONLY, tmp_path)
    assert report.refused == (
        "AddressGroup ut1-dc-servers: its ID line holds 4242, but no object in the"
        " VCO has that ID; restore the object, or take it out of the files"
    )
    assert report.refusals == (Refusal(GROUP, Life.LOST, 4242, None),)
    assert writes(fake) == []
    assert stored(tmp_path).id_lines() == {GROUP: 4242}
    assert (await run(fake, GROUP_ONLY.without((GROUP,)), tmp_path)).ok
    assert stored(tmp_path).id_lines() == {}


async def test_held_drift_is_printed_and_the_run_is_not_ok(tmp_path: Path) -> None:
    fake = FakeVco()
    _ = await applied_group(fake, tmp_path)
    await rename_group(fake, "elsewhere")
    stored = store_text(tmp_path)
    report = await run(fake, GROUP_ONLY, tmp_path)
    assert not report.ok
    assert render_report(report) == (
        f"{GROUP_FILE} name: renamed outside the run to elsewhere, was ut1-dc-servers\n"
    )
    assert store_text(tmp_path) == stored


async def test_a_held_field_change_is_printed_with_both_values(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    _ = await applied_group(fake, tmp_path)
    number, data = await group_row(fake, GROUP.name)
    edited = [{**data[0], "ip": "10.7.0.0"}, *data[1:]]
    _ = await fake.client().enterprise.update_object_group.send(
        UpdateObjectGroup(id_=number, name=GROUP.name, data=edited, enterprise_id=1)
    )
    report = await run(fake, GROUP_ONLY, tmp_path)
    assert not report.ok
    assert render_report(report) == (
        f'{GROUP_FILE} prefixes["10.7.0.0/16"]: last applied and files'
        " absent, VCO true\n"
        f'{GROUP_FILE} prefixes["10.99.0.0/16"]: last applied and files'
        " true, VCO absent\n"
    )


async def test_a_claimed_create_is_reported_as_read_unverified(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    _ = await run(fake, GROUP_ONLY, tmp_path, limit=1)
    with opened_store(tmp_path, "lab") as store:
        store.forget(GROUP)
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
    _ = await fake.client().enterprise.update_object_group.send(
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
    made = ids_of(root)[SPOKE]
    ui_rename_profile(fake.store, made, "spoke-elsewhere")
    spoke = DOCS.profiles[SPOKE.name]
    segment = spoke.segments[GLOBAL_SEGMENT].model_copy(update={"firewall": ()})
    unruled = spoke.model_copy(update={"segments": {GLOBAL_SEGMENT: segment}})
    docs = replace(DOCS, profiles={**DOCS.profiles, SPOKE.name: unruled})
    report = await run(fake, retiring(docs, GROUP), root)
    assert report.refused is None
    assert report.executed is not None
    assert report.executed.stop is None
    assert Written(GROUP, Action.REMOVE) in report.written


async def test_a_conflicting_change_refuses_the_run_and_prints_as_a_drift_line(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)
    made = ids_of(root)[SPOKE]
    shorten_guest_lease(fake, made)
    docs = with_profile(DOCS, with_guest_lease(DOCS.profiles[SPOKE.name], 12))
    report = await run(fake, docs, root)
    assert report.refused == (
        "refused: Profile ut1-spoke vlans.guest.dhcp: last applied, files and"
        " VCO all differ"
    )
    assert render_report(report) == (
        f"{report.refused}\nprofiles/ut1-spoke.yaml vlans.guest.dhcp"
        ' (device settings): last applied {"lease":"4h","mode":"server","options":[]},'
        ' files {"lease":"12h","mode":"server","options":[]},'
        ' VCO {"lease":"1h","mode":"server","options":[]}\n'
    )


SPOKE_EDGES: Final = (SPOKE_1, SPOKE_2)


async def test_a_retired_edge_renamed_outside_is_deleted_and_its_rename_shown(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    made = ids_of(state)[SPOKE_2]
    fake.store.edges[made]["name"] = "spoke-elsewhere"
    docs = retiring(DOCS, SPOKE_2)
    report = await run(fake, docs, state)
    assert report.ok
    assert report.plan is not None
    (removed,) = [c for c in report.plan.resources if c.key == SPOKE_2]
    text = render_plan(Plan((removed,))).splitlines()
    assert text[0] == (
        "remove Edge ut1-spoke-2: renamed outside the run to spoke-elsewhere;"
        " retired, so deleted"
    )
    assert '  - name (was "spoke-elsewhere")' in text
    assert made not in fake.store.edges
    assert SPOKE_2 not in ids_of(state)
    assert await converged(fake, docs, state)


async def test_a_retired_profile_renamed_outside_is_deleted(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    assert (await run(fake, retiring(DOCS, *SPOKE_EDGES), state)).ok
    made = ids_of(state)[SPOKE]
    ui_rename_profile(fake.store, made, "spoke-elsewhere")
    docs = retiring(DOCS, SPOKE, *SPOKE_EDGES)
    report = await run(fake, docs, state)
    assert report.ok
    assert made not in fake.store.configurations
    assert await converged(fake, docs, state)


async def test_retiring_a_profile_renamed_outside_with_its_edges_deletes_them(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    made = ids_of(state)[SPOKE]
    ui_rename_profile(fake.store, made, "spoke-elsewhere")
    docs = retiring(DOCS, SPOKE, *SPOKE_EDGES)
    report = await run(fake, docs, state)
    assert report.ok
    assert made not in fake.store.configurations
    assert not {SPOKE, *SPOKE_EDGES} & ids_of(state).keys()
    assert await converged(fake, docs, state)


async def test_a_retired_edge_renamed_and_moved_outside_is_refused(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ids = ids_of(state)
    made = ids[SPOKE_2]
    fake.store.edges[made]["name"] = "spoke-elsewhere"
    fake.store.stacks[made] = fake.store.stacks[made]._replace(profile=ids[HUB])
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
