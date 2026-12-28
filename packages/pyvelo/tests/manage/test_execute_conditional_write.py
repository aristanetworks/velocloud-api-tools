import copy
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final, Literal

import pytest
from draft_helpers import stored_object
from execute_helpers import (
    LEASE_8,
    READ,
    U1,
    context_for,
    converged,
    device_settings_row,
    edge_configuration,
    edge_configuration_named,
    ids_of,
    record_all,
    record_in,
    run,
    sent_since,
    stopped_while_building_spoke,
)
from fake_vco import UPDATE, FakeVco
from fake_vco_behaviours import group_ids_used
from fake_vco_seed import Row
from lab_stages import SPOKE_EDGES_STAGE
from pyvelo.core.json import Json
from pyvelo.manage import execute as execute_module
from pyvelo.manage.bindings.backhaul_refs import BACKHAUL_REF
from pyvelo.manage.bindings.helpers import module_refs
from pyvelo.manage.bindings.module_writes import refs_to_send
from pyvelo.manage.bindings.rules_get import ADDRESS_GROUP_REF
from pyvelo.manage.execute_write import ModuleWrite
from pyvelo.manage.load import Documents
from pyvelo.manage.model.common import GLOBAL_SEGMENT, UserModel
from pyvelo.manage.model.profile import BusinessPolicyRule
from pyvelo.manage.snapshot import MODULE_NAMES, Module, RuleModule
from pyvelo.manage.state import Sending
from pyvelo.manage.state_store import Store
from pyvelo.manage.steps import Write
from rule_match_cases import DC_SERVERS
from schedule_documents import DOCS, with_edge, with_new_neighbor, with_profile
from schedule_helpers import GROUP, HUB_1, SPOKE

SKIPPED: Final = (
    "device settings of Profile ut1-spoke changed outside the run as it was written;"
    " the VCO skipped the data"
)
SKIPPED_RULES: Final = (
    " changed outside the run as it was written; the VCO skipped the data but updated"
    " its group references from the rules sent"
)
HUB_RULE: Final = BusinessPolicyRule.model_validate(
    {
        "name": "web",
        "match": {},
        "action": {
            "priority": "normal",
            "scope": "internet",
            "backhaul_hubs": [HUB_1.name],
            "routes": {"internet": "backhaul"},
        },
    }
)
EDGES_MAY_DIFFER: Final = "; edges on the profile may have changed all the same"
REFUSED: Final = (
    "the VCO refused the write: device settings of Profile ut1-spoke changed outside"
    " the run since it was read; nothing stored"
)


type Edit = Callable[[Row], None]


def with_rules(docs: Documents, **rules: tuple[UserModel, ...]) -> Documents:
    spoke = docs.profiles[SPOKE.name]
    segment = spoke.segments[GLOBAL_SEGMENT].model_copy(update=rules)
    segments = {**spoke.segments, GLOBAL_SEGMENT: segment}
    return with_profile(docs, spoke.model_copy(update={"segments": segments}))


def without_firewall_rules(docs: Documents) -> Documents:
    return with_rules(docs, firewall=())


async def seeded(root: Path) -> tuple[FakeVco, Row]:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    await record_in(fake, U1, root)
    return fake, device_settings_row(fake, ids_of(root)[SPOKE])


def wss_rule(kind: str) -> Json:
    return {"action": {"edge2CloudRouteAction": {"routeCfg": {"type": kind}}}}


def segment(section: str, field: str, rows: list[Json]) -> dict[str, Json]:
    return {"segments": [{}, {section: {field: rows}}]}


def outside_edit(row: Row) -> None:
    row["data"]["outside"] = True


def edit_before_write(fake: FakeVco, row: Row) -> None:
    fake.edit_before_next(
        UPDATE, lambda: fake.store.other_writer(row["id"], outside_edit)
    )


def updates(fake: FakeVco, since: int = 0) -> list[dict[str, Any]]:
    return [params for method, params in sent_since(fake, since) if method == UPDATE]


async def test_a_write_sends_the_version_read_and_leaves_out_unchanged_refs(
    tmp_path: Path,
) -> None:
    fake, row = await seeded(tmp_path)
    version = row["version"]
    refs = row["refs"]
    assert (await run(fake, LEASE_8, tmp_path)).ok
    (sent,) = updates(fake)
    assert (sent["id"], sent["version"]) == (row["id"], version)
    assert "refs" not in sent["_update"]
    assert fake.store.rows[row["id"]]["refs"] == refs


async def test_a_write_that_drops_the_last_ref_sends_empty_refs(tmp_path: Path) -> None:
    fake, _ = await seeded(tmp_path)
    row = fake.store.module_row(ids_of(tmp_path)[SPOKE], "firewall")
    assert row["refs"]
    assert (await run(fake, without_firewall_rules(U1), tmp_path)).ok
    (sent,) = updates(fake)
    assert sent["_update"]["refs"] == {}
    assert not fake.store.rows[row["id"]].get("refs")


@pytest.mark.parametrize(
    ("ref", "sends"),
    [("deviceSettings:css:site", True), ("deviceSettings:vnfs:edge", False)],
)
async def test_unchanged_refs_are_sent_where_the_vco_would_rebuild_them(
    ref: str, *, sends: bool, tmp_path: Path
) -> None:
    fake, row = await seeded(tmp_path)
    held = row["refs"]["deviceSettings:segment"]
    row["refs"][ref] = {**held, "id": 990_001, "ref": ref}
    refs = copy.deepcopy(row["refs"])
    assert (await run(fake, LEASE_8, tmp_path)).ok
    (sent,) = updates(fake)
    assert sent["_update"].get("refs") == (refs if sends else None)


REFS: Final[dict[str, Json]] = {"deviceSettings:segment": {"id": 1}}


@pytest.mark.parametrize(
    ("source", "data", "sends"),
    [
        ("deviceSettings", segment("css", "sites", []), False),
        ("deviceSettings", segment("css", "sites", [{}, {"a": 1}]), True),
        ("deviceSettings", segment("handOffGateways", "gatewayList", [{"a": 1}]), True),
        (
            "deviceSettings",
            segment("handOffControllers", "gatewayList", [{"a": 1}]),
            True,
        ),
        ("deviceSettings", segment("edgeDirect", "providers", [{"a": 1}]), True),
        ("deviceSettings", {"vnfs": {"securityVnf": {"vms": []}}}, True),
        ("deviceSettings", {"vnfs": {"edge": {"logicalId": "e"}}}, False),
        ("deviceSettings", {"zscaler": {"config": {"enabled": True}}}, True),
        ("deviceSettings", {"zscaler": {"config": {"enabled": False}}}, False),
        ("deviceSettings", {"zscaler": {"deployment": {"location": {"a": 1}}}}, True),
        ("QOS", {"segments": [{"rules": [wss_rule("wssIntegration")]}]}, True),
        ("QOS", {"segments": [{"rules": [wss_rule("edgeHub")]}]}, False),
        ("firewall", {"zscaler": {"config": {"enabled": True}}}, False),
    ],
)
def test_unchanged_refs_are_sent_with_settings_the_vco_makes_rows_from(
    source: Module, data: dict[str, Json], *, sends: bool
) -> None:
    assert refs_to_send(source, data, REFS, dict(REFS)) == (REFS if sends else None)


def test_unchanged_refs_are_sent_for_a_policy_holding_a_wss_row() -> None:
    refs: dict[str, Json] = {"deviceSettings:wssIntegration": {"id": 1}}
    assert refs_to_send("QOS", {}, refs, dict(refs)) == refs
    assert refs_to_send("firewall", {}, refs, dict(refs)) is None


async def test_a_whole_build_passes_a_vco_that_refuses_stale_versions(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    fake.store.conditional_check = True
    assert (await run(fake, DOCS, tmp_path)).ok
    assert all(sent["version"] for sent in updates(fake))
    assert await converged(fake, DOCS, tmp_path)


async def test_a_build_goes_on_after_a_skipped_write(tmp_path: Path) -> None:
    fake, made = await stopped_while_building_spoke(tmp_path)
    row = device_settings_row(fake, made)
    edit_before_write(fake, row)
    stopped = (await run(fake, DOCS, tmp_path)).executed
    assert stopped is not None
    assert stopped.stop is not None
    assert "the VCO skipped the data" in stopped.stop.reason
    assert await converged_after_one_run(fake, DOCS, tmp_path)


async def test_a_skip_is_reported_when_the_reread_after_it_fails(
    tmp_path: Path,
) -> None:
    fake, row = await seeded(tmp_path)

    def edit_and_fail() -> None:
        fake.store.other_writer(row["id"], outside_edit)
        fake.fail_next(READ)

    fake.edit_before_next(UPDATE, edit_and_fail)
    executed = (await run(fake, LEASE_8, tmp_path)).executed
    assert executed is not None
    assert executed.stop is not None
    assert executed.sent == 1
    assert executed.stop.reason.startswith(SKIPPED + EDGES_MAY_DIFFER)
    assert "the re-read after it failed" in executed.stop.reason


async def test_a_skipped_write_stops_the_run_and_keeps_the_outside_edit(
    tmp_path: Path,
) -> None:
    fake, row = await seeded(tmp_path)
    edit_before_write(fake, row)
    report = await run(fake, LEASE_8, tmp_path)
    assert report.executed is not None
    assert report.executed.stop is not None
    assert (report.executed.done, report.executed.sent) == (0, 1)
    assert report.executed.stop.reason == (
        SKIPPED + EDGES_MAY_DIFFER + "; now read differently: ut1-spoke-1, ut1-spoke-2"
    )
    assert fake.store.rows[row["id"]]["data"]["outside"] is True
    assert await converged_after_one_run(fake, LEASE_8, tmp_path)


async def converged_after_one_run(fake: FakeVco, docs: Documents, root: Path) -> bool:
    assert (await run(fake, docs, root)).ok
    return await converged(fake, docs, root)


async def test_a_refused_write_stops_the_run_with_nothing_stored(
    tmp_path: Path,
) -> None:
    fake, row = await seeded(tmp_path)
    fake.store.conditional_check = True
    edit_before_write(fake, row)
    report = await run(fake, LEASE_8, tmp_path)
    assert report.executed is not None
    assert report.executed.stop is not None
    assert (report.executed.done, report.executed.sent) == (0, 0)
    assert report.executed.stop.reason == REFUSED
    assert await converged_after_one_run(fake, LEASE_8, tmp_path)


def with_action(docs: Documents, action: Literal["allow", "deny"]) -> Documents:
    first, *rest = docs.profiles[SPOKE.name].segments[GLOBAL_SEGMENT].firewall
    changed = first.model_copy(update={"action": action})
    return with_rules(docs, firewall=(changed, *rest))


def with_policy_group(docs: Documents) -> Documents:
    policy = docs.profiles[SPOKE.name].segments[GLOBAL_SEGMENT].business_policy
    first, *rest = policy
    match = first.match.model_copy(update={"destination": DC_SERVERS})
    return with_rules(
        docs, business_policy=(first.model_copy(update={"match": match}), *rest)
    )


def remove_rules(row: Row) -> None:
    for entry in row["data"]["segments"]:
        entry["outbound"] = []
    del row["refs"][ADDRESS_GROUP_REF]


STUCK: Final = (
    "; named in its group references but used by none of its rules, so the VCO"
    " refuses to delete: address group ut1-dc-servers"
)
UNPROTECTED: Final = (
    "; used by its rules but missing from its group references, so this module does"
    " not stop a delete: address group ut1-dc-servers"
)


def corrected_by(module: str) -> str:
    return (
        f"; to correct the group references, save any change to that {module}: run"
        " again if the files still have a change for it, or make the draft's change"
        " again in a new draft"
    )


async def skipped_reason(
    fake: FakeVco, docs: Documents, root: Path, module_id: int, edit: Edit
) -> str:
    fake.edit_before_next(UPDATE, lambda: fake.store.other_writer(module_id, edit))
    executed = (await run(fake, docs, root)).executed
    assert executed is not None
    assert executed.stop is not None
    assert executed.sent == 1
    return executed.stop.reason


@pytest.mark.parametrize(
    ("module", "docs", "edit", "sends_refs", "groups"),
    [
        ("firewall", without_firewall_rules(U1), outside_edit, True, UNPROTECTED),
        ("firewall", with_action(U1, "allow"), remove_rules, False, STUCK),
        ("firewall", with_action(U1, "allow"), outside_edit, False, ""),
        ("QOS", with_policy_group(U1), outside_edit, True, STUCK),
    ],
    ids=["unprotected", "stuck, refs left out", "neither", "business policy"],
)
async def test_a_skipped_rule_write_names_the_groups_with_wrong_references(  # noqa: PLR0913 (one case's parts)
    module: RuleModule,
    docs: Documents,
    edit: Edit,
    groups: str,
    tmp_path: Path,
    *,
    sends_refs: bool,
) -> None:
    fake, _ = await seeded(tmp_path)
    row = fake.store.module_row(ids_of(tmp_path)[SPOKE], module)
    reason = await skipped_reason(fake, docs, tmp_path, row["id"], edit)
    (sent,) = updates(fake)
    assert ("refs" in sent["_update"]) is sends_refs
    name = MODULE_NAMES[module]
    assert reason == (
        f"{name} of Profile ut1-spoke{SKIPPED_RULES}{EDGES_MAY_DIFFER}"
        + (groups + corrected_by(name) if groups else "")
    )


@pytest.mark.parametrize("removes", [False, True], ids=["added", "removed"])
async def test_a_skipped_policy_write_tells_that_its_hub_references_are_stored(
    tmp_path: Path, *, removes: bool
) -> None:
    fake, _ = await seeded(tmp_path)
    profile = ids_of(tmp_path)[SPOKE]
    policy = U1.profiles[SPOKE.name].segments[GLOBAL_SEGMENT].business_policy
    hub_docs = with_rules(U1, business_policy=(HUB_RULE, *policy))
    if removes:
        assert (await run(fake, hub_docs, tmp_path)).ok
    row = fake.store.module_row(profile, "QOS")
    docs = U1 if removes else hub_docs
    reason = await skipped_reason(fake, docs, tmp_path, row["id"], outside_edit)
    assert reason == (
        f"business policy of Profile ut1-spoke{SKIPPED_RULES}, and stored the other"
        f" references sent{EDGES_MAY_DIFFER}"
    )
    stored = fake.store.module_row(profile, "QOS")
    assert bool(module_refs(stored, BACKHAUL_REF)) is not removes


async def test_a_run_again_after_a_skipped_rule_write_corrects_the_references(
    tmp_path: Path,
) -> None:
    fake, _ = await seeded(tmp_path)
    profile = ids_of(tmp_path)[SPOKE]
    row = fake.store.module_row(profile, "firewall")
    docs = without_firewall_rules(U1)
    reason = await skipped_reason(fake, docs, tmp_path, row["id"], outside_edit)
    assert UNPROTECTED in reason
    assert await converged_after_one_run(fake, docs, tmp_path)
    assert group_ids_used(fake.store.module_row(profile, "firewall")["data"]) == set()


async def test_a_skipped_rule_write_says_when_the_groups_could_not_be_checked(
    tmp_path: Path,
) -> None:
    fake, _ = await seeded(tmp_path)
    row = fake.store.module_row(ids_of(tmp_path)[SPOKE], "firewall")

    def edit_and_fail(row: Row) -> None:
        outside_edit(row)
        fake.fail_next(READ)

    docs = without_firewall_rules(U1)
    reason = await skipped_reason(fake, docs, tmp_path, row["id"], edit_and_fail)
    assert reason.startswith(f"firewall of Profile ut1-spoke{SKIPPED_RULES}")
    assert "the re-read after it failed" in reason
    assert reason.endswith(
        "; its group references could not be checked" + corrected_by("firewall")
    )


@pytest.mark.parametrize(
    ("stored", "sent", "groups"),
    [(False, True, STUCK), (True, False, UNPROTECTED), (True, True, "")],
    ids=["stuck", "unprotected", "neither"],
)
async def test_a_skipped_rule_write_of_an_edge_names_the_groups_too(
    monkeypatch: pytest.MonkeyPatch, *, stored: bool, sent: bool, groups: str
) -> None:
    fake, store = FakeVco(SPOKE_EDGES_STAGE), Store()
    await record_all(fake, U1, store)
    row = fake.store.module_row(edge_configuration_named(fake, HUB_1.name), "firewall")
    group = stored_object(fake, GROUP.name)

    def data(*, used: bool) -> Row:
        rule = {"name": "x", "match": {"dAddressGroup": group["logicalId"]}}
        return {"segments": [{"outbound": [rule] if used else []}]}

    row["data"] = data(used=stored)
    if stored:
        fake.store.add_ref_row(row, ADDRESS_GROUP_REF, group["id"])
    write = ModuleWrite(
        row["id"],
        row["version"],
        data(used=sent) | {"changed": True},
        None,
        changes=True,
        value=None,
        sending=Sending(frozenset(), {}),
        preserved=frozenset(),
    )
    context = await context_for(fake, U1, store)
    # No edge rule is written yet, so nothing builds such a write.
    monkeypatch.setattr(execute_module, "build_write", lambda *_: write)
    fake.edit_before_next(
        UPDATE, lambda: fake.store.other_writer(row["id"], outside_edit)
    )
    step = Write(HUB_1, "firewall", (), "build")
    stop = (await execute_module.execute([step], context, store)).stop
    assert stop is not None
    assert stop.reason == f"firewall of Edge ut1-hub-1{SKIPPED_RULES}" + (
        groups + corrected_by("firewall") if groups else ""
    )


async def test_a_skipped_edge_write_says_nothing_of_other_edges(
    tmp_path: Path,
) -> None:
    fake, _ = await seeded(tmp_path)
    hub = U1.edges[HUB_1.name]
    configuration = edge_configuration(fake, tmp_path, HUB_1)
    edit_before_write(fake, device_settings_row(fake, configuration))
    docs = with_edge(U1, with_new_neighbor(hub))
    executed = (await run(fake, docs, tmp_path)).executed
    assert executed is not None
    assert executed.stop is not None
    assert executed.stop.reason == (
        "device settings of Edge ut1-hub-1 changed outside the run as it was written;"
        " the VCO skipped the data but stored the refs sent"
    )


async def test_a_module_read_with_no_version_is_not_written(tmp_path: Path) -> None:
    fake, row = await seeded(tmp_path)
    del row["version"]
    executed = (await run(fake, LEASE_8, tmp_path)).executed
    assert executed is not None
    assert executed.stop is not None
    assert "device settings was read with no version" in executed.stop.reason
    assert not updates(fake)
