import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

import httpx2
import pytest
from execute_helpers import (
    U1,
    applied,
    context_for,
    edit_before_call,
    lower_default_rule,
    record_all,
    steps_of,
    store_text,
)
from fake_vco import CLONE, PROVISION, UPDATE, FakeVco
from fake_vco_seed import LICENCE
from lab_replay import is_write
from lab_stages import SPOKE_EDGES_STAGE
from manage_segment_helpers import unreadable_default_rule
from pyvelo.client.exceptions import VcoHttpError
from pyvelo.core.json import Json
from pyvelo.manage import execute as execute_module
from pyvelo.manage.compare import FieldOutcome
from pyvelo.manage.execute import execute
from pyvelo.manage.execute_context import Context, new_resources
from pyvelo.manage.flatten import FieldPath, Flat, flatten, starts_with, under
from pyvelo.manage.load import Documents
from pyvelo.manage.model import Profile
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.profile import Segment
from pyvelo.manage.operations.create import CreateProfile, ProvisionEdge
from pyvelo.manage.state import state_after, with_changes
from pyvelo.manage.state_folder import FolderStore
from pyvelo.manage.steps import Call, Write
from schedule_documents import DOCS, with_guest_lease, with_profile
from schedule_helpers import HUB, SPOKE, SPOKE_1

CHANGED: Final = (
    "business policy of Profile ut1-spoke changed outside the run since it was read;"
    " nothing sent"
)
POLICY: Final[FieldPath] = ("segments", GLOBAL_SEGMENT, "business_policy")
CORP_DHCP: Final[FieldPath] = ("vlans", "corp", "dhcp")
TWELVE_HOURS: Final[Json] = {"mode": "server", "lease": "12h"}
LICENCES: Final = "license/getEnterpriseEdgeLicenses"


def with_rule_priority(profile: Profile, priority: str) -> Profile:
    segment = profile.segments[GLOBAL_SEGMENT]
    first, *rest = segment.business_policy
    action = first.action.model_copy(update={"priority": priority})
    rules = (first.model_copy(update={"action": action}), *rest)
    segments = {
        **profile.segments,
        GLOBAL_SEGMENT: segment.model_copy(update={"business_policy": rules}),
    }
    return profile.model_copy(update={"segments": segments})


def spoke_changed(*, lease: bool = False, rule: bool = False) -> Documents:
    spoke = U1.profiles["ut1-spoke"]
    if lease:
        spoke = with_guest_lease(spoke, 12)
    if rule:
        spoke = with_rule_priority(spoke, "low")
    return with_profile(U1, spoke)


def module_id(context: Context, module: str, profile: str = "ut1-spoke") -> int:
    found = context.snapshot.profiles[profile].modules[module]["id"]
    assert isinstance(found, int)
    return found


def rename_first_rule(row: dict[str, Any]) -> None:
    row["data"]["segments"][0]["rules"][0]["name"] = "renamed"


def stored_lease(fake: FakeVco, row: int, vlan: str) -> int:
    networks = fake.store.rows[row]["data"]["lan"]["networks"]
    return next(n["dhcp"]["leaseTimeSeconds"] for n in networks if n["name"] == vlan)


def methods(fake: FakeVco) -> list[str]:
    return [m for m, _ in fake.calls]


async def test_a_module_write_sends_only_when_it_changes(tmp_path: Path) -> None:
    fake, store, context = await applied(tmp_path, spoke_changed(rule=True))
    fake.calls.clear()
    unchanged = await execute([Write(SPOKE, "QOS", (), "build")], context, store)
    assert (unchanged.done, unchanged.sent, unchanged.stop) == (1, 0, None)
    assert UPDATE not in methods(fake)

    steps = steps_of(context, spoke_changed(rule=True))
    assert [(s.resource, getattr(s, "source", None)) for s in steps] == [(SPOKE, "QOS")]
    done = await execute(steps, context, store)
    assert (done.done, done.sent, done.stop) == (1, 1, None)
    assert methods(fake).count(UPDATE) == 1


async def test_a_module_changed_since_it_was_read_stops_the_run(
    tmp_path: Path,
) -> None:
    docs = spoke_changed(rule=True)
    fake, store, context = await applied(tmp_path, docs)
    fake.store.other_writer(module_id(context, "QOS"), rename_first_rule)
    done = await execute(steps_of(context, docs), context, store)
    assert done.stop is not None
    assert (done.stop.step, done.stop.reason) == (1, CHANGED)
    assert UPDATE not in methods(fake)


async def test_an_outside_edit_to_a_later_write_stops_at_that_write(
    tmp_path: Path,
) -> None:
    hub = with_rule_priority(U1.profiles["ut1-hub"], "low")
    docs = with_profile(spoke_changed(lease=True, rule=True), hub)
    fake, store, context = await applied(tmp_path, docs)
    steps = steps_of(context, docs)
    assert [(s.resource, getattr(s, "source", None)) for s in steps[:3]] == [
        (HUB, "QOS"),
        (SPOKE, "deviceSettings"),
        (SPOKE, "QOS"),
    ]
    qos = module_id(context, "QOS")
    context.reread = edit_before_call(
        context.reread, 3, lambda: fake.store.other_writer(qos, rename_first_rule)
    )
    fake.calls.clear()
    done = await execute(steps, context, store)
    assert done.stop is not None
    assert (done.done, done.sent, done.stop.step, done.stop.reason) == (
        2,
        2,
        3,
        CHANGED,
    )
    assert methods(fake).count(UPDATE) == 2


async def test_a_create_writes_pending_then_its_id(tmp_path: Path) -> None:
    fake = FakeVco("06-hub-cloud-vpn")
    store = FolderStore(tmp_path, "lab")
    await record_all(fake, DOCS, store)
    context = await context_for(fake, DOCS, store)
    seen: list[tuple[frozenset[Any], bool]] = []

    def at_clone(_params: dict[str, Any], _result: Any) -> None:
        state = store.load()
        seen.append((state.pending, SPOKE in state.ids))

    fake.after[CLONE] = at_clone
    assert SPOKE in new_resources(context)
    context.decisions = {}
    done = await execute([Call(CreateProfile(SPOKE))], context, store)
    assert done.stop is None
    assert seen == [(frozenset({SPOKE}), False)]
    state = store.load()
    assert (state.pending, SPOKE in state.ids, SPOKE in new_resources(context)) == (
        frozenset(),
        True,
        False,
    )


async def test_a_failed_create_stops_and_drops_its_line(tmp_path: Path) -> None:
    fake = FakeVco("06-hub-cloud-vpn")
    store = FolderStore(tmp_path, "lab")
    await record_all(fake, DOCS, store)
    context = await context_for(fake, DOCS, store)
    fake.fail_next(CLONE)
    done = await execute([Call(CreateProfile(SPOKE))], context, store)
    assert done.stop is not None
    assert done.stop.step == 1
    assert re.match(r"^the call failed: .*; nothing sent$", done.stop.reason)
    assert SPOKE not in store.id_lines()


async def test_a_create_failing_with_an_http_error_keeps_its_pending_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeVco("06-hub-cloud-vpn")
    store = FolderStore(tmp_path, "lab")
    await record_all(fake, DOCS, store)
    context = await context_for(fake, DOCS, store)

    async def bad_gateway(*_args: object, **_kwargs: object) -> int:
        raise VcoHttpError(502, "bad gateway")

    monkeypatch.setattr(execute_module, "send", bad_gateway)
    done = await execute([Call(CreateProfile(SPOKE))], context, store)
    assert done.stop is not None
    assert store.load().pending == {SPOKE}


@pytest.mark.parametrize("error", [httpx2.ConnectError, httpx2.ConnectTimeout])
async def test_a_create_whose_connection_failed_drops_its_line(
    error: type[httpx2.TransportError],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeVco("06-hub-cloud-vpn")
    store = FolderStore(tmp_path, "lab")
    await record_all(fake, DOCS, store)
    context = await context_for(fake, DOCS, store)

    async def unreachable(*_args: object, **_kwargs: object) -> int:
        raise error("connection refused")

    monkeypatch.setattr(execute_module, "send", unreachable)
    done = await execute([Call(CreateProfile(SPOKE))], context, store)
    assert done.stop is not None
    assert done.stop.reason.endswith("; nothing sent")
    assert SPOKE not in store.id_lines()


async def test_a_resource_gone_after_its_module_write_stops(tmp_path: Path) -> None:
    docs = spoke_changed(lease=True)
    fake, store, context = await applied(tmp_path, docs)
    made = store.load().ids[SPOKE]
    steps = steps_of(context, docs)

    def delete_spoke() -> None:
        fake.store.edges.clear()
        del fake.store.configurations[made]

    context.reread = edit_before_call(context.reread, 2, delete_spoke)
    done = await execute(steps, context, store)
    assert done.stop is not None
    assert (done.sent, done.stop.reason) == (
        1,
        "Profile ut1-spoke reads differently after the write: it is gone",
    )


async def test_a_licence_read_whose_answer_is_lost_sends_nothing(
    tmp_path: Path,
) -> None:
    fake = FakeVco("08-hub-designated")
    store = FolderStore(tmp_path, "lab")
    await record_all(fake, DOCS, store)
    context = await context_for(fake, DOCS, store)
    fake.lose_next(LICENCES)
    op = ProvisionEdge(SPOKE_1, SPOKE, "edge6X0", LICENCE)
    done = await execute([Call(op)], context, store)
    assert done.stop is not None
    assert (done.sent, done.stop.reason) == (
        0,
        "the call failed: cannot read the licences: the answer was lost; nothing sent",
    )
    assert PROVISION not in methods(fake)


async def test_a_failed_module_write_stops(tmp_path: Path) -> None:
    docs = spoke_changed(lease=True)
    fake, store, context = await applied(tmp_path, docs)
    before = store_text(tmp_path)
    fake.store.fail_writes.add(1)
    done = await execute(steps_of(context, docs), context, store)
    assert done.stop is not None
    assert (done.done, done.sent, done.stop.step) == (0, 0, 1)
    assert re.match(r"^the call failed: .*; nothing sent$", done.stop.reason)
    assert store_text(tmp_path) == before


async def test_a_failed_reread_after_a_sent_write_says_it_was_sent(
    tmp_path: Path,
) -> None:
    docs = spoke_changed(lease=True)
    fake, store, context = await applied(tmp_path, docs)
    fake.fail_next("enterprise/getEnterprise", nth=2)
    done = await execute(steps_of(context, docs), context, store)
    assert done.stop is not None
    assert (done.sent, done.stop.step) == (1, 1)
    assert done.stop.reason.startswith(
        "the step was sent, but the re-read after it failed: cannot read the enterprise"
    )


async def test_a_failed_fetch_before_a_write_sends_nothing(tmp_path: Path) -> None:
    docs = spoke_changed(lease=True)
    fake, store, context = await applied(tmp_path, docs)
    fake.fail_next("enterprise/getEnterprise", nth=1)
    done = await execute(steps_of(context, docs), context, store)
    assert done.stop is not None
    assert done.sent == 0
    assert re.match(
        r"^the re-read failed: cannot read the enterprise.*; nothing sent$",
        done.stop.reason,
    )


async def test_a_lost_answer_counts_as_sent(tmp_path: Path) -> None:
    docs = spoke_changed(lease=True)
    fake, store, context = await applied(tmp_path, docs)
    fake.lose_next(UPDATE)
    done = await execute(steps_of(context, docs), context, store)
    assert done.stop is not None
    assert (done.sent, done.stop.step) == (1, 1)
    assert done.stop.reason.endswith("the VCO may have applied it")


async def test_a_refused_connection_sends_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    docs = spoke_changed(lease=True)
    _, store, context = await applied(tmp_path, docs)

    async def refuse(*_args: object, **_kwargs: object) -> None:
        raise httpx2.ConnectError("refused")

    monkeypatch.setattr(execute_module, "write_module", refuse)
    done = await execute(steps_of(context, docs), context, store)
    assert done.stop is not None
    assert done.sent == 0
    assert done.stop.reason == "the call failed: refused; nothing sent"


def writes(fake: FakeVco) -> list[str]:
    return [m for m in methods(fake) if is_write(m)]


async def test_the_step_limit_stops_after_k_steps(tmp_path: Path) -> None:
    fake = FakeVco()
    store = FolderStore(tmp_path, "lab")
    context = await context_for(fake, DOCS, store)
    steps = steps_of(context, DOCS)
    done = await execute(steps, context, store, limit=3)
    assert done.stop is not None
    assert (done.done, done.stop.step, done.stop.reason) == (3, 4, "step limit")
    assert writes(fake) == [
        "enterprise/insertObjectGroup",
        CLONE,
        *[UPDATE] * (done.sent - 2),
    ]


async def test_a_new_resource_is_recorded_after_its_last_build_step(
    tmp_path: Path,
) -> None:
    hub_file = "lab/resources/profiles/ut1-hub.yaml"
    docs = DOCS
    for limit, built in ((4, False), (6, True)):
        root = tmp_path / str(limit)
        fake = FakeVco()
        store = FolderStore(root, "lab")
        context = await context_for(fake, docs, store)
        steps = steps_of(context, docs)
        assert [s.resource for s in steps[1:6]] == [HUB] * 5
        done = await execute(steps, context, store, limit=limit)
        assert done.done == limit
        files = store_text(root)
        assert (hub_file in files) is built
        assert ("lab/building/profiles/ut1-hub.yaml" in files) is not built
    wanted = flatten(context.desired[HUB])
    assert store.load().previous[HUB] == state_after(None, wanted, ())


async def test_a_recorded_resource_is_written_per_verified_step(
    tmp_path: Path,
) -> None:
    docs = spoke_changed(lease=True, rule=True)
    _, store, context = await applied(tmp_path, docs)
    previous = context.previous[SPOKE]
    steps = steps_of(context, docs)
    first = steps[0]
    assert isinstance(first, Write)
    assert first.source == "deviceSettings"
    done = await execute(steps, context, store, limit=1)
    assert done.done == 1
    stored = store.load().previous[SPOKE]
    assert stored == with_changes(previous, first.changes)
    assert under(stored.leaves, (POLICY,)) == under(previous.leaves, (POLICY,))


async def test_a_held_field_keeps_its_previous_value(tmp_path: Path) -> None:
    docs = spoke_changed(rule=True)
    fake = FakeVco(SPOKE_EDGES_STAGE)
    store = FolderStore(tmp_path, "lab")
    await record_all(fake, U1, store)
    recorded = store.load().previous[SPOKE]
    assert recorded.leaves[CORP_DHCP] != TWELVE_HOURS
    store.write_resource(
        SPOKE, Flat({**recorded.leaves, CORP_DHCP: TWELVE_HOURS}, recorded.fixed)
    )
    context = await context_for(fake, docs, store)
    context.holds = {SPOKE: {CORP_DHCP: "unreadable"}}
    done = await execute(steps_of(context, docs), context, store)
    assert done.stop is None
    assert store.load().previous[SPOKE].leaves[CORP_DHCP] == TWELVE_HOURS


async def test_a_drifted_leaf_in_a_written_field_is_kept(tmp_path: Path) -> None:
    docs = spoke_changed(lease=True)
    fake = FakeVco(SPOKE_EDGES_STAGE)
    store = FolderStore(tmp_path, "lab")
    await record_all(fake, U1, store)
    context = await context_for(fake, U1, store)
    settings = module_id(context, "deviceSettings")

    def shorter_corp_lease(row: dict[str, Any]) -> None:
        for network in row["data"]["lan"]["networks"]:
            if network["name"] == "corp":
                network["dhcp"]["leaseTimeSeconds"] = 3600

    fake.store.other_writer(settings, shorter_corp_lease)
    context = await context_for(fake, docs, store)
    done = await execute(steps_of(context, docs), context, store)
    assert done.stop is None
    assert done.sent == 1
    assert stored_lease(fake, settings, "corp") == 3600
    assert stored_lease(fake, settings, "guest") == 12 * 3600


async def test_a_verify_mismatch_stops(tmp_path: Path) -> None:
    docs = spoke_changed(lease=True)
    fake, store, context = await applied(tmp_path, docs)
    settings = module_id(context, "deviceSettings")

    def rename_guest(new: dict[str, Any], _old: dict[str, Any] | None) -> None:
        if new["id"] != settings:
            return
        for network in new["data"]["lan"]["networks"]:
            if network["name"] == "guest":
                network["name"] = "guest-renamed"

    fake.store.on_store.append(rename_guest)
    done = await execute(steps_of(context, docs), context, store)
    assert done.stop is not None
    assert done.stop.reason.startswith(
        "Profile ut1-spoke reads differently after the write: "
    )
    assert "vlans.guest-renamed.vlan_id" in done.stop.reason


async def test_a_profile_renamed_outside_during_its_write_is_followed(
    tmp_path: Path,
) -> None:
    docs = spoke_changed(lease=True)
    fake, store, context = await applied(tmp_path, docs)
    settings = module_id(context, "deviceSettings")

    def rename_spoke(new: dict[str, Any], _old: dict[str, Any] | None) -> None:
        if new["id"] == settings:
            fake.store.configurations[new["configurationId"]]["name"] = "elsewhere"

    fake.store.on_store.append(rename_spoke)
    steps = steps_of(context, docs)
    done = await execute(steps, context, store)
    assert (done.done, done.stop) == (len(steps), None)


RULES: Final[FieldPath] = ("segments", GLOBAL_SEGMENT, "default_rules")
SEGMENT: Final[FieldPath] = ("segments", GLOBAL_SEGMENT)


def under_rules(flat: Flat) -> Mapping[FieldPath, object]:
    return under(flat.leaves, (RULES,))


async def test_a_fresh_build_replans_nothing_for_the_hub(tmp_path: Path) -> None:
    fake = FakeVco()
    store = FolderStore(tmp_path, "lab")
    context = await context_for(fake, DOCS, store)
    done = await execute(steps_of(context, DOCS), context, store)
    assert done.stop is None
    again = await context_for(fake, DOCS, store)
    assert HUB not in {c.key for c in again.plan.resources}
    assert under_rules(store.load().previous[HUB]) == {}


def without_default_rules(profile: Profile) -> Profile:
    segment = profile.segments[GLOBAL_SEGMENT].model_copy(
        update={"default_rules": None}
    )
    return profile.model_copy(
        update={"segments": {**profile.segments, GLOBAL_SEGMENT: segment}}
    )


async def test_default_rules_no_longer_stated_are_released(tmp_path: Path) -> None:
    hub = without_default_rules(with_rule_priority(U1.profiles["ut1-hub"], "low"))
    docs = with_profile(U1, hub)
    fake = FakeVco(SPOKE_EDGES_STAGE)
    store = FolderStore(tmp_path, "lab")
    await record_all(fake, U1, store)
    recorded = under_rules(store.load().previous[HUB])
    assert recorded
    qos = module_id(await context_for(fake, U1, store), "QOS", "ut1-hub")
    fake.store.other_writer(qos, lower_default_rule)
    context = await context_for(fake, docs, store)
    (hub_plan,) = (c for c in context.plan.resources if c.key == HUB)
    released = {c.outcome for c in hub_plan.changes if starts_with(c.path, RULES)}
    assert released == {FieldOutcome.RELEASED}
    done = await execute(steps_of(context, docs), context, store)
    assert done.stop is None
    assert under_rules(store.load().previous[HUB]) == {}
    stored = fake.store.rows[qos]["data"]["segments"][0]["defaults"][0]["action"]
    assert stored["QoS"]["rxScheduler"]["priority"] == "low"
    again = await context_for(fake, docs, store)
    assert not rules_or_segment(again)


def with_hub_segments(segments: dict[str, Segment]) -> Documents:
    hub = DOCS.profiles["ut1-hub"].model_copy(update={"segments": segments})
    return with_profile(DOCS, hub)


def rules_or_segment(context: Context) -> list[FieldPath]:
    return [p for p, _ in hub_changes(context) if p == SEGMENT or starts_with(p, RULES)]


def hub_changes(context: Context) -> list[tuple[FieldPath, FieldOutcome]]:
    return [
        (c.path, c.outcome)
        for r in context.plan.resources
        if r.key == HUB
        for c in r.changes
    ]


async def built_and_replanned(
    tmp_path: Path, docs: Documents
) -> tuple[Context, Context]:
    fake = FakeVco()
    store = FolderStore(tmp_path, "lab")
    context = await context_for(fake, docs, store)
    done = await execute(steps_of(context, docs), context, store)
    assert done.stop is None
    return context, await context_for(fake, docs, store)


async def test_a_segment_the_files_leave_out_keeps_its_default_rules(
    tmp_path: Path,
) -> None:
    first, again = await built_and_replanned(tmp_path, with_hub_segments({}))
    for context in (first, again):
        assert not rules_or_segment(context)


async def test_a_segment_the_recorded_files_drop_releases_its_default_rules(
    tmp_path: Path,
) -> None:
    hub = U1.profiles["ut1-hub"].model_copy(update={"segments": {}})
    fake, store, context = await applied(tmp_path, with_profile(U1, hub))
    outcomes = {o for p, o in hub_changes(context) if p in rules_or_segment(context)}
    assert outcomes == {FieldOutcome.RELEASED}
    done = await execute(steps_of(context, with_profile(U1, hub)), context, store)
    assert done.stop is None
    again = await context_for(fake, with_profile(U1, hub), store)
    assert not rules_or_segment(again)


async def test_a_segment_stating_nothing_plans_nothing_for_it(
    tmp_path: Path,
) -> None:
    docs = with_hub_segments({GLOBAL_SEGMENT: Segment()})
    first, again = await built_and_replanned(tmp_path, docs)
    assert FieldOutcome.DRIFT not in {o for _, o in hub_changes(first)}
    assert not hub_changes(again)
    assert HUB not in {c.key for c in again.plan.resources}


async def ran(fake: FakeVco, store: FolderStore, docs: Documents) -> Context:
    context = await context_for(fake, docs, store)
    done = await execute(steps_of(context, docs), context, store)
    assert done.stop is None
    return context


async def test_a_segment_stated_fully_after_it_was_omitted_plans_quietly(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    store = FolderStore(tmp_path, "lab")
    for docs in (with_hub_segments({GLOBAL_SEGMENT: Segment()}), with_hub_segments({})):
        await ran(fake, store, docs)
    context = await ran(fake, store, DOCS)
    stated = under(flatten(context.desired[HUB]).leaves, (SEGMENT,))
    assert under(store.load().previous[HUB].leaves, (SEGMENT,)) == stated
    again = await context_for(fake, DOCS, store)
    assert HUB not in {c.key for c in again.plan.resources}


def hub_rules_only() -> Documents:
    rules = U1.profiles["ut1-hub"].segments[GLOBAL_SEGMENT].default_rules
    return with_hub_segments({GLOBAL_SEGMENT: Segment(default_rules=rules)})


async def test_a_segment_holding_only_unreadable_default_rules_releases_them(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    store = FolderStore(tmp_path, "lab")
    context = await ran(fake, store, hub_rules_only())
    assert under_rules(store.load().previous[HUB])
    fake.store.other_writer(
        module_id(context, "QOS", "ut1-hub"),
        lambda row: unreadable_default_rule(row["data"]["segments"][0]),
    )
    docs = with_hub_segments({})
    context = await context_for(fake, docs, store)
    assert {o for _, o in hub_changes(context)} == {FieldOutcome.RELEASED}
    sent = writes(fake)
    await ran(fake, store, docs)
    assert writes(fake) == sent
    assert under_rules(store.load().previous[HUB]) == {}
    again = await context_for(fake, docs, store)
    assert HUB not in {c.key for c in again.plan.resources}


async def test_a_create_answered_with_no_id_stops_and_counts_as_sent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = FolderStore(tmp_path, "lab")
    context = await context_for(FakeVco(), DOCS, store)

    async def no_id(*_args: object, **_kwargs: object) -> None:
        return None

    monkeypatch.setattr(execute_module, "send", no_id)
    done = await execute(steps_of(context, DOCS), context, store)
    assert done.stop is not None
    assert done.sent == 1
    assert done.stop.reason == "the step was sent, but the VCO answered no ID"


async def test_a_refused_connection_on_a_call_sends_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = FolderStore(tmp_path, "lab")
    context = await context_for(FakeVco(), DOCS, store)

    async def refuse(*_args: object, **_kwargs: object) -> None:
        raise httpx2.ConnectError("refused")

    monkeypatch.setattr(execute_module, "send", refuse)
    done = await execute(steps_of(context, DOCS), context, store)
    assert done.stop is not None
    assert done.sent == 0
    assert done.stop.reason == "the call failed: refused; nothing sent"
