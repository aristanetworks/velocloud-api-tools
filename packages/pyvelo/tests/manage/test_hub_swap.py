from collections.abc import AsyncIterator, Callable
from dataclasses import replace
from pathlib import Path
from typing import Any, Final, NamedTuple

import pytest
from execute_helpers import (
    configuration_named,
    converged,
    fail_read_after,
    record_in,
    run,
    run_on,
    shorten_guest_lease,
)
from fake_vco import (
    DISABLE_BACKHAUL,
    ENABLE_BACKHAUL,
    ENABLE_HUB,
    UPDATE,
    FakeVco,
    held,
)
from hub_role_ways import (
    HUB,
    OTHER,
    OWN,
    THIRD,
    Draft,
    Files,
    Wanted,
    Way,
    at,
    backhauled,
    both,
    documents,
    edited,
    own_rule,
    sent,
    spoke_vpn,
)
from lab_stages import SPOKE_EDGES_STAGE
from pyvelo.manage.compare import compare_resource
from pyvelo.manage.draft import edit
from pyvelo.manage.flatten import flatten
from pyvelo.manage.life import Life
from pyvelo.manage.model import Profile, ResourceKey
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.profile import Vpn
from pyvelo.manage.read import Observation
from pyvelo.manage.run_report import render_report
from pyvelo.manage.state_files import opened_store
from pyvelo.manage.steps import Write, steps_for
from pyvelo.manage.write_order import in_valid_order
from schedule_documents import DOCS
from schedule_helpers import SPOKE

INTERNET: Final = "Default-Internet-Other"
METHODS: Final = {
    "enable hub": ENABLE_HUB,
    "enable backhaul": ENABLE_BACKHAUL,
    "disable backhaul": DISABLE_BACKHAUL,
    "settings": UPDATE,
    "rules": UPDATE,
}


def listed(*hubs: str, conditional: bool = False) -> Vpn:
    return Vpn(hubs=hubs, backhaul=hubs, conditional_backhaul=conditional)


BEFORE: Final = Wanted(listed(HUB), {"web": (HUB,)})
AFTER: Final = Wanted(listed(OTHER), {"web": (OTHER,)})
ADD_OTHER: Final = (f"enable hub {OTHER}", f"enable backhaul {OTHER}")
BOTH_LISTED: Final = f"settings: {OTHER}+{HUB} / {OTHER}+{HUB}"
SWAP: Final = (
    *ADD_OTHER,
    BOTH_LISTED,
    f"rules: web {OTHER}",
    f"settings: {OTHER} / {OTHER}",
)


class Case(NamedTuple):
    before: Wanted
    after: Wanted
    steps: tuple[str, ...]


CASES: Final = {
    "one hub": Case(BEFORE, AFTER, SWAP),
    "one hub of several": Case(
        Wanted(listed(HUB, OTHER), {"web": (HUB, OTHER)}),
        Wanted(listed(THIRD, OTHER), {"web": (THIRD, OTHER)}),
        (
            f"enable hub {THIRD}",
            f"enable backhaul {THIRD}",
            f"settings: {THIRD}+{OTHER}+{HUB} / {THIRD}+{OTHER}+{HUB}",
            f"rules: web {THIRD}+{OTHER}",
            f"settings: {THIRD}+{OTHER} / {THIRD}+{OTHER}",
        ),
    ),
    "backhaul only": Case(
        Wanted(both(HUB), {"web": (HUB,)}),
        Wanted(both(OTHER), {"web": (OTHER,)}),
        (
            f"enable backhaul {OTHER}",
            f"settings: {HUB}+{OTHER} / {OTHER}+{HUB}",
            f"rules: web {OTHER}",
            f"settings: {HUB}+{OTHER} / {OTHER}",
            f"disable backhaul {HUB}",
        ),
    ),
    "the old hub stays listed": Case(
        BEFORE,
        Wanted(both(OTHER), {"web": (OTHER,)}),
        (
            *ADD_OTHER,
            f"settings: {HUB}+{OTHER} / {OTHER}+{HUB}",
            f"rules: web {OTHER}",
            f"settings: {HUB}+{OTHER} / {OTHER}",
            f"disable backhaul {HUB}",
        ),
    ),
    "several rules": Case(
        Wanted(listed(HUB), {"web": (HUB,), "mail": (HUB,)}),
        Wanted(listed(OTHER), {"web": (OTHER,), "mail": (OTHER,)}),
        (*SWAP[:3], f"rules: web {OTHER}, mail {OTHER}", SWAP[-1]),
    ),
    "a default rule": Case(
        Wanted(listed(HUB), defaults={INTERNET: (HUB,)}),
        Wanted(listed(OTHER), defaults={INTERNET: (OTHER,)}),
        (*SWAP[:3], f"rules: {INTERNET} {OTHER}", SWAP[-1]),
    ),
    "conditional backhaul on": Case(
        Wanted(listed(HUB, conditional=True), {"web": (HUB,)}),
        Wanted(listed(OTHER, conditional=True), {"web": (OTHER,)}),
        SWAP,
    ),
    "with another VPN setting": Case(
        BEFORE, Wanted(listed(OTHER, conditional=True), {"web": (OTHER,)}), SWAP
    ),
    "to a hub already listed: rules first": Case(
        Wanted(listed(HUB, OTHER), {"web": (HUB,)}),
        AFTER,
        SWAP[-2:],
    ),
    "a rule off a hub that loses backhaul: rules first": Case(
        BEFORE,
        Wanted(Vpn(hubs=(HUB,)), {"web": ()}),
        ("rules: no hub", f"settings: {HUB} / ", f"disable backhaul {HUB}"),
    ),
    "no rule uses the old hub: one write": Case(
        Wanted(listed(HUB), {"web": ()}),
        Wanted(listed(OTHER), {"web": ()}),
        (*ADD_OTHER, SWAP[-1]),
    ),
    "a rule keeps a hub that loses backhaul: one write": Case(
        BEFORE,
        Wanted(Vpn(hubs=(HUB,)), {"web": (HUB,)}),
        (f"settings: {HUB} / ", f"disable backhaul {HUB}"),
    ),
}


def method_of(step: str) -> str:
    return next(m for start, m in METHODS.items() if step.startswith(start))


@pytest.fixture(params=["files", "draft"])
async def way(
    request: pytest.FixtureRequest, fake: FakeVco, tmp_path: Path
) -> AsyncIterator[Way]:
    if request.param == "files":
        await record_in(fake, DOCS, tmp_path)
        yield Files(fake, tmp_path)
    else:
        yield Draft(fake)


async def files_at(root: Path, wanted: Wanted) -> tuple[FakeVco, Files]:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    await record_in(fake, DOCS, root)
    files = Files(fake, root)
    await at(fake, files, wanted)
    return fake, files


@pytest.mark.parametrize("case", CASES.values(), ids=CASES.keys())
async def test_a_hub_that_rules_use_is_swapped_in_one_run(
    fake: FakeVco, way: Way, case: Case
) -> None:
    await at(fake, way, case.before)
    since = len(fake.calls)
    await at(fake, way, case.after)
    assert sent(fake, since) == [*case.steps]


def lose(fake: FakeVco, method: str, nth: int) -> None:
    fake.lose_next(method, nth=nth)


STOPS: Final = [
    pytest.param(case, n, stop, id=f"{name}; {how} after step {n}")
    for name, case in CASES.items()
    for n in range(1, len(case.steps) + 1)
    for how, stop in (("re-read failed", fail_read_after), ("answer lost", lose))
]


@pytest.mark.parametrize(("case", "done", "stop"), STOPS)
async def test_a_swap_stopped_after_any_step_is_finished_by_the_next_run(
    fake: FakeVco,
    way: Way,
    case: Case,
    done: int,
    stop: Callable[[FakeVco, str, int], None],
) -> None:
    await at(fake, way, case.before)
    since, methods = len(fake.calls), [method_of(step) for step in case.steps[:done]]
    stop(fake, methods[-1], methods.count(methods[-1]))
    assert await way.apply(case.after) is not None
    assert sent(fake, since) == [*case.steps[:done]]
    await at(fake, way, case.after)
    assert sent(fake, since) == [*case.steps]


@pytest.mark.parametrize("done", range(1, len(SWAP)))
async def test_a_swap_stopped_between_steps_is_finished_by_the_next_run(
    tmp_path: Path, done: int
) -> None:
    fake, files = await files_at(tmp_path, BEFORE)
    since = len(fake.calls)
    _ = await run(fake, documents(AFTER), tmp_path, limit=done)
    await at(fake, files, AFTER)
    assert sent(fake, since) == [*SWAP]


async def test_the_first_settings_write_carries_the_other_changes(
    tmp_path: Path,
) -> None:
    fake, files = await files_at(tmp_path, BEFORE)
    since = len(fake.calls)
    await at(fake, files, replace(AFTER, lease=12))
    assert sent(fake, since) == [*SWAP]
    leases = [
        network["dhcp"]["leaseTimeSeconds"]
        for method, params in fake.calls[since:]
        if method == UPDATE and "lan" in (data := _data(params))
        for network in data["lan"]["networks"]
        if network["name"] == "guest"
    ]
    assert leases == [12 * 3600] * 2


def _data(params: dict[str, Any]) -> dict[str, Any]:
    data: dict[str, Any] = params["_update"]["data"]
    return data


def list_hubs(fake: FakeVco, *names: str) -> None:
    vpn = spoke_vpn(fake)
    vpn["backHaulEdges"] = [
        {
            "logicalId": edge["logicalId"],
            "name": edge["name"],
            "type": "edgeHub",
        }
        for name in names
        for edge in fake.store.edges.values()
        if edge["name"] == name
    ]


async def refused_untouched(fake: FakeVco, root: Path, wanted: Wanted) -> str:
    since = len(fake.calls)
    report = await run(fake, documents(wanted), root)
    assert report.refused is not None
    assert sent(fake, since) == []
    return report.refused


async def test_both_hubs_listed_by_someone_else_are_not_taken_for_a_stopped_swap(
    tmp_path: Path,
) -> None:
    fake, _ = await files_at(tmp_path, BEFORE)
    await at(fake, Draft(fake), Wanted(listed(OTHER, HUB)))
    refused = await refused_untouched(fake, tmp_path, AFTER)
    assert "last applied, files and VCO all differ" in refused


async def test_an_edit_made_after_a_swap_stopped_is_not_overwritten(
    tmp_path: Path,
) -> None:
    fake, files = await files_at(tmp_path, BEFORE)
    fake.lose_next(UPDATE)
    assert await files.apply(AFTER) is not None
    list_hubs(fake, HUB)
    await at(fake, Draft(fake), Wanted(Vpn(hubs=(HUB, OTHER), backhaul=(HUB, OTHER))))
    refused = await refused_untouched(fake, tmp_path, AFTER)
    assert "last applied, files and VCO all differ" in refused
    await at(fake, Draft(fake), Wanted(listed(OTHER, HUB)))
    refused = await refused_untouched(fake, tmp_path, AFTER)
    assert "last applied, files and VCO all differ" in refused


async def test_a_settings_write_the_vco_refused_leaves_no_swap_to_finish(
    tmp_path: Path,
) -> None:
    fake, files = await files_at(tmp_path, BEFORE)
    fake.fail_next(UPDATE)
    assert await files.apply(AFTER) is not None
    await at(fake, Draft(fake), Wanted(listed(OTHER, HUB)))
    refused = await refused_untouched(fake, tmp_path, AFTER)
    assert "last applied, files and VCO all differ" in refused


async def test_other_drift_still_shows_when_a_stopped_swap_is_finished(
    tmp_path: Path,
) -> None:
    fake, files = await files_at(tmp_path, BEFORE)
    since = len(fake.calls)
    fake.lose_next(UPDATE)
    assert await files.apply(AFTER) is not None
    shorten_guest_lease(fake, configuration_named(fake, SPOKE.name))
    report = await run(fake, documents(AFTER), tmp_path)
    assert not report.ok
    assert "vlans.guest.dhcp" in render_report(report)
    assert sent(fake, since) == [*SWAP]


async def test_files_changed_back_after_a_stopped_swap_take_the_new_hub_off(
    tmp_path: Path,
) -> None:
    fake, files = await files_at(tmp_path, BEFORE)
    fake.lose_next(UPDATE)
    assert await files.apply(AFTER) is not None
    since = len(fake.calls)
    await at(fake, files, BEFORE)
    assert sent(fake, since) == [f"settings: {HUB} / {HUB}"]


async def test_a_profile_edited_between_the_writes_stops_the_swap(
    fake: FakeVco, way: Way
) -> None:
    await at(fake, way, BEFORE)
    since, updates = len(fake.calls), 0

    def edit_outside(params: object, result: object) -> None:
        nonlocal updates
        del params, result
        updates += 1
        if updates == 2:
            shorten_guest_lease(fake, configuration_named(fake, SPOKE.name))

    fake.after[UPDATE] = edit_outside
    stopped = await way.apply(AFTER)
    assert stopped is not None
    assert sent(fake, since) == [*SWAP[:-1]]


@pytest.mark.parametrize(
    "after", [AFTER, Wanted(None, {"web": ()})], ids=["swap", "vpn off"]
)
async def test_files_do_not_drop_a_hub_that_an_edges_own_rule_uses(
    tmp_path: Path, after: Wanted
) -> None:
    fake, _ = await files_at(tmp_path, BEFORE)
    _ = own_rule(fake, "ut1-spoke-1", **backhauled(fake))
    refused = await refused_untouched(fake, tmp_path, after)
    assert (
        f"VPN hub {HUB} is still used by edge ut1-spoke-1's own business policy rule"
        f' "{OWN}"; change that rule first'
    ) in refused


async def test_files_do_not_drop_a_hub_that_an_unmanaged_edges_own_rule_uses(
    tmp_path: Path,
) -> None:
    fake, _ = await files_at(tmp_path, BEFORE)
    _ = own_rule(fake, THIRD, **backhauled(fake))
    docs = documents(AFTER)
    kept = {name: edge for name, edge in docs.edges.items() if name != THIRD}
    since = len(fake.calls)
    with opened_store(tmp_path, docs.target.name) as store:
        store.forget(ResourceKey("Edge", THIRD))
        report = await run_on(fake, replace(docs, edges=kept), store)
    assert report.refused is not None
    assert f'edge {THIRD}\'s own business policy rule "{OWN}"' in report.refused
    assert sent(fake, since) == []


async def test_an_edges_own_rule_added_after_a_stop_keeps_the_hub(
    tmp_path: Path,
) -> None:
    fake, _ = await files_at(tmp_path, BEFORE)
    _ = await run(fake, documents(AFTER), tmp_path, limit=3)
    rule = backhauled(fake)
    (hub,) = rule["edge2CloudRouteAction"]["routeCfg"]["backhaulEdges"]
    (hub["edgeLogicalId"],) = (
        edge["logicalId"] for edge in fake.store.edges.values() if edge["name"] == HUB
    )
    _ = own_rule(fake, "ut1-spoke-1", **rule)
    refused = await refused_untouched(fake, tmp_path, AFTER)
    assert OWN in refused


def make_unreadable(fake: FakeVco) -> None:
    policy = held(fake, configuration_named(fake, SPOKE.name), "QOS")
    rules = policy["data"]["segments"][0]["rules"]
    (row, *_) = (rule for rule in rules if rule["name"] != "web")
    row["action"]["unknownSetting"] = True


@pytest.mark.parametrize(
    "after", [AFTER, Wanted(both(OTHER), {"web": (OTHER,)})], ids=["swap", "backhaul"]
)
async def test_a_swap_is_refused_beside_a_rule_that_cannot_be_read(
    tmp_path: Path, after: Wanted
) -> None:
    fake, _ = await files_at(tmp_path, BEFORE)
    make_unreadable(fake)
    refused = await refused_untouched(fake, tmp_path, after)
    assert f'rule "web" still uses {HUB} and cannot be changed' in refused


@pytest.mark.parametrize("web", [(OTHER,), ()], ids=["swap", "no file rule"])
async def test_a_hub_that_someone_elses_rule_uses_is_not_dropped(
    tmp_path: Path, web: tuple[str, ...]
) -> None:
    before = Wanted(listed(HUB), {"web": (HUB,) if web else ()})
    fake, _ = await files_at(tmp_path, before)
    outside = {**before.rules, "outside": (HUB,)}
    await at(fake, Draft(fake), Wanted(listed(HUB), outside))
    after = Wanted(listed(OTHER), {"web": web})
    refused = await refused_untouched(fake, tmp_path, after)
    assert refused == (
        f'refused: Profile {SPOKE.name}: business policy rule "outside": it still uses'
        f" VPN hub {HUB}, which the run drops; change that rule first"
    )


async def test_a_hub_someone_else_added_stays_with_the_edges_rule_that_uses_it(
    tmp_path: Path,
) -> None:
    before = Wanted(listed(HUB), {"web": ()})
    fake, _ = await files_at(tmp_path, before)
    await at(fake, Draft(fake), Wanted(listed(OTHER, HUB)))
    _ = own_rule(fake, THIRD, **backhauled(fake))
    since = len(fake.calls)
    after = Wanted(listed(HUB, conditional=True), {"web": ()})
    report = await run(fake, documents(after), tmp_path)
    assert report.refused is None
    assert sent(fake, since) == [f"settings: {OTHER}+{HUB} / {OTHER}+{HUB}"]


async def test_a_rule_that_cannot_be_read_does_not_hold_a_hub_that_keeps_its_roles(
    tmp_path: Path,
) -> None:
    fake, _ = await files_at(tmp_path, Wanted(both(OTHER), {"web": (HUB,)}))
    make_unreadable(fake)
    since = len(fake.calls)
    vpn = both(OTHER).model_copy(update={"conditional_backhaul": True})
    report = await run(fake, documents(Wanted(vpn, {"web": (OTHER,)})), tmp_path)
    assert report.refused is None
    assert sent(fake, since) == [f"settings: {HUB}+{OTHER} / {OTHER}"]


async def test_a_deleted_rule_that_cannot_be_written_keeps_its_hubs_backhaul(
    tmp_path: Path,
) -> None:
    fake, _ = await files_at(tmp_path, Wanted(both(HUB, OTHER), {"web": (HUB,)}))
    make_unreadable(fake)
    refused = await refused_untouched(fake, tmp_path, Wanted(both(OTHER)))
    assert f'rule "web" still uses {HUB} and cannot be changed' in refused


def two_segments(first: Wanted, second: Wanted) -> Profile:
    profiles = [documents(each).profiles[SPOKE.name] for each in (first, second)]
    one, two = (profile.segments[GLOBAL_SEGMENT] for profile in profiles)
    return profiles[0].model_copy(
        update={"segments": {GLOBAL_SEGMENT: one, "Guest": two}}
    )


def test_a_swap_goes_with_turning_off_the_vpn_of_another_segment() -> None:
    before = two_segments(BEFORE, BEFORE)
    after = two_segments(AFTER, Wanted(None, {"web": ()}))
    stored = flatten(before)
    compared = compare_resource(
        SPOKE, stored, flatten(after), stored, unfinished=False, life=Life.RECORDED
    )
    found = Observation(before, {})
    steps = steps_for(compared, after, found)
    ordered = in_valid_order(SPOKE, steps, found)
    assert ordered.refused == ()
    settings, rules, last = (
        step for step in (*ordered.build, *ordered.remove) if isinstance(step, Write)
    )
    assert [step.source for step in (settings, rules, last)] == [
        "deviceSettings",
        "QOS",
        "deviceSettings",
    ]
    assert not [c for c in settings.changes if c.path[1] == "Guest"]
    assert {c.path[-1] for c in last.changes if c.path[1] == "Guest"} >= {
        "hubs",
        "backhaul",
    }


STEPS: Final = [
    f"enable hub {OTHER} on Profile {SPOKE.name} (Global Segment)",
    f"enable backhaul {OTHER} on Profile {SPOKE.name} (Global Segment)",
    f"write Profile {SPOKE.name} device settings (keeps {HUB} until the rules are saved)",  # noqa: E501
    f"write Profile {SPOKE.name} business policy",
    f"write Profile {SPOKE.name} device settings (removes {HUB})",
]


async def test_a_draft_shows_a_swap_once_and_its_steps_in_order(fake: FakeVco) -> None:
    await at(fake, Draft(fake), BEFORE)
    async with edit(fake.client()) as draft:
        await edited(draft, AFTER)
        changes = [
            f"~ vpn.backhaul: {HUB} -> {OTHER}",
            f"~ vpn.hubs: {HUB} -> {OTHER}",
            f'~ business_policy["web"].backhaul_hubs: {HUB} -> {OTHER}',
        ]
        plan = await draft.plan()
        assert sorted(map(str, plan.changes)) == sorted(changes)
        assert plan.calls == tuple(STEPS)
        applied = await draft.apply()
        assert sorted(map(str, applied.changes)) == sorted(changes)


async def test_files_show_a_swap_once_and_its_steps_in_order(tmp_path: Path) -> None:
    fake, _ = await files_at(tmp_path, BEFORE)
    text = render_report(await run(fake, documents(AFTER), tmp_path))
    at_steps = [text.index(step) for step in STEPS]
    assert at_steps == sorted(at_steps)
    assert text.count(f"vpn.hubs: {HUB} -> {OTHER}") == 1
    assert f"{OTHER}, {HUB}" not in text
    assert await converged(fake, documents(AFTER), tmp_path)


async def test_a_backhaul_move_says_which_hub_loses_the_role(fake: FakeVco) -> None:
    await at(fake, Draft(fake), Wanted(both(HUB), {"web": (HUB,)}))
    async with edit(fake.client()) as draft:
        await edited(draft, Wanted(both(OTHER), {"web": (OTHER,)}))
        calls = (await draft.plan()).calls
    kept = f"(keeps backhaul through {HUB} until the rules are saved)"
    assert calls[1].endswith(kept)
    assert calls[3].endswith(f"(removes backhaul through {HUB})")
