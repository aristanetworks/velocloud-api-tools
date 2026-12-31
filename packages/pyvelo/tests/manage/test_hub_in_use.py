import copy
from dataclasses import replace
from pathlib import Path
from typing import Any, Final, Protocol, final

import pytest
from drift_helpers import rolled
from execute_helpers import (
    configuration_named,
    edge_lists_with_configuration,
    make_cloud_security_unreadable,
    record_in,
    run,
    stack_reads,
    writes,
)
from fake_vco import (
    ENABLE_BACKHAUL,
    SERVICES_READ,
    UPDATE,
    FakeVco,
    held,
    snapshot_of,
)
from hub_role_ways import (
    HUB,
    OTHER,
    OWN,
    Draft,
    Files,
    Wanted,
    at,
    backhaul_roles,
    both,
    documents,
    edited,
    hub_rows,
    own_backhaul_rule,
    sent,
    set_role,
    spoke_vpn,
)
from pyvelo.manage.bindings.backhaul_refs import BACKHAUL_REF, backhaul_refs
from pyvelo.manage.bindings.helpers import SEGMENT_REF, as_list
from pyvelo.manage.bindings.vpn_get import HUB_REF
from pyvelo.manage.draft import edit
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.policy import DefaultRuleName
from pyvelo.manage.model.profile import Vpn
from pyvelo.manage.selection import Named
from pyvelo.manage.validate import validate
from schedule_documents import DOCS
from schedule_helpers import SPOKE

EDGE: Final = "ut1-spoke-1"
INTERNET: Final[DefaultRuleName] = "Default-Internet-Other"
LISTED: Final = Vpn(hubs=(HUB,), backhaul=(HUB,))
NO_BACKHAUL: Final = Vpn(hubs=(HUB,))
OWN_RULE: Final = (
    f"VPN hub {HUB} is still used by edge {EDGE}'s own business policy rule"
    f' "{OWN}"; change that rule first'
)
NOT_LISTED: Final = (
    f"{HUB} is not a backhaul hub of the segment; add it to vpn.backhaul, or name one"
    " of: "
)


def taken_from(kind: str, rule: str) -> str:
    return (
        f'{kind} rule "{rule}": it still backhauls through VPN hub {HUB}, which the'
        " run takes backhaul from; change that rule first"
    )


class Refusing(Protocol):
    async def set_up(self, wanted: Wanted) -> None: ...

    async def refusal(self, wanted: Wanted) -> str: ...


@final
class RefusingFiles:
    def __init__(self, fake: FakeVco, root: Path) -> None:
        self.fake, self.root = fake, root

    async def set_up(self, wanted: Wanted) -> None:
        await record_in(self.fake, DOCS, self.root)
        await at(self.fake, Files(self.fake, self.root), wanted)

    async def refusal(self, wanted: Wanted) -> str:
        report = await run(self.fake, documents(wanted), self.root)
        assert report.refused is not None
        assert report.executed is None
        return report.refused


@final
class RefusingDraft:
    def __init__(self, fake: FakeVco) -> None:
        self.fake = fake

    async def set_up(self, wanted: Wanted) -> None:
        await at(self.fake, Draft(self.fake), wanted)

    async def refusal(self, wanted: Wanted) -> str:
        async with edit(self.fake.client()) as draft:
            await edited(draft, wanted)
            return "\n".join((await draft.plan()).refused)


@pytest.fixture(params=["files", "draft"])
def way(request: pytest.FixtureRequest, fake: FakeVco, tmp_path: Path) -> Refusing:
    if request.param == "files":
        return RefusingFiles(fake, tmp_path)
    return RefusingDraft(fake)


def usage_reads(fake: FakeVco, since: int) -> int:
    return sum(
        method == SERVICES_READ and "edgeQOSUsage" in as_list(params.get("with"))
        for method, params in fake.calls[since:]
    )


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (LISTED, NO_BACKHAUL),
        (both(HUB, OTHER), both(OTHER)),
        (LISTED, None),
        (LISTED, Vpn(hubs=(OTHER,), backhaul=(OTHER,))),
    ],
    ids=["backhaul off", "one of two", "vpn off", "dropped"],
)
async def test_a_hub_that_an_edges_own_rule_uses_keeps_backhaul(
    fake: FakeVco, way: Refusing, before: Vpn, after: Vpn | None
) -> None:
    await way.set_up(Wanted(before))
    own_backhaul_rule(fake, EDGE)
    since = len(fake.calls)
    assert OWN_RULE in await way.refusal(Wanted(after))
    assert writes(fake, since) == []


async def test_only_the_edges_that_the_vco_says_use_the_hub_are_read(
    fake: FakeVco,
) -> None:
    await at(fake, Draft(fake), Wanted(LISTED))
    own_backhaul_rule(fake, EDGE)
    since = len(fake.calls)
    async with edit(fake.client()) as draft:
        await edited(draft, Wanted(NO_BACKHAUL))
        opened = len(fake.calls)
        assert (await draft.plan()).refused == (f"profile {SPOKE.name}: {OWN_RULE}",)
    ids = {row["name"]: edge for edge, row in fake.store.edges.items()}
    assert stack_reads(fake, ids[EDGE], opened) == 1
    assert stack_reads(fake, ids["ut1-spoke-2"], opened) == 0
    assert usage_reads(fake, since) == 1
    assert edge_lists_with_configuration(fake, opened) == 0


async def test_a_run_that_takes_no_role_does_not_ask_which_edges_use_a_hub(
    fake: FakeVco,
) -> None:
    await at(fake, Draft(fake), Wanted(NO_BACKHAUL))
    own_since = len(fake.calls)
    await at(fake, Draft(fake), Wanted(LISTED, {"web": (HUB,)}))
    assert usage_reads(fake, own_since) == 0


async def test_an_edges_rule_the_vco_does_not_list_keeps_only_a_hub_being_dropped(
    fake: FakeVco, way: Refusing
) -> None:
    await way.set_up(Wanted(LISTED))
    own_backhaul_rule(fake, EDGE, listed=False)
    dropped = Wanted(Vpn(hubs=(OTHER,), backhaul=(OTHER,)))
    assert OWN_RULE in await way.refusal(dropped)
    await at(fake, Draft(fake), Wanted(NO_BACKHAUL))
    assert backhaul_roles(fake) == set()


async def test_an_edge_listed_for_a_rule_it_no_longer_has_does_not_keep_the_hub(
    fake: FakeVco,
) -> None:
    await at(fake, Draft(fake), Wanted(LISTED))
    own_backhaul_rule(fake, EDGE)
    policy = held(fake, configuration_of_edge(fake, EDGE), "QOS")
    policy["data"]["segments"][0]["rules"] = []
    await at(fake, Draft(fake), Wanted(NO_BACKHAUL))
    assert backhaul_roles(fake) == set()


def configuration_of_edge(fake: FakeVco, name: str) -> int:
    (number,) = (n for n, row in fake.store.edges.items() if row["name"] == name)
    found: int = fake.store.stacks[number].edge
    return found


@pytest.mark.parametrize("after", [NO_BACKHAUL, None], ids=["backhaul off", "vpn off"])
@pytest.mark.parametrize("default", [False, True], ids=["rule", "default rule"])
async def test_a_rule_that_the_files_do_not_state_keeps_its_hubs_backhaul(
    fake: FakeVco, tmp_path: Path, after: Vpn | None, *, default: bool
) -> None:
    files = RefusingFiles(fake, tmp_path)
    await files.set_up(Wanted(LISTED))
    outside = (
        Wanted(LISTED, defaults={INTERNET: (HUB,)})
        if default
        else Wanted(LISTED, {"outside": (HUB,)})
    )
    await at(fake, Draft(fake), outside)
    since = len(fake.calls)
    refused = await files.refusal(Wanted(after))
    named = ("default", INTERNET) if default else ("business policy", "outside")
    if after is None:
        assert f'rule "{named[1]}": it still uses VPN hub {HUB}' in refused
    else:
        assert taken_from(*named) in refused
    assert writes(fake, since) == []


@pytest.mark.parametrize(
    ("wanted", "where"),
    [
        (Wanted(NO_BACKHAUL, {"web": (HUB,)}), "business_policy"),
        (Wanted(NO_BACKHAUL, defaults={INTERNET: (HUB,)}), "default_rules"),
    ],
    ids=["rule", "default rule"],
)
async def test_a_rule_names_only_backhaul_hubs(
    fake: FakeVco, wanted: Wanted, where: str
) -> None:
    (problem,) = validate(documents(wanted))
    assert problem.location.startswith(f'segments["Global Segment"].{where}.')
    assert NOT_LISTED in problem.message
    await at(fake, Draft(fake), Wanted(LISTED, wanted.rules, wanted.defaults))
    since = len(fake.calls)
    (refused,) = (await RefusingDraft(fake).refusal(wanted)).splitlines()
    assert NOT_LISTED in refused
    assert f": {where}." in refused
    assert writes(fake, since) == []


async def test_a_profile_whose_hub_lost_backhaul_elsewhere_can_still_be_edited(
    fake: FakeVco,
) -> None:
    await at(fake, Draft(fake), Wanted(LISTED, {"web": (HUB,)}))
    spoke_vpn(fake)["backHaulEdges"] = []
    set_role(fake, on=False)
    async with edit(fake.client()) as draft:
        branch = await draft.profile(SPOKE.name)
        branch.business_policy["critical-app"].priority = "low"
        assert (await draft.plan()).refused == ()
        _ = await draft.apply()
    since = len(fake.calls)
    await at(fake, Draft(fake), Wanted(LISTED, {"web": (HUB,)}))
    assert writes(fake, since) == [ENABLE_BACKHAUL, UPDATE]


async def test_a_role_left_over_stays_while_a_rule_uses_it(
    fake: FakeVco, way: Refusing
) -> None:
    await way.set_up(Wanted(LISTED))
    await at(fake, Draft(fake), Wanted(LISTED, {"outside": (HUB,)}))
    spoke_vpn(fake)["backHaulEdges"] = []
    since = len(fake.calls)
    wanted = Wanted(NO_BACKHAUL)
    assert taken_from("business policy", "outside") in await way.refusal(wanted)
    assert writes(fake, since) == []


async def test_a_role_left_over_on_a_profile_a_draft_did_not_open_does_not_stop_it(
    fake: FakeVco,
) -> None:
    await at(fake, Draft(fake), Wanted(LISTED, {"web": (HUB,)}))
    spoke_vpn(fake)["backHaulEdges"] = []
    since = len(fake.calls)
    async with edit(fake.client()) as draft:
        edge = await draft.edge(EDGE)
        edge.bgp.local_as = 65001
        assert (await draft.plan()).refused == ()
        _ = await draft.apply()
    assert writes(fake, since) == [UPDATE]
    assert backhaul_roles(fake) == {HUB}


@pytest.mark.parametrize("after", [NO_BACKHAUL, None], ids=["backhaul off", "vpn off"])
async def test_a_hub_keeps_backhaul_while_the_rule_that_uses_it_cannot_be_read(
    fake: FakeVco, way: Refusing, after: Vpn | None
) -> None:
    await way.set_up(Wanted(LISTED, {"web": (HUB,)}))
    policy = held(fake, configuration_named(fake, SPOKE.name), "QOS")
    (web,) = (r for r in policy["data"]["segments"][0]["rules"] if r["name"] == "web")
    web["action"]["unknownSetting"] = True
    since = len(fake.calls)
    if isinstance(way, RefusingFiles):
        refused = await way.refusal(Wanted(after, {"web": ()}))
    else:
        async with edit(fake.client()) as draft:
            branch = await draft.profile(SPOKE.name)
            if after is None:
                branch.vpn.turn_off()
            else:
                branch.vpn.backhaul = []
            (refused,) = (await draft.plan()).refused
    assert (
        f'VPN hub {HUB} is still used by business policy rule "web", which cannot be'
        " changed: "
    ) in refused
    assert writes(fake, since) == []


@pytest.mark.parametrize(
    "after",
    [NO_BACKHAUL, None, Vpn(hubs=(OTHER,), backhaul=(OTHER,))],
    ids=["backhaul off", "vpn off", "dropped"],
)
async def test_a_hub_that_a_held_change_would_take_does_not_refuse_the_run(
    fake: FakeVco, tmp_path: Path, after: Vpn | None
) -> None:
    await RefusingFiles(fake, tmp_path).set_up(Wanted(LISTED))
    own_backhaul_rule(fake, EDGE)
    _ = make_cloud_security_unreadable(fake, SPOKE.name)
    listed = copy.deepcopy(spoke_vpn(fake))
    since = len(fake.calls)
    report = await run(fake, documents(Wanted(after, {"web": ()})), tmp_path)
    assert report.refused is None
    assert not report.ok
    assert writes(fake, since) == [UPDATE]
    assert spoke_vpn(fake) == listed
    assert backhaul_roles(fake) == {HUB}
    assert report.schedule is not None
    vpn = ("segments", GLOBAL_SEGMENT, "vpn")
    assert vpn in {h.change.path[:3] for h in report.schedule.held}


def policy_rows(fake: FakeVco) -> list[str]:
    profile = configuration_named(fake, SPOKE.name)
    return [
        str(row["name"]).split("_", maxsplit=1)[0]
        for row in hub_rows(fake, profile, "QOS", BACKHAUL_REF)
    ]


async def test_rules_are_saved_with_a_reference_to_each_hub_they_use(
    fake: FakeVco,
) -> None:
    draft, vpn = Draft(fake), both(HUB, OTHER)
    await at(fake, draft, Wanted(vpn, {"web": (HUB,)}))
    assert policy_rows(fake) == [HUB]
    await at(fake, draft, Wanted(vpn, {"web": (HUB, OTHER)}))
    assert policy_rows(fake) == [HUB, OTHER]
    await at(fake, draft, Wanted(vpn, {"web": (OTHER,)}, {INTERNET: (HUB,)}))
    assert sorted(policy_rows(fake)) == [HUB, OTHER]
    await at(fake, draft, Wanted(vpn, {"web": ()}, {INTERNET: (HUB,)}))
    assert policy_rows(fake) == [HUB]
    await at(fake, draft, Wanted(vpn, {"web": ()}, {INTERNET: ()}))
    assert policy_rows(fake) == []


async def test_a_missing_reference_is_added_only_with_another_change(
    fake: FakeVco,
) -> None:
    wanted = Wanted(LISTED, {"web": (HUB,)})
    await at(fake, Draft(fake), wanted)
    profile = configuration_named(fake, SPOKE.name)
    policy: dict[str, Any] = fake.store.module_row(profile, "QOS")
    policy["refs"].pop(BACKHAUL_REF)
    await at(fake, Draft(fake), wanted)
    assert policy_rows(fake) == []
    since = len(fake.calls)
    async with edit(fake.client()) as draft:
        branch = await draft.profile(SPOKE.name)
        branch.business_policy["critical-app"].priority = "low"
        _ = await draft.plan()
        _ = await draft.apply()
    assert sent(fake, since) == [f"rules: web {HUB}"]
    assert policy_rows(fake) == [HUB]


@pytest.mark.parametrize("change", ["unread rule", "unknown segment", "no rule"])
async def test_only_a_reference_that_no_rule_needs_is_removed(
    fake: FakeVco, change: str
) -> None:
    await at(fake, Draft(fake), Wanted(LISTED, {"web": (HUB,)}))
    found = (await snapshot_of(fake, DOCS)).profiles[SPOKE.name]
    policy: Any = found.modules["QOS"]
    rules = policy["data"]["segments"][0]["rules"]
    (web,) = (rule for rule in rules if rule["name"] == "web")
    route = web["action"]["edge2CloudRouteAction"]
    if change == "unread rule":
        web["action"]["unknownRoute"] = route.pop("routeCfg")
    else:
        rules.remove(web)
    if change == "unknown segment":
        policy["refs"][BACKHAUL_REF]["segmentLogicalId"] = "gone"
    policy["refs"]["objectGroup:addressGroup"] = {"name": "another family"}
    before = copy.deepcopy(policy["refs"])
    module = copy.deepcopy(policy)
    module["data"]["segments"][0]["defaults"][0]["name"] = "changed"
    backhaul_refs(found, module)
    if change == "no rule":
        del before[BACKHAUL_REF]
    assert module["refs"] == before


async def test_rules_put_back_as_read_add_no_reference(fake: FakeVco) -> None:
    await at(fake, Draft(fake), Wanted(LISTED, {"web": (HUB,)}))
    found = (await snapshot_of(fake, DOCS)).profiles[SPOKE.name]
    policy = found.modules["QOS"]
    policy["refs"] = None
    module = copy.deepcopy(policy)
    backhaul_refs(found, module)
    assert module == policy


@pytest.mark.parametrize("field", ["hubs", "backhaul"])
async def test_a_roll_back_of_one_list_keeps_a_hub_that_an_edges_own_rule_uses(
    fake: FakeVco, tmp_path: Path, field: str
) -> None:
    await RefusingFiles(fake, tmp_path).set_up(Wanted(Vpn()))
    await at(fake, Draft(fake), Wanted(LISTED))
    own_backhaul_rule(fake, EDGE)
    since = len(fake.calls)
    named = Named(SPOKE, ("segments", GLOBAL_SEGMENT, "vpn", field))
    report = await rolled(fake, documents(Wanted(Vpn())), tmp_path, named)
    assert report.refused is not None
    assert OWN_RULE in report.refused
    assert writes(fake, since) == []


def add_guest_vpn(fake: FakeVco) -> None:
    profile = configuration_named(fake, SPOKE.name)
    settings = fake.store.module_row(profile, "deviceSettings")
    places = (
        settings,
        fake.store.module_row(profile, "QOS"),
        fake.store.module_row(configuration_of_edge(fake, EDGE), "QOS"),
    )
    for module in places:
        guest = copy.deepcopy(module["data"]["segments"][0])
        guest["segment"] |= {
            "name": "Guest",
            "segmentId": 1,
            "segmentLogicalId": "guest",
        }
        module["data"]["segments"].append(guest)
    guest_vpn = settings["data"]["segments"][1]
    guest_vpn["vpn"]["backHaulEdges"] = []
    guest_vpn.pop("css", None)
    number = max(fake.store.objects) + 1
    (service,) = (r for r in fake.store.objects.values() if r["type"] == "edgeHub")
    added: dict[str, Any] = copy.deepcopy(service) | {
        "id": number,
        "logicalId": "guest-hub",
    }
    added["data"]["roles"]["backHaulEdge"] = False
    fake.store.objects[number] = added
    (segment, *_) = hub_rows(fake, profile, "deviceSettings", SEGMENT_REF)
    (hub,) = hub_rows(fake, profile, "deviceSettings", HUB_REF)
    settings["refs"][SEGMENT_REF] = [
        *hub_rows(fake, profile, "deviceSettings", SEGMENT_REF),
        segment | {"name": "Guest", "logicalId": "guest", "enterpriseObjectId": 777},
    ]
    settings["refs"][HUB_REF] = [
        hub,
        copy.deepcopy(hub)
        | {
            "logicalId": "guest-hub",
            "enterpriseObjectId": number,
            "segmentLogicalId": "guest",
            "segmentObjectId": 777,
        },
    ]


async def test_a_roll_back_keeps_a_hub_of_a_segment_that_no_file_states(
    fake: FakeVco, tmp_path: Path
) -> None:
    await RefusingFiles(fake, tmp_path).set_up(Wanted(LISTED))
    own_backhaul_rule(fake, EDGE)
    add_guest_vpn(fake)
    since = len(fake.calls)
    named = Named(SPOKE, ("segments", "Guest", "vpn"))
    report = await rolled(fake, documents(Wanted(LISTED)), tmp_path, named)
    assert report.refused is not None
    assert OWN_RULE in report.refused
    assert writes(fake, since) == []


async def test_a_reference_to_a_hubs_earlier_service_is_replaced(
    fake: FakeVco,
) -> None:
    await at(fake, Draft(fake), Wanted(LISTED, {"web": (HUB,)}))
    found = (await snapshot_of(fake, DOCS)).profiles[SPOKE.name]
    policy: Any = found.modules["QOS"]
    now = policy["refs"][BACKHAUL_REF]["logicalId"]
    policy["refs"][BACKHAUL_REF] |= {"logicalId": "earlier", "enterpriseObjectId": 1}
    module = copy.deepcopy(policy)
    module["data"]["segments"][0]["defaults"][0]["name"] = "changed"
    backhaul_refs(found, module)
    assert module["refs"][BACKHAUL_REF]["logicalId"] == now


@pytest.mark.parametrize("left", [both(OTHER), Vpn(hubs=(OTHER,), backhaul=(OTHER,))])
async def test_no_rule_is_added_on_a_hub_that_someone_else_took_backhaul_from(
    fake: FakeVco, tmp_path: Path, left: Vpn
) -> None:
    files = RefusingFiles(fake, tmp_path)
    await files.set_up(Wanted(both(HUB, OTHER)))
    await at(fake, Draft(fake), Wanted(left))
    since = len(fake.calls)
    refused = await files.refusal(Wanted(both(HUB, OTHER), {"web": (HUB,)}))
    assert f'rule "web": {HUB} is not a backhaul hub in the VCO' in refused
    assert writes(fake, since) == []


async def test_an_edge_moved_to_another_profile_does_not_keep_the_hub(
    fake: FakeVco,
) -> None:
    await at(fake, Draft(fake), Wanted(LISTED))
    own_backhaul_rule(fake, EDGE)
    numbers = {row["name"]: number for number, row in fake.store.edges.items()}
    moved, hub = numbers[EDGE], fake.store.stacks[numbers[HUB]]
    fake.store.stacks[moved] = fake.store.stacks[moved]._replace(profile=hub.profile)
    await at(fake, Draft(fake), Wanted(NO_BACKHAUL))
    assert backhaul_roles(fake) == set()


@pytest.mark.parametrize("vpn", [NO_BACKHAUL, Vpn(hubs=(OTHER,))])
@pytest.mark.parametrize("renamed", [HUB, EDGE])
async def test_an_edge_renamed_in_the_same_run_still_keeps_the_hub(
    fake: FakeVco, tmp_path: Path, vpn: Vpn, renamed: str
) -> None:
    await RefusingFiles(fake, tmp_path).set_up(Wanted(LISTED))
    own_backhaul_rule(fake, EDGE)
    if renamed in vpn.hubs:
        vpn = Vpn(hubs=("new",))
    docs = documents(Wanted(vpn))
    edges = {name: edge for name, edge in docs.edges.items() if name != renamed}
    edges["new"] = docs.edges[renamed].model_copy(
        update={"name": "new", "renamed_from": renamed}
    )
    since = len(fake.calls)
    report = await run(fake, replace(docs, edges=edges), tmp_path)
    assert report.refused is not None
    assert f'own business policy rule "{OWN}"' in report.refused
    assert writes(fake, since) == []
