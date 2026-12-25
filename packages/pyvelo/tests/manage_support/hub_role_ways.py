from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, Final, Literal, Protocol

from execute_helpers import (
    U1,
    configuration_named,
    prepared,
    record_in,
    run,
    sent_since,
    writes,
)
from fake_vco import (
    DISABLE_BACKHAUL,
    ENABLE_BACKHAUL,
    ENABLE_HUB,
    UPDATE,
    FakeVco,
    held,
)
from fake_vco_seed import Row
from lab_stages import SPOKE_EDGES_STAGE
from pyvelo.core.json import copy_json
from pyvelo.manage.bindings.backhaul_refs import BACKHAUL_REF
from pyvelo.manage.bindings.vpn_get import HUB_REF
from pyvelo.manage.draft import ApplyStoppedError, edit
from pyvelo.manage.draft.draft import Draft as OpenDraft
from pyvelo.manage.load import Documents
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.policy import DEFAULT_RULES, DefaultRuleAction, DefaultRuleName
from pyvelo.manage.model.profile import BusinessPolicyRule, Vpn
from schedule_documents import DOCS, with_guest_lease, with_profile
from schedule_helpers import SPOKE

HUB: Final = "ut1-hub-1"
OTHER: Final = "ut1-spoke-2"
OWN: Final = "own-1"
THIRD: Final = "ut1-spoke-1"
CALLS: Final = {
    "enable hub": ENABLE_HUB,
    "enable backhaul": ENABLE_BACKHAUL,
    "disable backhaul": DISABLE_BACKHAUL,
    "write Profile": UPDATE,
}
_VERBS: Final = {method: start for start, method in CALLS.items() if method != UPDATE}
_NO_HUBS: Final[Mapping[str, tuple[str, ...]]] = {}


@dataclass(frozen=True)
class Wanted:
    vpn: Vpn | None
    rules: Mapping[str, tuple[str, ...]] = field(default_factory=lambda: _NO_HUBS)
    defaults: Mapping[DefaultRuleName, tuple[str, ...]] = field(
        default_factory=dict[DefaultRuleName, tuple[str, ...]]
    )
    lease: int | None = None


class Way(Protocol):
    async def apply(self, wanted: Wanted) -> str | None: ...


def _action(hubs: tuple[str, ...], action: DefaultRuleAction) -> dict[str, Any]:
    internet = "backhaul" if hubs else "multi-path"
    routes = action.routes.model_copy(update={"internet": internet})
    return {"routes": routes, "backhaul_hubs": hubs}


def _rule(name: str, hubs: tuple[str, ...]) -> BusinessPolicyRule:
    return BusinessPolicyRule.model_validate(
        {
            "name": name,
            "match": {},
            "action": {
                "priority": "normal",
                "scope": "internet",
                "backhaul_hubs": hubs,
                "routes": {"internet": "backhaul" if hubs else "multi-path"},
            },
        }
    )


def documents(wanted: Wanted) -> Documents:
    profile = DOCS.profiles[SPOKE.name]
    segment = profile.segments[GLOBAL_SEGMENT].model_copy(update={"vpn": wanted.vpn})
    if wanted.rules:
        kept = tuple(r for r in segment.business_policy if r.name not in wanted.rules)
        rules = (*(_rule(name, hubs) for name, hubs in wanted.rules.items()), *kept)
        segment = segment.model_copy(update={"business_policy": rules})
    if wanted.defaults:
        stored = U1.profiles[SPOKE.name].segments[GLOBAL_SEGMENT].default_rules
        assert stored is not None
        actions = {
            name: stored[name].model_copy(
                update=_action(wanted.defaults[name], stored[name])
                if name in wanted.defaults
                else {}
            )
            for name in DEFAULT_RULES
        }
        segment = segment.model_copy(update={"default_rules": actions})
    changed = profile.model_copy(
        update={"segments": {**profile.segments, GLOBAL_SEGMENT: segment}}
    )
    if wanted.lease is not None:
        changed = with_guest_lease(changed, wanted.lease)
    return with_profile(DOCS, changed)


@dataclass(frozen=True)
class Files:
    fake: FakeVco
    root: Path

    async def apply(self, wanted: Wanted) -> str | None:
        report = await run(self.fake, documents(wanted), self.root)
        assert report.executed is not None, report.refused
        assert report.schedule is not None
        assert report.ok == (report.executed.stop is None)
        return None if report.executed.stop is None else report.executed.stop.reason


async def edited(draft: OpenDraft, wanted: Wanted) -> None:
    branch = await draft.profile(SPOKE.name)
    if wanted.vpn is None:
        branch.vpn.turn_off()
    else:
        branch.vpn.hubs = wanted.vpn.hubs
        branch.vpn.backhaul = wanted.vpn.backhaul
        branch.vpn.conditional_backhaul = wanted.vpn.conditional_backhaul
    policy = branch.business_policy
    for name in reversed([*wanted.rules]):
        if name not in policy.names():
            _ = policy.add_first(name, priority="normal", scope="internet")
    for name, hubs in wanted.rules.items():
        policy[name].routes.internet = "backhaul" if hubs else "multi-path"
        policy[name].backhaul_hubs = hubs
    for name, hubs in wanted.defaults.items():
        branch.default_rules[name].routes.internet = (
            "backhaul" if hubs else "multi-path"
        )
        branch.default_rules[name].backhaul_hubs = hubs
    assert wanted.lease is None


@dataclass(frozen=True)
class Draft:
    fake: FakeVco

    async def apply(self, wanted: Wanted) -> str | None:
        async with edit(self.fake.client()) as draft:
            await edited(draft, wanted)
            plan = await draft.plan()
            assert plan.refused == ()
            since = len(self.fake.calls)
            try:
                _ = await draft.apply()
            except ApplyStoppedError as stopped:
                return str(stopped)
            assert planned(plan.calls) == writes(self.fake, since)
            return None


def planned(calls: Sequence[str]) -> list[str]:
    return [
        next(method for start, method in CALLS.items() if call.startswith(start))
        for call in calls
    ]


def spoke_vpn(fake: FakeVco) -> dict[str, Any]:
    settings = held(fake, configuration_named(fake, SPOKE.name))
    vpn: dict[str, Any] = settings["data"]["segments"][0]["vpn"]
    return vpn


def backhaul_roles(fake: FakeVco) -> set[str]:
    profile = configuration_named(fake, SPOKE.name)
    return {
        fake.store.edges[row["edgeId"]]["name"]
        for row in fake.store.objects.values()
        if row["type"] == "edgeHub"
        and f"_{profile}_" in row["name"]
        and row["data"]["roles"]["backHaulEdge"]
    }


async def at(fake: FakeVco, way: Way, wanted: Wanted) -> None:
    assert await way.apply(wanted) is None
    since = len(fake.calls)
    assert await way.apply(wanted) is None
    assert writes(fake, since) == []
    assert backhaul_roles(fake) == set(
        () if wanted.vpn is None else wanted.vpn.backhaul
    )


type WayName = Literal["files", "draft"]
type Start = Callable[[Wanted], Awaitable[tuple[FakeVco, Way]]]


async def started(name: WayName, root: Path, wanted: Wanted) -> tuple[FakeVco, Way]:
    def way(fake: FakeVco) -> Way:
        return Files(fake, root) if name == "files" else Draft(fake)

    async def prepare() -> FakeVco:
        fake = FakeVco(SPOKE_EDGES_STAGE)
        if name == "files":
            await record_in(fake, DOCS, root)
        await at(fake, way(fake), wanted)
        return fake

    fake = await prepared((name, wanted), root, prepare)
    return fake, way(fake)


files_at: Final = partial(started, "files")


def _rule_hubs(rows: Sequence[dict[str, Any]]) -> Iterator[str]:
    for row in rows:
        route = row["action"].get("edge2CloudRouteAction") or {}
        hubs = (route.get("routeCfg") or {}).get("backhaulEdges") or []
        if hubs:
            yield f"{row['name']} {'+'.join(hub['name'] for hub in hubs)}"


def _written(fake: FakeVco, params: dict[str, Any]) -> str:
    data = params["_update"]["data"]
    (segment, *_) = data["segments"]
    if fake.store.rows[params["id"]]["name"] == "QOS":
        found = _rule_hubs([*segment["rules"], *segment["defaults"]])
        return f"rules: {', '.join(found) or 'no hub'}"
    vpn = segment["vpn"]
    hubs = [hub["name"].split("_")[0] for hub in vpn["edgeToEdgeHub"]["vpnHubs"]]
    backhaul = [hub["name"] for hub in vpn["backHaulEdges"]]
    return f"settings: {'+'.join(hubs)} / {'+'.join(backhaul)}"


def sent(fake: FakeVco, since: int) -> list[str]:
    numbers = {number: row["name"] for number, row in fake.store.edges.items()}
    return [
        _written(fake, params)
        if method == UPDATE
        else f"{_VERBS[method]} {numbers[int(str(params['id']))]}"
        for method, params in sent_since(fake, since)
    ]


def both(*backhaul: str) -> Vpn:
    return Vpn(hubs=(HUB, OTHER), backhaul=backhaul)


def own_rule(fake: FakeVco, edge: str, **settings: Any) -> Row:
    store = fake.store
    (number,) = (n for n, row in store.edges.items() if row["name"] == edge)
    config, profile = store.stacks[number]
    module = copy_json(store.module_row(profile, "QOS"))
    module |= {"id": max(store.rows) + 1, "configurationId": config}
    (segment,) = module["data"]["segments"]
    segment["rules"], segment["defaults"] = segment["rules"][:1], []
    (rule,) = segment["rules"]
    rule["name"] = OWN
    rule["action"] |= settings
    store.rows[module["id"]] = module
    return rule["action"]


def backhauled(fake: FakeVco) -> Row:
    vpn = spoke_vpn(fake)
    hub = {"edgeLogicalId": vpn["backHaulEdges"][0]["logicalId"], "name": HUB}
    return {"edge2CloudRouteAction": {"routeCfg": {"backhaulEdges": [hub]}}}


def set_role(fake: FakeVco, *, on: bool) -> None:
    (row,) = (r for r in fake.store.objects.values() if r["type"] == "edgeHub")
    row["data"]["roles"]["backHaulEdge"] = on


def hub_rows(fake: FakeVco, configuration: int, module: str, ref: str) -> list[Row]:
    held_refs = fake.store.module_row(configuration, module).get("refs") or {}
    found = held_refs.get(ref, [])
    return found if isinstance(found, list) else [found]


def own_backhaul_rule(fake: FakeVco, edge: str, *, listed: bool = True) -> None:
    _ = own_rule(fake, edge, **backhauled(fake))
    if not listed:
        return
    store = fake.store
    (number,) = (n for n, row in store.edges.items() if row["name"] == edge)
    config, profile = store.stacks[number]
    module = store.module_row(config, "QOS")
    (hub,) = (
        row
        for row in hub_rows(fake, profile, "deviceSettings", HUB_REF)
        if row["name"].startswith(f"{HUB}_")
    )
    module["refs"] = {
        BACKHAUL_REF: {
            **hub,
            "id": max(store.rows) + 1,
            "ref": BACKHAUL_REF,
            "configurationId": config,
            "moduleId": module["id"],
        }
    }
