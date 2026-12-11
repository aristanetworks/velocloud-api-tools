from __future__ import annotations

from typing import TYPE_CHECKING, Any, Final, Literal, cast

import pytest
from live_support import (
    Lab,
    admit_hub,
    check,
    delete_module,
    record,
    restoring,
    synthetic_name,
)
from pyvelo.client.enums.configuration import ConfigurationModuleName as Name
from pyvelo.client.models.configuration.qos.root import ServiceRateLimit
from pyvelo.core.identity import HubLogicalId
from pyvelo.engine.configuration import edge_profile
from pyvelo.engine.contracts import CallStep, ModuleStep
from pyvelo.engine.export import named
from pyvelo.engine.findings import PlanRefused
from pyvelo.engine.json import ABSENT, same_json
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, WRITTEN_ROOTS, schema_of
from pyvelo.resolvers.base import ResolverContext
from pyvelo.resolvers.hub import HubResolver

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Mapping

    from live_support import EdgeLayout
    from pyvelo.client.models.configuration import QosData
    from pyvelo.client.plan_send import SaveResult
    from pyvelo.config import ConfigPipeline, ConfigState
    from pyvelo.core.layers import Edge
    from pyvelo.engine.json import Json, Value

pytestmark = [pytest.mark.integration, pytest.mark.asyncio(loop_scope="session")]

type Document = dict[str, Any]
type Loader = Callable[[], Awaitable[ConfigState]]

PACE: Final = 40
LISTS: Final = {"firewall": "outbound", "QOS": "rules"}
NAMES: Final = {"firewall": Name.FIREWALL, "QOS": Name.QOS}
IPV6_STATED: Final = "2001:0DB8:0000:0000:0000:0000:0000:0001"
NO_PAIR: Final = (
    "no edge marked pyvelo-it-target is on a profile marked pyvelo-it-target and "
    "pyvelo-it-with-edges; mark one profile and one of its edges"
)


@pytest.fixture(autouse=True)
def paced(vco_client: object, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vco_client, "_rate_limit", PACE)


def lab_pair(lab: Lab) -> tuple[int, EdgeLayout]:
    marked = {entry.profile_id for entry in lab.profiles if entry.target}
    for layout in lab.require_edge_targets():
        if layout.profile_id in marked:
            return layout.profile_id, layout
    pytest.skip(NO_PAIR)


def exported_of(state: ConfigState, module: str, profile: ConfigState | None) -> Json:
    root = schema_of(MODULE_ROOTS[module])
    unit = state.units[module]
    held = None if profile is None else profile.units.get(module)
    inherited: Value = ABSENT if held is None else held.raw
    model = state.facts.models.get(state.configuration_id)
    scope = Scope(state.layer, module)
    return named(root, unit.raw, scope, profile=edge_profile(module, inherited, model))


def loader_of(
    pipeline: ConfigPipeline, lab: Lab, *, profile: int | None, edge: int | None
) -> Loader:
    async def load() -> ConfigState:
        if edge is not None:
            return await pipeline.load(edge, enterprise_id=lab.enterprise_id)
        assert profile is not None
        return await pipeline.load_profile(profile, enterprise_id=lab.enterprise_id)

    return load


async def rounds_of(pipeline: ConfigPipeline, state: ConfigState) -> int:
    return len((await pipeline.plan(state)).plan.rounds)


def segment_of(state: ConfigState, module: str) -> str | None:
    key = LISTS[module]
    for units in (state.units, state.profile_units or {}):
        unit = units.get(module)
        raw = cast("dict[str, Any]", unit.raw) if unit is not None else {}
        for entry in raw.get("segments") or []:
            if isinstance(entry.get(key), list):
                return str(entry["segment"]["name"])
    return None


def in_segment(module: str, segment: str, rules: Document) -> Document:
    return {"segments": {segment: {LISTS[module]: rules}}}


def rule_body(module: str, port: int) -> Document:
    match = {"proto": 6, "dport_low": port, "dport_high": port}
    if module == "firewall":
        return {"match": match, "action": {"allow_or_deny": "allow"}}
    return {
        "_position": "last",
        "match": match,
        "action": {
            "QoS": {
                "rxScheduler": {"priority": "normal"},
                "txScheduler": {"priority": "normal"},
            },
            "edge2CloudRouteAction": {"routePolicy": "auto"},
        },
    }


def change_body(module: str) -> Document:
    if module == "firewall":
        return {"action": {"allow_or_deny": "deny"}}
    return {"action": {"QoS": {"txScheduler": {"priority": "high"}}}}


async def applied(
    pipeline: ConfigPipeline,
    state: ConfigState,
    documents: Mapping[str, tuple[Json, ...]],
) -> ConfigState:
    for module, levels in documents.items():
        for document in levels:
            state = await pipeline.apply(state, document, at=module)
    return state


async def saved(
    pipeline: ConfigPipeline,
    state: ConfigState,
    label: str,
    in_use: Literal["refuse", "warn"] = "refuse",
) -> SaveResult:
    result = await pipeline.save(state, in_use=in_use)
    check(result.failed is None, f"{label}: a step failed")
    check(not result.stale, f"{label}: stale {sorted(result.stale)}")
    check(result.ok, f"{label}: the save did not finish")
    check(not result.lost, f"{label}: edits lost in {sorted(result.lost)}")
    check(
        not result.server_changes,
        f"{label}: server changes in {sorted(result.server_changes)}",
    )
    return result


async def settled(
    pipeline: ConfigPipeline,
    load: Loader,
    documents: Mapping[str, tuple[Json, ...]],
    label: str,
) -> None:
    state = await applied(pipeline, await load(), documents)
    check(
        (await rounds_of(pipeline, state)) == 0,
        f"{label}: a fresh load with the same document still plans a write",
    )


async def step(
    pipeline: ConfigPipeline,
    load: Loader,
    module: str,
    document: Document,
    label: str,
) -> None:
    state = await pipeline.apply(await load(), cast("Json", document), at=module)
    _ = await saved(pipeline, state, label)
    await settled(pipeline, load, {module: (cast("Json", document),)}, label)


async def rule_cycle(
    pipeline: ConfigPipeline, load: Loader, module: str, label: str, *, rename: bool
) -> None:
    segment = segment_of(await load(), module)
    if segment is None:
        pytest.skip(f"{label}: no segment holds a {LISTS[module]} list")
    first, second = synthetic_name(), synthetic_name()

    def doc(rules: Document) -> Document:
        return in_segment(module, segment, rules)

    await step(pipeline, load, module, doc({first: rule_body(module, 65021)}), label)
    await step(pipeline, load, module, doc({first: change_body(module)}), label)
    last = first
    if rename:
        renamed = cast("Json", doc({first: {"name": second}}))
        state = await pipeline.apply(await load(), renamed, at=module)
        _ = await saved(pipeline, state, f"{label} rename")
        was = cast("Json", doc({second: {"_was": [first]}}))
        await settled(pipeline, load, {module: (was,)}, f"{label} rename")
        last = second
    await step(pipeline, load, module, doc({last: {"_op": "delete"}}), label)


@pytest.mark.live_write
async def test_l0_each_module_exported_from_the_profile_and_the_edge_plans_nothing(
    lab: Lab, pipeline: ConfigPipeline, capsys: pytest.CaptureFixture[str]
) -> None:
    profile_id, layout = lab_pair(lab)
    loads = {
        "profile": loader_of(pipeline, lab, profile=profile_id, edge=None),
        "edge": loader_of(pipeline, lab, profile=None, edge=layout.edge_id),
    }
    planned: list[str] = []
    paired = await loads["profile"]()
    for layer, load in loads.items():
        state = await load()
        profile = paired if layer == "edge" else None
        for module in state.units:
            if module not in WRITTEN_ROOTS:
                continue
            exported = exported_of(state, module, profile)
            try:
                done = await pipeline.apply(state, exported, at=module)
            except PlanRefused as refused:
                rules = sorted({finding.rule for finding in refused.findings})
                planned.append(f"{layer} {module} refused {rules}")
                continue
            count = await rounds_of(pipeline, done)
            record(capsys, f"L0 {layer} {module}: {count} rounds")
            if count:
                planned.append(f"{layer} {module} plans {count} rounds")
    check(not planned, f"L0: exports that do not plan nothing: {planned}")


@pytest.mark.live_write
@pytest.mark.parametrize("layer", ["profile", "edge"])
async def test_l1_a_firewall_rule_is_added_changed_and_deleted(
    lab: Lab, pipeline: ConfigPipeline, layer: str
) -> None:
    profile_id, layout = lab_pair(lab)
    if layer == "profile":
        site = lab.profile_site(profile_id, Name.FIREWALL)
        load = loader_of(pipeline, lab, profile=profile_id, edge=None)
    else:
        site = lab.edge_site(layout, Name.FIREWALL)
        load = loader_of(pipeline, lab, profile=None, edge=layout.edge_id)
    async with restoring(site):
        await rule_cycle(pipeline, load, "firewall", f"L1 {layer}", rename=False)


@pytest.mark.live_write
async def test_l1_the_edges_firewall_module_deleted_is_inserted_again(
    lab: Lab, pipeline: ConfigPipeline
) -> None:
    profile_id, layout = lab_pair(lab)
    if not layout.replace_modules:
        pytest.skip("the edge is not marked pyvelo-it-replace-modules")
    site = lab.edge_site(layout, Name.FIREWALL)
    load = loader_of(pipeline, lab, profile=None, edge=layout.edge_id)
    paired = await loader_of(pipeline, lab, profile=profile_id, edge=None)()
    async with restoring(site):
        state = await load()
        unit = state.units.get("firewall")
        if unit is None or unit.id is None:
            pytest.skip("the edge has no firewall module of its own")
        exported = exported_of(state, "firewall", paired)
        await delete_module(site, unit.id)
        state = await pipeline.apply(await load(), exported, at="firewall")
        steps = [s for each in (await pipeline.plan(state)).plan.rounds for s in each]
        check(
            any(isinstance(s, ModuleStep) and s.insert for s in steps),
            "L1 insert: the plan does not insert the firewall module",
        )
        _ = await saved(pipeline, state, "L1 insert")
        await settled(pipeline, load, {"firewall": (exported,)}, "L1 insert")


@pytest.mark.live_write
@pytest.mark.parametrize("layer", ["profile", "edge"])
async def test_l2_a_policy_rule_is_added_changed_renamed_and_deleted(
    lab: Lab, pipeline: ConfigPipeline, layer: str
) -> None:
    profile_id, layout = lab_pair(lab)
    if layer == "profile":
        site = lab.profile_site(profile_id, Name.QOS)
        load = loader_of(pipeline, lab, profile=profile_id, edge=None)
    else:
        site = lab.edge_site(layout, Name.QOS)
        load = loader_of(pipeline, lab, profile=None, edge=layout.edge_id)
    async with restoring(site):
        await rule_cycle(pipeline, load, "QOS", f"L2 {layer}", rename=True)


@pytest.mark.live_write
async def test_l3_a_rate_limit_made_local_on_the_edge_and_inherited_again(
    lab: Lab, pipeline: ConfigPipeline
) -> None:
    _, layout = lab_pair(lab)
    site = lab.edge_site(layout, Name.QOS)
    load = loader_of(pipeline, lab, profile=None, edge=layout.edge_id)
    limit = ServiceRateLimit.model_validate(
        {"enabled": False, "inputType": "percent", "value": 1}
    )
    async with restoring(site):
        for label, local in (("L3 local", True), ("L3 inherit", False)):
            async with pipeline.edit(await load()) as draft:
                qos = cast("QosData[Edge]", draft.qos)
                if local:
                    qos.service_rate_limit.set_local(limit)
                else:
                    qos.service_rate_limit.inherit()
            state = draft.state
            assert state is not None
            sent = [
                s
                for each in (await pipeline.plan(state)).plan.rounds
                for s in each
                if isinstance(s, ModuleStep) and s.module == "QOS"
            ]
            _ = await saved(pipeline, state, label)
            stored = cast("dict[str, Any]", (await site.read_present()).raw_data)
            for written in sent:
                shown = cast("dict[str, Any]", written.data)
                check(
                    same_json(
                        shown.get("serviceRateLimit"), stored.get("serviceRateLimit")
                    ),
                    f"{label}: the stored rate limit is not the planned one",
                )
            await settled(pipeline, load, state.documents, label)


@pytest.mark.live_write
async def test_l4_a_policy_rule_inserted_with_a_position_applied_twice_plans_nothing(
    lab: Lab, pipeline: ConfigPipeline
) -> None:
    _, layout = lab_pair(lab)
    site = lab.edge_site(layout, Name.QOS)
    load = loader_of(pipeline, lab, profile=None, edge=layout.edge_id)
    async with restoring(site):
        segment = segment_of(await load(), "QOS")
        if segment is None:
            pytest.skip("L4: no segment holds a rules list")
        body = {**rule_body("QOS", 65022), "_position": "first"}
        document = cast("Json", in_segment("QOS", segment, {synthetic_name(): body}))
        state = await pipeline.apply(await load(), document, at="QOS")
        _ = await saved(pipeline, state, "L4")
        again = await pipeline.apply(await load(), document, at="QOS")
        again = await pipeline.apply(again, document, at="QOS")
        check((await rounds_of(pipeline, again)) == 0, "L4: the second plan has rounds")


@pytest.mark.live_write
async def test_l5_an_ipv6_destination_in_another_form_plans_nothing_after_save(
    lab: Lab, pipeline: ConfigPipeline
) -> None:
    profile_id, _ = lab_pair(lab)
    site = lab.profile_site(profile_id, Name.FIREWALL)
    load = loader_of(pipeline, lab, profile=profile_id, edge=None)
    async with restoring(site):
        segment = segment_of(await load(), "firewall")
        if segment is None:
            pytest.skip("L5: no segment holds an outbound list")
        body = {
            "match": {
                "ipVersion": "IPv6",
                "dipV6": IPV6_STATED,
                "proto": 6,
                "dport_low": 65023,
                "dport_high": 65023,
            },
            "action": {"allow_or_deny": "allow"},
        }
        document = cast(
            "Json", in_segment("firewall", segment, {synthetic_name(): body})
        )
        state = await pipeline.apply(await load(), document, at="firewall")
        check(
            (await rounds_of(pipeline, state)) == 1,
            "L5: the first plan is not one write",
        )
        _ = await saved(pipeline, state, "L5")
        await settled(pipeline, load, {"firewall": (document,)}, "L5")


def guest_of(state: ConfigState) -> str | None:
    unit = state.units.get("deviceSettings")
    raw = cast("dict[str, Any]", unit.raw) if unit is not None else {}
    for entry in raw.get("segments") or []:
        segment = entry.get("segment") or {}
        if segment.get("segmentId") not in (None, 0):
            return str(segment["name"])
    return None


def hubs_of(state: ConfigState, name: str) -> list[str]:
    unit = state.units.get("deviceSettings")
    raw = cast("dict[str, Any]", unit.raw) if unit is not None else {}
    for entry in raw.get("segments") or []:
        if (entry.get("segment") or {}).get("name") == name:
            listed = ((entry.get("vpn") or {}).get("edgeToEdgeHub") or {}).get(
                "vpnHubs"
            )
            return [str(hub.get("logicalId")).lower() for hub in listed or []]
    return []


async def round_kinds(pipeline: ConfigPipeline, state: ConfigState) -> list[list[str]]:
    return [
        [
            f"call {s.method}" if isinstance(s, CallStep) else f"write {s.module}"
            for s in each
        ]
        for each in (await pipeline.plan(state, in_use="warn")).plan.rounds
    ]


def call_before_write(kinds: list[list[str]], verb: str) -> bool:
    calls = [i for i, each in enumerate(kinds) if any(verb in k for k in each)]
    writes = [
        i
        for i, each in enumerate(kinds)
        if any(k == "write deviceSettings" for k in each)
    ]
    return bool(calls) and bool(writes) and calls[0] < writes[-1]


@pytest.mark.live_write
async def test_l6_l7_a_hub_added_to_a_segment_and_removed_again(
    lab: Lab, pipeline: ConfigPipeline, capsys: pytest.CaptureFixture[str]
) -> None:
    profile_id, _ = lab_pair(lab)
    hub = await admit_hub(lab.client, lab.enterprise_id)
    resolver = HubResolver(lab.client)
    await resolver.load(ResolverContext(enterprise_id=lab.enterprise_id))
    identity = await resolver.resolve_key(HubLogicalId(hub.logical_id))
    site = lab.profile_site(profile_id, Name.DEVICE_SETTINGS)
    load = loader_of(pipeline, lab, profile=profile_id, edge=None)
    key = str(hub.logical_id)
    async with restoring(site):
        guest = guest_of(await load())
        if guest is None:
            pytest.skip("the profile has no segment besides the global segment")
        added: Document = {
            "segments": {
                guest: {
                    "vpn": {
                        "enabled": True,
                        "hub_edges": {
                            "enabled": True,
                            "vpn_hubs": {
                                key: {"name": identity.name, "type": identity.type_}
                            },
                        },
                    }
                }
            }
        }

        def removed(state: ConfigState) -> Document:
            hub_edges: dict[str, Any] = {"vpn_hubs": {key: {"_op": "delete"}}}
            if hubs_of(state, guest) == [key.lower()]:
                hub_edges["enabled"] = False
            return {"segments": {guest: {"vpn": {"hub_edges": hub_edges}}}}

        for label, document_of, verb in (
            ("L6", lambda _: added, "enable"),
            ("L7", removed, "disable"),
        ):
            current = await load()
            document = document_of(current)
            state = await pipeline.apply(
                current, cast("Json", document), at="deviceSettings"
            )
            kinds = await round_kinds(pipeline, state)
            record(capsys, f"{label} rounds: {kinds}")
            check(
                call_before_write(kinds, verb),
                f"{label}: the {verb} call is not in a round before the write",
            )
            result = await saved(pipeline, state, label, in_use="warn")
            record(
                capsys, f"{label} findings: {sorted({f.rule for f in result.findings})}"
            )
            await settled(
                pipeline, load, {"deviceSettings": (cast("Json", document),)}, label
            )
