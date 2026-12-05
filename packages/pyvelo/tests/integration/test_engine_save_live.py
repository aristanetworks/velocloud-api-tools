from __future__ import annotations

import copy
import json
import re
import uuid
from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, cast

import pytest
from live_support import (
    SYNTHETIC_PREFIX,
    Lab,
    Site,
    check,
    failure_text,
    find_module,
    read_profile,
    read_stack,
    record,
    restoring,
    run_of,
    synthetic_name,
    write_data,
)
from pydantic import MISSING
from pyvelo.client import VcoError
from pyvelo.client.engine_save import (
    ConfigurationDraft,
    SlicePlan,
    _plan_module_document,  # pyright: ignore[reportPrivateUsage]
    _save_module_document,  # pyright: ignore[reportPrivateUsage]
    edit_configuration,
    plan_configuration_document,
)
from pyvelo.client.enums.configuration import ConfigurationModuleName as Name
from pyvelo.client.hub_reads import BACKHAUL_REF, HubServiceTable
from pyvelo.client.models.configuration import QosData
from pyvelo.client.plan_send import ModuleTarget, SaveResult, send_plan
from pyvelo.client.schemas.configuration import (
    AnyStoredModule,
    EdgeConfiguration,
    EnterpriseConfigurationProfile,
)
from pyvelo.client.schemas.enterprise import GetEnterpriseServices
from pyvelo.config.resolver import ResolverContext, ResolverRegistry
from pyvelo.config.resolvers.hub import HubResolver
from pyvelo.config.resolvers.network_service import NetworkServiceResolver
from pyvelo.config.resolvers.segment import SegmentResolver
from pyvelo.core.identity import HubIdentity, NetworkServiceIdentity, SegmentIdentity
from pyvelo.engine.contracts import APPEND_ONLY_REF_NAMES
from pyvelo.engine.diff import Add, Edit, Move, Remove, Set
from pyvelo.engine.document import named
from pyvelo.engine.findings import refusals
from pyvelo.engine.paths import ItemStep
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import schema_of
from pyvelo.engine.templates import TABLE, loaded
from pyvelo.engine.text import key_text
from pyvelo.engine.views import items as keyed
from pyvelo.engine.views import segment_entry, value_of

if TYPE_CHECKING:
    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.engine.change import Change
    from pyvelo.engine.json import Json
    from pyvelo.engine.templates import Template

pytestmark = [pytest.mark.integration, pytest.mark.asyncio(loop_scope="session")]

type Document = dict[str, Any]

LISTS = {"firewall": "outbound", "QOS": "rules"}
PACE = 40


@pytest.fixture(autouse=True)
def paced(vco_client: object, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vco_client, "_rate_limit", PACE)


def items(segment: str, key: str, rules: dict[str, Document]) -> Document:
    return {"segments": {segment: {key: rules}}}


def segment_name(raw: dict[str, Any], key: str) -> str | None:
    for entry in raw.get("segments") or []:
        if isinstance(entry.get(key), list):
            return str(entry["segment"]["name"])
    return None


def rules_of(raw: dict[str, Any], segment: str, key: str) -> list[dict[str, Any]]:
    for entry in raw.get("segments") or []:
        if entry["segment"]["name"] == segment:
            return cast("list[dict[str, Any]]", entry[key])
    return []


def rule_named(
    raw: dict[str, Any], segment: str, key: str, name: str
) -> dict[str, Any] | None:
    return next((r for r in rules_of(raw, segment, key) if r["name"] == name), None)


def index_of(raw: dict[str, Any], segment: str, key: str, name: str) -> int:
    names = [r["name"] for r in rules_of(raw, segment, key)]
    return names.index(name) if name in names else -1


def leaves(
    value: object, prefix: tuple[str, ...] = ()
) -> dict[tuple[str, ...], object]:
    if isinstance(value, dict) and value:
        found: dict[tuple[str, ...], object] = {}
        for key, below in cast("dict[str, object]", value).items():
            if not key.startswith("_"):
                found.update(leaves(below, (*prefix, key)))
        return found
    return {prefix: value}


def held(rule: object, steps: tuple[str, ...]) -> tuple[bool, object]:
    for step in steps:
        if not isinstance(rule, dict) or step not in rule:
            return False, None
        rule = cast("dict[str, object]", rule)[step]
    return True, rule


def template_of(module: str) -> Template:
    return loaded(next(row.file for row in TABLE if row.module == module))


def missing_template_keys(module: str, rule: dict[str, Any]) -> list[str]:
    template = template_of(module)
    stated = held(rule, template.switch)[1]
    expected = leaves(template.rule)
    dropped = template.drops.get(stated, ()) if isinstance(stated, str) else ()
    return [
        ".".join(steps)
        for steps in expected
        if steps not in set(dropped) and not held(rule, steps)[0]
    ]


def check_stated(label: str, rule: dict[str, Any], body: Document) -> None:
    wrong = [
        ".".join(steps)
        for steps, value in leaves(body).items()
        if held(rule, steps) != (True, value)
    ]
    check(not wrong, f"{label}: stored other than stated at {', '.join(wrong)}")


def parsed_from(stored: AnyStoredModule, raw: dict[str, Any]) -> Any:
    return getattr(stored.with_data_parsed_from(raw), "data")  # noqa: B009


def rule_id(rule: dict[str, Any] | None) -> object:
    return None if rule is None else rule.get("ruleLogicalId")


def yes(value: bool) -> str:  # noqa: FBT001 (a flag printed as a word)
    return "yes" if value else "no"


def add_body(module: str, port: int, after: str | None) -> Document:
    match = {"proto": 6, "dport_low": port, "dport_high": port}
    if module == "firewall":
        return {"match": match, "action": {"allow_or_deny": "allow"}}
    where: object = {"after": after} if after is not None else "first"
    return {
        "_position": where,
        "match": match,
        "action": {
            "QoS": {
                "rxScheduler": {"priority": "normal"},
                "txScheduler": {"priority": "normal"},
            },
            "edge2CloudRouteAction": {"routePolicy": "auto"},
        },
    }


def edit_body(module: str) -> Document:
    if module == "firewall":
        return {"action": {"allow_or_deny": "deny"}}
    return {"action": {"QoS": {"txScheduler": {"priority": "high"}}}}


async def exercise(  # noqa: PLR0915 (one linear scenario)
    ops: Ops, module: str, label: str
) -> list[str]:
    key = LISTS[module]
    raw = await ops.read()
    segment = segment_name(raw, key) or await ops.inherited_segment()
    if segment is None:
        pytest.skip(f"no segment of the {module} module holds a {key} list")
    answers: list[str] = []

    async def current(name: str) -> dict[str, Any] | None:
        return rule_named(await ops.read(), segment, key, name)

    def doc(rules: dict[str, Document]) -> Document:
        return items(segment, key, rules)

    first, second, third, fourth = (synthetic_name() for _ in range(4))
    existing = rules_of(raw, segment, key)
    anchor = str(existing[0]["name"]) if existing and module == "QOS" else None

    body = add_body(module, 65011, anchor)
    await ops.save(doc({first: body}))
    added = await current(first)
    check(added is not None, f"{label}: the added rule is not stored")
    assert added is not None
    check_stated(f"{label} added", added, body)
    absent = missing_template_keys(module, added)
    check(not absent, f"{label}: the added rule lacks template keys {absent}")
    first_id = rule_id(added)
    check(
        isinstance(first_id, str) and bool(first_id),
        f"{label}: the added rule has no ID",
    )
    check(not await ops.changed(doc({first: body})), f"{label}: add is not idempotent")

    edit = edit_body(module)
    await ops.save(doc({first: edit}))
    edited = await current(first)
    check(edited is not None, f"{label}: the edited rule is gone")
    assert edited is not None
    check_stated(f"{label} edited", edited, edit)
    check(not await ops.changed(doc({first: edit})), f"{label}: edit is not idempotent")
    answers.append(f"id kept on content edit: {yes(rule_id(edited) == first_id)}")

    renamed = {first: {"name": second}}
    await ops.save(doc(renamed))
    after_rename = await current(second)
    check(
        after_rename is not None and await current(first) is None,
        f"{label}: the rename is not stored",
    )
    assert after_rename is not None
    answers.append(
        f"id kept on rename: {yes(rule_id(after_rename) == rule_id(edited))}"
    )
    answers.append(
        f"second plan of the rename document: {await ops.replay(doc(renamed))}"
    )

    pair = {third: add_body(module, 65012, second if module == "QOS" else None)}
    await ops.save(doc(pair))
    placed = await current(third)
    check(placed is not None, f"{label}: the second added rule is not stored")
    assert placed is not None
    before_id = rule_id(placed)
    move = {third: {"_position": {"before": second}}}
    await ops.save(doc(move))
    raw = await ops.read()
    moved = rule_named(raw, segment, key, third)
    check(moved is not None, f"{label}: the moved rule is gone")
    assert moved is not None
    check(
        index_of(raw, segment, key, third) < index_of(raw, segment, key, second),
        f"{label}: the rule was not moved",
    )
    check(not await ops.changed(doc(move)), f"{label}: move is not idempotent")
    answers.append(f"id kept on reorder: {yes(rule_id(moved) == before_id)}")

    raw = await ops.read()
    ids = {
        name: rule_id(rule_named(raw, segment, key, name)) for name in (second, third)
    }
    swap = {second: {"name": third}, third: {"name": second}}
    refusal = await ops.attempt(doc(swap))
    if refusal is None:
        raw = await ops.read()
        swapped = {
            name: rule_named(raw, segment, key, name) for name in (second, third)
        }
        check(
            all(swapped.values()),
            f"{label}: the swap left a name unstored",
        )
        follows = (
            rule_id(swapped[second]) == ids[third]
            and rule_id(swapped[third]) == ids[second]
        )
        answers.append("swap of two names in one update accepted: yes")
        answers.append(f"ids stay with the rules through a swap: {yes(follows)}")
        answers.append(
            f"second plan of the swap document: {await ops.replay(doc(swap))}"
        )
    else:
        answers.append(f"swap of two names in one update accepted: no ({refusal})")

    if module == "firewall":
        made_up = str(uuid.uuid4())
        source = second if await current(second) is not None else third
        refusal = await ops.copy_with_id(segment, source, fourth, made_up)
        if refusal is not None:
            answers.append(f"stated unknown ID: refused ({refusal})")
        else:
            stored = await current(fourth)
            check(stored is not None, f"{label}: the rule with a stated ID is gone")
            assert stored is not None
            got = rule_id(stored)
            answers.append(
                "stated unknown ID: "
                + ("kept" if got == made_up else "replaced" if got else "dropped")
            )

    for name in (fourth, second, third):
        if await current(name) is None:
            continue
        gone = {name: {"_op": "delete"}}
        await ops.save(doc(gone))
        check(await current(name) is None, f"{label}: a delete is not stored")
        check(not await ops.changed(doc(gone)), f"{label}: delete is not idempotent")
    return answers


@dataclass(frozen=True)
class Ops:
    lab: Lab
    target: ModuleTarget
    module: str
    site: Site

    async def read(self) -> dict[str, Any]:
        stored = await self.site.read_present()
        return cast("dict[str, Any]", stored.raw_data)

    async def save(self, document: Document, before: Document | None = None) -> None:
        _ = await self.write(document, before)

    async def write(
        self, document: Document, before: Document | None = None
    ) -> SlicePlan:
        message: str
        try:
            planned = await _plan_module_document(
                self.lab.client,
                self.target,
                self.module,
                cast("Json", document),
                before=cast("Json | None", before),
            )
            saved = await _save_module_document(
                self.lab.client,
                self.target,
                self.module,
                cast("Json", document),
                before=cast("Json | None", before),
            )
        except DocumentError as error:
            message = f"DocumentError {error.rule}"
        else:
            if saved.failed is None:
                return planned
            message = type(saved.failed[1]).__name__
        pytest.fail(message, pytrace=False)

    async def attempt(
        self, document: Document, before: Document | None = None
    ) -> str | None:
        try:
            saved = await _save_module_document(
                self.lab.client,
                self.target,
                self.module,
                cast("Json", document),
                before=cast("Json | None", before),
            )
        except DocumentError as error:
            return f"DocumentError {error.rule}"
        found = refusals(saved.findings)
        if found:
            return f"DocumentError {found[0].rule}"
        if saved.failed is not None:
            error = saved.failed[1]
            if isinstance(error, VcoError):
                return failure_text(error) or type(error).__name__
            return type(error).__name__
        return None

    async def replay(self, document: Document) -> str:
        try:
            planned = await _plan_module_document(
                self.lab.client, self.target, self.module, cast("Json", document)
            )
        except DocumentError as error:
            return f"refused as {error.rule}"
        return "changed" if planned.row.changed else "unchanged"

    async def inherited_segment(self) -> str | None:
        edge_id = self.target.edge_id
        if edge_id is None:
            return None
        _, profile = await read_stack(self.lab.client, edge_id, self.lab.enterprise_id)
        stored = find_module(profile, self.module)
        if stored is None:
            return None
        return segment_name(cast("dict[str, Any]", stored.raw_data), LISTS[self.module])

    async def changed(self, document: Document) -> bool:
        return await self.replay(document) != "unchanged"

    async def copy_with_id(
        self, segment: str, source: str, name: str, new_id: str
    ) -> str | None:
        stored = await self.site.read_present()
        raw = copy.deepcopy(cast("dict[str, Any]", stored.raw_data))
        source_rule = rule_named(raw, segment, "outbound", source)
        assert source_rule is not None
        added = {**copy.deepcopy(source_rule), "name": name, "ruleLogicalId": new_id}
        rules_of(raw, segment, "outbound").append(added)
        refused: str
        try:
            await write_data(self.site, stored, raw)
        except VcoError as error:
            refused = failure_text(error) or type(error).__name__
        else:
            return None
        return refused


async def run(
    lab: Lab,
    capsys: pytest.CaptureFixture[str],
    module: str,
    layer: str,
) -> None:
    name = Name.FIREWALL if module == "firewall" else Name.QOS
    if layer == "edge":
        layout = await lab.pick_writable_edge(name)
        target = ModuleTarget(edge_id=layout.edge_id, enterprise_id=lab.enterprise_id)
        site = lab.edge_site(layout, name)
    else:
        profile_id = await lab.pick_writable_profile(name)
        target = ModuleTarget(profile_id=profile_id, enterprise_id=lab.enterprise_id)
        site = lab.profile_site(profile_id, name)
    label = f"{module} on a {layer}"
    async with restoring(site):
        answers = await exercise(Ops(lab, target, module, site), module, label)
    for answer in answers:
        record(capsys, f"probe, {label}: {answer}")


@pytest.mark.live_write
async def test_a_firewall_rule_is_added_changed_renamed_and_deleted_on_a_profile(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    await run(lab, capsys, "firewall", "profile")


@pytest.mark.live_write
async def test_a_firewall_rule_is_added_changed_renamed_and_deleted_on_an_edge(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    await run(lab, capsys, "firewall", "edge")


@pytest.mark.live_write
async def test_a_policy_rule_is_inserted_changed_renamed_deleted_on_a_profile(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    await run(lab, capsys, "QOS", "profile")


@pytest.mark.live_write
async def test_a_policy_rule_is_inserted_changed_renamed_deleted_on_an_edge(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    await run(lab, capsys, "QOS", "edge")


ROUTES = ("edge2EdgeRouteAction", "edge2DataCenterRouteAction", "edge2CloudRouteAction")
CLOUD = "edge2CloudRouteAction"
CHOICE_KEYS = ("network_service", "priority", "service_class", "conditional_backhaul")


def action_of(rule: dict[str, Any] | None) -> dict[str, Any]:
    assert rule is not None
    return cast("dict[str, Any]", rule["action"])


def tags_of(action: dict[str, Any]) -> list[object]:
    return [action[name].get("linkOuterDscpTag", "absent") for name in ROUTES]


async def conditional_backhaul_allowed(ops: Ops, segment: str) -> bool | None:
    if ops.target.edge_id is not None:
        _, config = await read_stack(
            ops.lab.client, ops.target.edge_id, ops.lab.enterprise_id
        )
    else:
        assert ops.target.profile_id is not None
        config = await read_profile(
            ops.lab.client, ops.target.profile_id, ops.lab.enterprise_id
        )
    stored = find_module(config, Name.DEVICE_SETTINGS)
    if stored is None:
        return None
    raw = cast("dict[str, Any]", stored.raw_data)
    for entry in raw.get("segments") or []:
        if entry["segment"]["name"] == segment:
            vpn = entry.get("vpn") or {}
            return bool(vpn.get("conditionalBackhaul"))
    return None


async def choices_exercise(  # noqa: PLR0915 (one linear scenario)
    ops: Ops, label: str, capsys: pytest.CaptureFixture[str]
) -> list[str]:
    raw = await ops.read()
    segment = segment_name(raw, "rules") or await ops.inherited_segment()
    if segment is None:
        pytest.skip("no segment of the QOS module holds a rules list")
    existing = rules_of(raw, segment, "rules")
    where: object = {"after": str(existing[0]["name"])} if existing else "first"
    name = synthetic_name()
    match = {"proto": 6, "dport_low": 65021, "dport_high": 65021}
    answers: list[str] = []

    def doc(body: Document) -> Document:
        return items(segment, "rules", {name: body})

    async def attempt(what: str, body: Document) -> tuple[dict[str, Any], str | None]:
        refusal = await ops.attempt(doc(body))
        if refusal is not None:
            record(capsys, f"refusal, {label}, {what}: {refusal}")
        stored = rule_named(await ops.read(), segment, "rules", name)
        check(stored is not None, f"{label}: after {what}, the rule is not stored")
        assert stored is not None
        return stored, refusal

    async def step(what: str, body: Document) -> dict[str, Any]:
        stored, refusal = await attempt(what, body)
        if refusal is not None:
            pytest.fail(f"{label}: {what} was refused: {refusal}", pytrace=False)
        return stored

    first = {
        "_position": where,
        "match": match,
        "network_service": "multipath",
        "priority": "high",
    }
    rule = await step("the multipath add", first)
    absent = missing_template_keys("QOS", rule)
    check(not absent, f"{label}: the added rule lacks template keys {absent}")
    action = action_of(rule)
    check(
        [action[n]["routePolicy"] for n in ROUTES] == ["auto", "auto", "gateway"],
        f"{label}: multipath is not stored as its row",
    )
    check(
        tags_of(action) == ["CS0"] * 3,
        f"{label}: multipath did not store CS0 on the three route actions",
    )
    check(
        action["QoS"]["txScheduler"]["priority"] == "high"
        and action["QoS"]["rxScheduler"]["priority"] == "high",
        f"{label}: the priority is not stored on both schedulers",
    )
    check(
        not await ops.changed(doc(first)),
        f"{label}: the multipath add is not idempotent",
    )

    direct = {"network_service": "direct"}
    action = action_of(await step("the switch to direct", direct))
    check(
        action[CLOUD]["routePolicy"] == "direct",
        f"{label}: direct is not stored on the cloud route action",
    )
    check(
        tags_of(action) == ["CS0"] * 3,
        f"{label}: direct changed the outer tags the multipath rule held",
    )
    answers.append(
        "direct stored as: " + ", ".join(str(action[n]["routePolicy"]) for n in ROUTES)
    )
    check(not await ops.changed(doc(direct)), f"{label}: direct is not idempotent")

    allowed = await conditional_backhaul_allowed(ops, segment)
    answers.append(
        "the segment's device settings allow conditional backhaul: "
        + ("unknown" if allowed is None else yes(allowed))
    )
    for flag in (True, False):
        body = {"network_service": "direct", "conditional_backhaul": flag}
        what = f"conditional backhaul {flag}"
        if flag and allowed is False:
            stored, refusal = await attempt(what, body)
            check(refusal is not None, f"{label}: {what} was not refused")
            check(
                action_of(stored)["allowConditionalBh"] is False,
                f"{label}: a refused {what} changed the stored rule",
            )
            answers.append(f"conditional backhaul true refused: {refusal}")
            continue
        action = action_of(await step(what, body))
        check(
            action["allowConditionalBh"] is flag
            and action["userDisableConditionalBh"] is (not flag),
            f"{label}: the two conditional backhaul flags are not stored as set",
        )
        check(
            action[CLOUD]["routePolicy"] == "direct",
            f"{label}: direct was lost beside conditional backhaul",
        )
        check(
            not await ops.changed(doc(body)),
            f"{label}: conditional backhaul {flag} is not idempotent",
        )

    back = {"network_service": "multipath"}
    action = action_of(await step("the return to multipath", back))
    check(
        action[CLOUD]["routePolicy"] == "gateway" and tags_of(action) == ["CS0"] * 3,
        f"{label}: multipath after direct is not stored with CS0",
    )
    check(
        not await ops.changed(doc(back)),
        f"{label}: the return to multipath is not idempotent",
    )
    answers.append("second plan of every document above: unchanged")

    gone = {"_op": "delete"}
    await ops.save(doc(gone))
    check(
        rule_named(await ops.read(), segment, "rules", name) is None,
        f"{label}: the delete is not stored",
    )
    return answers


async def run_choices(lab: Lab, capsys: pytest.CaptureFixture[str], layer: str) -> None:
    if layer == "edge":
        layout = await lab.pick_writable_edge(Name.QOS)
        target = ModuleTarget(edge_id=layout.edge_id, enterprise_id=lab.enterprise_id)
        site = lab.edge_site(layout, Name.QOS)
    else:
        profile_id = await lab.pick_writable_profile(Name.QOS)
        target = ModuleTarget(profile_id=profile_id, enterprise_id=lab.enterprise_id)
        site = lab.profile_site(profile_id, Name.QOS)
    label = f"choices on a {layer}"
    async with restoring(site):
        answers = await choices_exercise(Ops(lab, target, "QOS", site), label, capsys)
    for answer in answers:
        record(capsys, f"probe, {label}: {answer}")


@pytest.mark.live_write
async def test_a_rule_given_by_its_choices_is_added_and_switched_on_a_profile(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    await run_choices(lab, capsys, "profile")


@pytest.mark.live_write
async def test_a_rule_given_by_its_choices_is_added_and_switched_on_an_edge(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    await run_choices(lab, capsys, "edge")


def count_choices(rule: dict[str, Any], counts: Counter[str]) -> None:
    for key in CHOICE_KEYS:
        counts[f"{key}={rule[key]}" if key in rule else f"{key} as plain fields"] += 1


def exported_rules(raw: dict[str, Any], scope: Scope) -> list[dict[str, Any]]:
    shown = cast("dict[str, Any]", named(schema_of(QosData), cast("Json", raw), scope))
    return [
        cast("dict[str, Any]", rule)
        for entry in shown.get("segments") or []
        for rule in entry.get("rules") or []
    ]


async def test_the_export_of_the_marked_business_policy_modules_counts_by_choice(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    modules: list[tuple[Layer, dict[str, Any]]] = []
    for layout in lab.targets:
        stored = find_module(layout.edge, Name.QOS)
        if stored is not None:
            modules.append(("edge", cast("dict[str, Any]", stored.raw_data)))
    for entry in lab.profiles:
        if not entry.target:
            continue
        config = await read_profile(lab.client, entry.profile_id, lab.enterprise_id)
        stored = find_module(config, Name.QOS)
        if stored is not None:
            modules.append(("profile", cast("dict[str, Any]", stored.raw_data)))
    if not modules:
        pytest.skip("no marked edge or profile has a QOS module to export")
    counts: Counter[str] = Counter()
    rules = 0
    for layer, raw in modules:
        for rule in exported_rules(raw, Scope(layer, "QOS")):
            rules += 1
            count_choices(rule, counts)
    record(capsys, f"export: {len(modules)} marked modules, {rules} stored rules")
    for key in sorted(counts):
        record(capsys, f"export: {counts[key]} rules with {key}")


NSD_KINDS = ("nsd_via_edge", "nsd_via_gateway")
BACKHAUL_KINDS = ("hubs", "cloud_security_service", "web_security")
KINDS = (*BACKHAUL_KINDS, *NSD_KINDS)
SERVICE_TYPES = {
    "cloud_security_service": ("cloudSecurityService",),
    "web_security": ("wssIntegration",),
    "nsd_via_edge": ("nvsViaEdgeService",),
    "nsd_via_gateway": ("dataCenter",),
}
ROW_NAMES = {
    "hubs": BACKHAUL_REF,
    "cloud_security_service": "deviceSettings:dataCenter",
    "web_security": "deviceSettings:wssIntegration",
    "nsd_via_edge": "deviceSettings:vpn:dataCenter",
    "nsd_via_gateway": "deviceSettings:vpn:dataCenter",
}
TARGET_TYPES = {
    "hubs": "edge",
    "cloud_security_service": "cloudSecurityService",
    "web_security": "wssIntegration",
}
NSD_TYPES = ("dataCenter", "nvsViaEdgeService")
NSD_POLICY = {"nsd_via_edge": "direct", "nsd_via_gateway": "gateway"}
MARKED = {"IPv4": ("dip",), "IPv6": ("dipV6",), "IPv4v6": ("dip", "dipV6")}
TARGET_KEYS = {"type", "name", "logicalId", "backhaulEdges"}
UNSET = object()
type Config = EdgeConfiguration | EnterpriseConfigurationProfile


@dataclass(frozen=True)
class Pick:
    kind: str
    name: str
    logical_id: str
    object_id: int
    family: str | None = None


@dataclass(frozen=True)
class World:
    segment: SegmentIdentity
    picks: dict[str, Pick]
    skipped: dict[str, str]


def rows_of(refs: object, name: str) -> list[dict[str, Any]]:
    if not isinstance(refs, dict):
        return []
    held = cast("dict[str, Any]", refs).get(name)
    listed = held if isinstance(held, list) else [] if held is None else [held]
    return [cast("dict[str, Any]", row) for row in listed if isinstance(row, dict)]


def rows_for(refs: object, pick: Pick, segment: SegmentIdentity) -> int:
    return sum(
        1
        for row in rows_of(refs, ROW_NAMES[pick.kind])
        if row.get("segmentObjectId") == segment.object_id
        and (
            str(row.get("logicalId", "")).lower() == pick.logical_id.lower()
            or row.get("enterpriseObjectId") == pick.object_id
        )
    )


PROCESSOR_REF_NAMES: Final = frozenset(
    {
        "deviceSettings:handOffGateways:gateways",
        "deviceSettings:handOffControllers:gateways",
        "deviceSettings:css:site",
        "deviceSettings:vnfs:edge",
        "deviceSettings:securityVnf:service",
        "deviceSettings:securityVnf:license",
        "deviceSettings:vnfs:vnfImage",
        "deviceSettings:edgeDirectNvs:site",
        "deviceSettings:zscaler:iaasSubscription",
        "deviceSettings:zscaler:mtgreSite",
        "deviceSettings:zscaler:location",
        "deviceSettings:zscaler:subLocation",
        "deviceSettings:wssIntegration",
    }
)


def identity_rows(refs: object) -> Counter[tuple[str, str, object, object]]:
    found: Counter[tuple[str, str, object, object]] = Counter()
    if isinstance(refs, dict):
        for name in cast("dict[str, Any]", refs):
            if name in PROCESSOR_REF_NAMES or name in APPEND_ONLY_REF_NAMES:
                continue
            for row in rows_of(refs, name):
                key = (
                    str(name),
                    str(row.get("logicalId", "")).lower(),
                    row.get("segmentObjectId"),
                    row.get("enterpriseObjectId"),
                )
                found[key] += 1
    return found


def settled(planned: SlicePlan) -> bool:
    rows = planned.row.rows
    return not planned.row.changed and not rows.added and not rows.removed


def finding_rules(planned: SlicePlan) -> Counter[str]:
    found = [note.rule for note in planned.findings]
    return Counter([*found, *(repair.kind for repair in planned.repairs)])


def differences(sent: dict[str, Any], stored: dict[str, Any]) -> list[str]:
    a, b = leaves(sent), leaves(stored)
    return sorted(
        ".".join(steps)
        for steps in a.keys() | b.keys()
        if a.get(steps, UNSET) != b.get(steps, UNSET)
        and (steps != ("ruleLogicalId",) or "ruleLogicalId" in sent)
    )


async def configurations(ops: Ops) -> tuple[Config, Config]:
    if ops.target.edge_id is not None:
        return await read_stack(
            ops.lab.client, ops.target.edge_id, ops.lab.enterprise_id
        )
    assert ops.target.profile_id is not None
    config = await read_profile(
        ops.lab.client, ops.target.profile_id, ops.lab.enterprise_id
    )
    return config, config


async def loaded_registry(ops: Ops, own: Config) -> ResolverRegistry:
    client = ops.lab.client
    registry = ResolverRegistry()
    registry.register(SegmentResolver(client))
    registry.register(HubResolver(client))
    registry.register(NetworkServiceResolver(client))
    registry.set_context(
        ResolverContext(
            enterprise_id=ops.lab.enterprise_id,
            edge_id=ops.target.edge_id,
            configuration_id=None if own.id_ is MISSING else own.id_,
        )
    )
    context = registry.current_context
    assert context is not None
    for identity in (SegmentIdentity, HubIdentity, NetworkServiceIdentity):
        resolver = registry.resolver_for(identity)
        assert resolver is not None
        await resolver.load(context)
    return registry


def unused_first(found: list[Pick], used: str) -> list[Pick]:
    return sorted(found, key=lambda p: p.logical_id.lower() in used)


def hub_pick(
    registry: ResolverRegistry, profile: Config, segment: SegmentIdentity, used: str
) -> Pick | None:
    settings = find_module(profile, Name.DEVICE_SETTINGS)
    table = HubServiceTable.from_refs(None if settings is None else settings.raw_refs)
    hubs = list(registry.identities(HubIdentity))
    counts = Counter(h.name for h in hubs)
    served: list[Pick] = []
    for hub in hubs:
        service = table.find_for_hub(segment.object_id, hub.logical_id)
        if service is not None and counts[hub.name] == 1:
            served.append(
                Pick("hubs", hub.name, str(service.logical_id), service.object_id)
            )
    return unused_first(served, used)[0] if served else None


def service_pick(
    kind: str,
    services: list[NetworkServiceIdentity],
    used: str,
    providers: set[str] | None,
) -> Pick | None:
    types = SERVICE_TYPES[kind]
    searched = NSD_TYPES if kind in NSD_KINDS else types
    counts = Counter(s.name for s in services if s.type_ in searched)
    options = [
        Pick(kind, s.name, str(s.logical_id), s.object_id, s.address_family)
        for s in services
        if s.type_ in types and counts[s.name] == 1
    ]
    if kind == "nsd_via_edge" and providers is not None:
        options = [p for p in options if p.logical_id.lower() in providers]
    return unused_first(options, used)[0] if options else None


def edge_direct_of(config: Config, segment: str) -> dict[str, Any] | None:
    stored = find_module(config, Name.DEVICE_SETTINGS)
    if stored is None:
        return None
    for entry in cast("dict[str, Any]", stored.raw_data).get("segments") or []:
        if entry["segment"]["name"] == segment:
            direct = entry.get("edgeDirect")
            return cast("dict[str, Any]", direct) if isinstance(direct, dict) else None
    return None


def via_edge_providers(own: Config, profile: Config, segment: str) -> set[str]:
    direct = edge_direct_of(own, segment)
    if direct is None or not direct.get("override", True):
        direct = edge_direct_of(profile, segment)
    held = (direct or {}).get("providers") or []
    return {
        str(entry.get("logicalId", "")).lower()
        for entry in held
        if (entry.get("config") or {}).get("enabled")
    }


async def find_world(ops: Ops, segment: str, refs: object) -> World:
    own, profile = await configurations(ops)
    registry = await loaded_registry(ops, own)
    held = next(
        (s for s in registry.identities(SegmentIdentity) if s.name == segment), None
    )
    if held is None:
        pytest.skip("the segment of the rules is not among the enterprise's segments")
    used = json.dumps(refs, default=str).lower()
    picks: dict[str, Pick] = {}
    skipped: dict[str, str] = {}
    hub = hub_pick(registry, profile, held, used)
    if hub is None:
        skipped["hubs"] = "no hub with a service in the segment"
    else:
        picks["hubs"] = hub
    providers = (
        None
        if ops.target.edge_id is None
        else via_edge_providers(own, profile, segment)
    )
    services = list(registry.identities(NetworkServiceIdentity))
    for kind, types in SERVICE_TYPES.items():
        found = service_pick(kind, services, used, providers)
        if found is not None:
            picks[kind] = found
        elif kind == "nsd_via_edge" and providers is not None:
            via = [s for s in services if s.type_ in types]
            skipped[kind] = (
                "no via-edge destination among the enabled providers: "
                f"{len(via)} via-edge destinations, {len(providers)} enabled "
                f"providers, {sum(str(s.logical_id) in providers for s in via)} "
                "in both"
            )
        else:
            skipped[kind] = f"no {kind.replace('_', ' ')} service in the enterprise"
    return World(held, picks, skipped)


async def plan_of(ops: Ops, document: Document) -> SlicePlan:
    try:
        return await _plan_module_document(
            ops.lab.client, ops.target, ops.module, cast("Json", document)
        )
    except DocumentError as error:
        pytest.fail(f"a plan was refused as {error.rule}", pytrace=False)


async def second_plan(ops: Ops, document: Document, label: str, what: str) -> None:
    planned = await plan_of(ops, document)
    rows = planned.row.rows
    check(
        settled(planned),
        f"{label}: the second plan of {what} is not empty: "
        f"changed {yes(planned.row.changed)}, "
        f"rows added {len(rows.added)}, removed {len(rows.removed)}",
    )


def backhaul_body(pick: Pick) -> Document:
    target: Document = (
        {"hubs": [pick.name]} if pick.kind == "hubs" else {pick.kind: pick.name}
    )
    return {"network_service": {"backhaul": target}}


def expected_family(pick: Pick) -> str:
    if pick.kind in ("cloud_security_service", "nsd_via_edge"):
        return pick.family or "IPv4"
    return "IPv4" if pick.kind == "web_security" else "IPv4v6"


def check_backhaul_rule(label: str, rule: dict[str, Any], pick: Pick) -> None:
    action = action_of(rule)
    config = action[CLOUD].get("routeCfg") or {}
    check(
        action["routeType"] == "edge2Cloud",
        f"{label}: the backhaul rule's destination is not the internet",
    )
    check(
        [action[n]["routePolicy"] for n in ROUTES] == ["auto", "auto", "backhaul"],
        f"{label}: the backhaul rule is not stored in the current layout",
    )
    check(
        (rule.get("match") or {}).get("ipVersion") == expected_family(pick),
        f"{label}: the rule's address family is not the target's",
    )
    check(
        tags_of(action) == ["CS0"] * 3,
        f"{label}: backhaul did not store CS0 on the three route actions",
    )
    check(
        config.get("type") == TARGET_TYPES[pick.kind]
        and config.get("bypassGateway") is False,
        f"{label}: the route config does not hold the target type",
    )
    if pick.kind == "hubs":
        entries = config.get("backhaulEdges") or []
        check(
            len(entries) == 1
            and str(entries[0].get("logicalId", "")).lower() == pick.logical_id.lower()
            and config.get("backhaulEdgesAutoSelection") is False,
            f"{label}: the hub entry is not stored as one entry with its service",
        )
    else:
        check(
            str(config.get("logicalId", "")).lower() == pick.logical_id.lower(),
            f"{label}: the route config does not hold the service's logical ID",
        )


def check_nsd_rule(label: str, rule: dict[str, Any], pick: Pick) -> None:
    centre = "edge2DataCenterRouteAction"
    family = expected_family(pick)
    marker = f"dc:{pick.logical_id}"
    stated: Document = {
        "match": {
            "ipVersion": family,
            **dict.fromkeys(MARKED[family], marker),
            "dsm": "255.255.255.255",
            "d_rule_type": "prefix",
        },
        "action": {
            "routeType": "edge2DataCenter",
            "allowConditionalBh": False,
            "userDisableConditionalBh": True,
            "edge2EdgeRouteAction": {"routePolicy": "auto", "routeCfg": {}},
            centre: {
                "routePolicy": NSD_POLICY[pick.kind],
                "routeCfg": {
                    "name": pick.name,
                    "logicalId": pick.logical_id,
                    "bypassGateway": pick.kind == "nsd_via_edge",
                },
            },
            CLOUD: {"routePolicy": "gateway", "routeCfg": {}},
        },
    }
    check_stated(label, rule, stated)
    check(
        tags_of(action_of(rule)) == ["CS0"] * 3,
        f"{label}: the destination rule did not store CS0 on the three route actions",
    )


def scope_of(ops: Ops) -> Scope:
    return Scope("edge" if ops.target.edge_id is not None else "profile", "QOS")


async def check_export(ops: Ops, label: str, name: str, pick: Pick) -> None:
    raw = cast("dict[str, Any]", (await ops.site.read_present()).raw_data)
    shown = next(
        (r for r in exported_rules(raw, scope_of(ops)) if r.get("name") == name), None
    )
    check(shown is not None, f"{label}: the export lacks the added rule")
    assert shown is not None
    match = shown.get("match") or {}
    if pick.kind in NSD_KINDS:
        check(
            match.get("nsd") == pick.name and "destination" not in match,
            f"{label}: the export does not state the destination by name",
        )
        return
    service = shown.get("network_service")
    check(
        match.get("destination") == "internet"
        and isinstance(service, dict)
        and "backhaul" in service,
        f"{label}: the export does not state the internet destination and backhaul",
    )


def row_kind(pick: Pick) -> str:
    return "backhaul hub" if pick.kind == "hubs" else ROW_NAMES[pick.kind]


def check_refs_back(
    label: str, original: Counter[tuple[str, str, object, object]], refs: object
) -> None:
    now = identity_rows(refs)
    lost, extra = original - now, now - original
    check(
        not lost and not extra,
        f"{label}: the refs differ from the original by identity: "
        f"lost {sorted(Counter(k[0] for k in lost.elements()).items())}, "
        f"extra {sorted(Counter(k[0] for k in extra.elements()).items())}",
    )


async def kind_exercise(  # noqa: PLR0915 (one linear scenario)
    ops: Ops, label: str, world: World, pick: Pick
) -> list[str]:
    segment = world.segment.name
    module = await ops.site.read_present()
    original = identity_rows(module.raw_refs)
    rows_before = rows_for(module.raw_refs, pick, world.segment)
    existing = rules_of(cast("dict[str, Any]", module.raw_data), segment, "rules")
    where: object = {"after": str(existing[0]["name"])} if existing else "first"
    name = synthetic_name()
    match: Document = {"proto": 6, "dport_low": 65031, "dport_high": 65031}
    answers: list[str] = []
    nsd = pick.kind in NSD_KINDS

    def doc(body: Document) -> Document:
        return items(segment, "rules", {name: body})

    async def stored() -> tuple[dict[str, Any] | None, object]:
        read = await ops.site.read_present()
        raw = cast("dict[str, Any]", read.raw_data)
        return rule_named(raw, segment, "rules", name), read.raw_refs

    baseline = finding_rules(await plan_of(ops, {}))
    first: Document = (
        {"_position": where, "match": {**match, "nsd": pick.name}}
        if nsd
        else {"_position": where, "match": match, **backhaul_body(pick)}
    )
    planned = await ops.write(doc(first))
    answers.append(f"rows planned for the add: {len(planned.row.rows.added)}")
    rule, refs = await stored()
    check(rule is not None, f"{label}: the added rule is not stored")
    assert rule is not None
    absent = missing_template_keys("QOS", rule)
    check(not absent, f"{label}: the added rule lacks template keys {absent}")
    if nsd:
        check_nsd_rule(label, rule, pick)
    else:
        check_backhaul_rule(label, rule, pick)
    after_add = rows_for(refs, pick, world.segment)
    check(after_add >= 1, f"{label}: the {row_kind(pick)} row is not stored")
    answers.append(f"rows by identity: before {rows_before}, after the add {after_add}")
    sent = rule_named(
        cast("dict[str, Any]", planned.row.payload), segment, "rules", name
    )
    check(sent is not None, f"{label}: the planned data lacks the rule")
    assert sent is not None
    other = differences(sent, rule)
    check(not other, f"{label}: stored other than sent at {', '.join(other)}")
    answers.append("stored exactly as sent: yes")
    await check_export(ops, label, name, pick)
    answers.append("the export states the destination: yes")
    await second_plan(ops, doc(first), label, "the add")
    after = finding_rules(await plan_of(ops, {}))
    check(
        after["ref_row_disagrees"] <= baseline["ref_row_disagrees"],
        f"{label}: the add made rows disagree",
    )

    if not nsd:
        direct = {"network_service": "direct"}
        await ops.save(doc(direct))
        rule, refs = await stored()
        check(rule is not None, f"{label}: the switched rule is gone")
        assert rule is not None
        action = action_of(rule)
        check(
            action[CLOUD]["routePolicy"] == "direct"
            and not TARGET_KEYS & set(action[CLOUD].get("routeCfg") or {}),
            f"{label}: the switch to direct left the target on the rule",
        )
        check(
            rows_for(refs, pick, world.segment) == rows_before,
            f"{label}: the switch to direct left the row, or removed another",
        )
        await second_plan(ops, doc(direct), label, "the switch to direct")

    await ops.save(doc({"_op": "delete"}))
    rule, refs = await stored()
    check(rule is None, f"{label}: the delete is not stored")
    check(
        rows_for(refs, pick, world.segment) == rows_before,
        f"{label}: the delete left the row, or removed another",
    )
    check_refs_back(label, original, refs)
    return answers


async def run_world(
    lab: Lab, layer: str, *, capable: bool = False
) -> tuple[Ops, World]:
    if layer == "edge":
        layout = await lab.pick_writable_edge(Name.QOS)
        target = ModuleTarget(edge_id=layout.edge_id, enterprise_id=lab.enterprise_id)
        site = lab.edge_site(layout, Name.QOS)
    else:
        profile_id = await lab.pick_writable_profile(Name.QOS)
        target = ModuleTarget(profile_id=profile_id, enterprise_id=lab.enterprise_id)
        site = lab.profile_site(profile_id, Name.QOS)
    ops = Ops(lab, target, "QOS", site)
    raw = await ops.read()
    segment = segment_name(raw, "rules") or await ops.inherited_segment()
    if segment is None:
        pytest.skip("no segment of the QOS module holds a rules list")
    if capable:
        for entry in raw.get("segments") or []:
            held = str(entry["segment"]["name"])
            if (
                isinstance(entry.get("rules"), list)
                and await conditional_backhaul_allowed(ops, held) is True
            ):
                segment = held
                break
    module = await site.read_present()
    world = await find_world(ops, segment, module.raw_refs)
    return ops, world


def pick_of(
    world: World, kind: str, label: str, capsys: pytest.CaptureFixture[str]
) -> Pick:
    if kind not in world.picks:
        record(capsys, f"skipped, {label}: {world.skipped[kind]}")
        pytest.skip(world.skipped[kind])
    return world.picks[kind]


async def run_kind(
    lab: Lab, capsys: pytest.CaptureFixture[str], layer: str, kind: str
) -> None:
    ops, world = await run_world(lab, layer)
    label = f"{kind.replace('_', ' ')} on a {layer}"
    pick = pick_of(world, kind, label, capsys)
    async with restoring(ops.site):
        answers = await kind_exercise(ops, label, world, pick)
    for answer in answers:
        record(capsys, f"probe, {label}: {answer}")


@pytest.mark.live_write
@pytest.mark.parametrize("kind", KINDS)
async def test_each_backhaul_and_destination_kind_is_written_on_a_profile(
    lab: Lab, capsys: pytest.CaptureFixture[str], kind: str
) -> None:
    await run_kind(lab, capsys, "profile", kind)


@pytest.mark.live_write
@pytest.mark.parametrize("kind", KINDS)
async def test_each_backhaul_and_destination_kind_is_written_on_an_edge(
    lab: Lab, capsys: pytest.CaptureFixture[str], kind: str
) -> None:
    await run_kind(lab, capsys, "edge", kind)


async def conditional_exercise(
    ops: Ops, label: str, world: World, pick: Pick
) -> list[str]:
    segment = world.segment.name
    module = await ops.site.read_present()
    original = identity_rows(module.raw_refs)
    existing = rules_of(cast("dict[str, Any]", module.raw_data), segment, "rules")
    where: object = {"after": str(existing[0]["name"])} if existing else "first"
    name = synthetic_name()
    match: Document = {"proto": 6, "dport_low": 65032, "dport_high": 65032}
    answers: list[str] = []

    def doc(body: Document) -> Document:
        return items(segment, "rules", {name: body})

    async def stored() -> dict[str, Any]:
        read = await ops.site.read_present()
        rule = rule_named(cast("dict[str, Any]", read.raw_data), segment, "rules", name)
        check(rule is not None, f"{label}: the rule is not stored")
        assert rule is not None
        return rule

    await ops.save(doc({"_position": where, "match": match, **backhaul_body(pick)}))
    check_backhaul_rule(label, await stored(), pick)
    allowed = await conditional_backhaul_allowed(ops, segment)
    answers.append(
        "the segment's device settings allow conditional backhaul: "
        + ("unknown" if allowed is None else yes(allowed))
    )
    for flag in (True, False):
        body: Document = {**backhaul_body(pick), "conditional_backhaul": flag}
        what = f"conditional backhaul {flag}"
        if flag and allowed is False:
            before = await stored()
            refusal = await ops.attempt(doc(body))
            check(refusal is not None, f"{label}: {what} was not refused")
            check(
                await stored() == before,
                f"{label}: a refused {what} changed the stored rule",
            )
            answers.append(f"conditional backhaul true refused: {refusal}")
            continue
        await ops.save(doc(body))
        action = action_of(await stored())
        check(
            action["allowConditionalBh"] is flag
            and action["userDisableConditionalBh"] is (not flag),
            f"{label}: the two conditional backhaul flags are not stored as set",
        )
        check_backhaul_rule(label, await stored(), pick)
        await second_plan(ops, doc(body), label, what)
        answers.append(f"{what} stored and the second plan is empty")
    await ops.save(doc({"_op": "delete"}))
    refs = (await ops.site.read_present()).raw_refs
    check_refs_back(label, original, refs)
    return answers


async def probe_exercise(ops: Ops, label: str, world: World, pick: Pick) -> list[str]:
    segment = world.segment.name
    module = await ops.site.read_present()
    original = identity_rows(module.raw_refs)
    rows_before = rows_for(module.raw_refs, pick, world.segment)
    existing = rules_of(cast("dict[str, Any]", module.raw_data), segment, "rules")
    where: object = {"after": str(existing[0]["name"])} if existing else "first"
    name = synthetic_name()
    document = items(
        segment,
        "rules",
        {
            name: {
                "_position": where,
                "match": {"proto": 6, "dport_low": 65033, "dport_high": 65033},
                **backhaul_body(pick),
            }
        },
    )
    planned = await plan_of(ops, document)
    sent = rule_named(
        cast("dict[str, Any]", planned.row.payload), segment, "rules", name
    )
    check(sent is not None, f"{label}: the planned data lacks the rule")
    assert sent is not None
    raw = copy.deepcopy(cast("dict[str, Any]", module.raw_data))
    rules_of(raw, segment, "rules").append(copy.deepcopy(sent))
    answers: list[str] = []
    refused: str | None = None
    try:
        await write_data(ops.site, module, raw)
    except VcoError as error:
        refused = failure_text(error) or type(error).__name__
    read = await ops.site.read_present()
    rule = rule_named(cast("dict[str, Any]", read.raw_data), segment, "rules", name)
    answers.append(
        "write with the refs as read, without the new row: "
        + ("accepted" if refused is None else f"refused ({refused})")
    )
    answers.append(f"the rule is stored: {yes(rule is not None)}")
    answers.append(
        f"rows by identity: before {rows_before}, "
        f"after the write {rows_for(read.raw_refs, pick, world.segment)}"
    )
    if rule is not None:
        after = await plan_of(ops, {})
        answers.append(
            f"a plan of nothing then: rows added {len(after.row.rows.added)}, "
            f"removed {len(after.row.rows.removed)}, "
            f"findings {sorted(finding_rules(after).items())}"
        )
        await ops.save(
            items(segment, "rules", {name: {"_op": "delete"}}),
        )
    check_refs_back(label, original, (await ops.site.read_present()).raw_refs)
    return answers


@pytest.mark.live_write
@pytest.mark.parametrize("layer", ["profile", "edge"])
async def test_conditional_backhaul_beside_a_cloud_security_service(
    lab: Lab, capsys: pytest.CaptureFixture[str], layer: str
) -> None:
    ops, world = await run_world(lab, layer, capable=True)
    label = f"conditional backhaul on a cloud security service on a {layer}"
    pick = pick_of(world, "cloud_security_service", label, capsys)
    async with restoring(ops.site):
        answers = await conditional_exercise(ops, label, world, pick)
    for answer in answers:
        record(capsys, f"probe, {label}: {answer}")


@pytest.mark.live_write
async def test_a_cloud_security_rule_written_without_its_row_is_recorded(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    ops, world = await run_world(lab, "profile")
    label = "a cloud security rule written with the refs as read on a profile"
    pick = pick_of(world, "cloud_security_service", label, capsys)
    async with restoring(ops.site):
        answers = await probe_exercise(ops, label, world, pick)
    for answer in answers:
        record(capsys, f"probe, {label}: {answer}")


def kind_of_rule(rule: dict[str, Any]) -> tuple[str, str] | None:
    match = rule.get("match") or {}
    action = rule.get("action") or {}
    edge, centre, cloud = (action.get(n) or {} for n in ROUTES)
    layout = (
        f"{edge.get('routePolicy')}/{centre.get('routePolicy')}/"
        f"{cloud.get('routePolicy')} {action.get('routeType')}"
    )
    dip = match.get("dip")
    if isinstance(dip, str) and dip.startswith("dc:"):
        bypass = (centre.get("routeCfg") or {}).get("bypassGateway")
        flags = (
            f"allow {action.get('allowConditionalBh', 'absent')}, "
            f"disable {action.get('userDisableConditionalBh', 'absent')}"
        )
        return "destination", f"{layout}, bypass {bypass}, {flags}"
    config = cloud.get("routeCfg") or {}
    if cloud.get("routePolicy") == "backhaul":
        auto = " auto-selected" if config.get("backhaulEdgesAutoSelection") else ""
        return f"backhaul to {config.get('type')}{auto}", layout
    if config.get("type") is not None:
        return (
            f"cloud target {config.get('type')} beside {cloud.get('routePolicy')}",
            layout,
        )
    return None


type Module = tuple[Layer, ModuleTarget, dict[str, Any], bool]


async def read_only_modules(lab: Lab) -> list[Module]:
    found: list[Module] = []
    for layout in lab.layouts:
        stored = find_module(layout.edge, Name.QOS)
        if stored is not None:
            target = ModuleTarget(
                edge_id=layout.edge_id, enterprise_id=lab.enterprise_id
            )
            raw = cast("dict[str, Any]", stored.raw_data)
            found.append(("edge", target, raw, layout.target))
    for entry in lab.profiles:
        config = await read_profile(lab.client, entry.profile_id, lab.enterprise_id)
        stored = find_module(config, Name.QOS)
        if stored is not None:
            target = ModuleTarget(
                profile_id=entry.profile_id, enterprise_id=lab.enterprise_id
            )
            raw = cast("dict[str, Any]", stored.raw_data)
            found.append(("profile", target, raw, entry.target))
    return found


def one_rule_documents(shown: Document, raw: dict[str, Any]) -> list[Document | None]:
    documents: list[Document | None] = []
    raw_segments = raw.get("segments") or []
    shown_segments = shown.get("segments") or []
    if len(raw_segments) != len(shown_segments):
        return [None]
    for held, entry in zip(raw_segments, shown_segments, strict=True):
        held_rules = held.get("rules") or []
        entry_rules = entry.get("rules") or []
        if len(held_rules) != len(entry_rules):
            documents.append(None)
            continue
        for rule, exported in zip(held_rules, entry_rules, strict=True):
            kind = kind_of_rule(rule)
            if kind is None or not (
                kind[0] == "destination" or kind[0].startswith("backhaul")
            ):
                continue
            body = {key: value for key, value in exported.items() if key != "name"}
            segment = str(entry["segment"]["name"])
            documents.append(items(segment, "rules", {str(exported["name"]): body}))
    return documents


async def export_outcome(
    lab: Lab, target: ModuleTarget, document: Document | None, what: str
) -> tuple[str, Counter[str]]:
    if document is None:
        return f"{what} not matched to the stored rule", Counter()
    try:
        planned = await _plan_module_document(
            lab.client, target, "QOS", cast("Json", document)
        )
    except DocumentError as error:
        return f"{what} refused as {error.rule}", Counter()
    state = "unchanged" if settled(planned) else "changes something"
    return f"{what} {state}", finding_rules(planned)


def count_rules(
    raw: dict[str, Any], kinds: Counter[str], layouts: Counter[str]
) -> bool:
    found = False
    for entry in raw.get("segments") or []:
        for rule in entry.get("rules") or []:
            pair = kind_of_rule(rule)
            if pair is not None:
                found = True
                kinds[pair[0]] += 1
                layouts[f"{pair[0]}: {pair[1]}"] += 1
    return found


async def test_stored_backhaul_and_destination_rules_export_and_plan_nothing(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    modules = await read_only_modules(lab)
    if not modules:
        pytest.skip("no edge or profile of the lab has a QOS module")
    kinds: Counter[str] = Counter()
    layouts: Counter[str] = Counter()
    outcomes: Counter[str] = Counter()
    notes: Counter[str] = Counter()
    planned_modules = 0
    for layer, target, raw, marked in modules:
        found = count_rules(raw, kinds, layouts)
        if not marked and not found:
            continue
        planned_modules += 1
        shown = cast(
            "Document",
            named(schema_of(QosData), cast("Json", raw), Scope(layer, "QOS")),
        )
        documents = [
            (shown, "module export"),
            *((one, "rule export") for one in one_rule_documents(shown, raw)),
        ]
        for document, what in documents:
            outcome_text, found_notes = await export_outcome(
                lab, target, document, what
            )
            outcomes[outcome_text] += 1
            notes.update(found_notes)
    record(capsys, f"read: {len(modules)} QOS modules, {planned_modules} planned")
    for key in sorted(kinds):
        record(capsys, f"read: {kinds[key]} rules, {key}")
    for key in sorted(layouts):
        record(capsys, f"read: {layouts[key]} rules, layout {key}")
    for key in sorted(outcomes):
        record(capsys, f"read: {outcomes[key]} x {key}")
    for key in sorted(notes):
        record(capsys, f"read: {notes[key]} findings {key}")
    bad = {k: n for k, n in outcomes.items() if not k.endswith(" unchanged")}
    check(not bad, f"exports that do not plan nothing: {sorted(bad.items())}")
    check(
        set(notes)
        <= {"ref_row_disagrees", "hubs_auto", "nsd_via_edge_auto", "nsd_kind_layout"},
        f"findings beyond the four counted: {sorted(set(notes))}",
    )


async def test_the_repairs_of_each_marked_module_are_counted_by_kind(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    marked = [module for module in await read_only_modules(lab) if module[3]]
    if not marked:
        pytest.skip("no marked edge or profile has a QOS module")
    for number, (layer, target, _, _) in enumerate(marked, 1):
        what = f"repairs: marked {layer} module {number}"
        try:
            planned = await _plan_module_document(lab.client, target, "QOS", {})
        except DocumentError as error:
            record(capsys, f"{what}: the plan was refused as {error.rule}")
            continue
        kinds = Counter(repair.kind for repair in planned.repairs)
        if not kinds:
            record(capsys, f"{what}: none")
        for kind in sorted(kinds):
            record(capsys, f"{what}: {kinds[kind]} x {kind}")


async def test_the_address_family_of_the_enterprise_services_is_counted(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    request = GetEnterpriseServices()
    if lab.enterprise_id is not None:
        request.enterprise_id = lab.enterprise_id
    summaries = await lab.client.get_enterprise_service_summaries(request)
    counts: Counter[tuple[str, str]] = Counter()
    for summary in summaries:
        data = summary.data
        held = isinstance(data, dict) and "addressFamily" in data
        counts[str(summary.type_), "present" if held else "absent"] += 1
    record(capsys, f"services: {len(summaries)} read")
    for (kind, state), count in sorted(counts.items()):
        record(capsys, f"services: {count} of type {kind} with addressFamily {state}")


ATTR = {"firewall": "outbound", "QOS": "rules"}
VALUES = {
    "firewall": ("allow", "deny", "reject", "drop"),
    "QOS": ("normal", "high", "low", "low"),
}
BASE, DRIFTED, EDITED, THIRD = range(4)


def tag(key: str) -> str:
    return f"{SYNTHETIC_PREFIX}3w-{key}"


def varying(module: str, rule: dict[str, Any] | None) -> object:
    assert rule is not None
    action = rule["action"]
    if module == "firewall":
        return action["allow_or_deny"]
    return action["QoS"]["txScheduler"]["priority"]


def spec(module: str, port: int, after: str | None, value: str) -> Document:
    body = add_body(module, port, after)
    if module == "firewall":
        body["action"]["allow_or_deny"] = value
    else:
        body["action"]["QoS"]["txScheduler"]["priority"] = value
    return body


async def open_site(lab: Lab, module: str, layer: str) -> tuple[ModuleTarget, Site]:
    name = Name.FIREWALL if module == "firewall" else Name.QOS
    if layer == "edge":
        layout = await lab.pick_writable_edge(name)
        target = ModuleTarget(edge_id=layout.edge_id, enterprise_id=lab.enterprise_id)
        return target, lab.edge_site(layout, name)
    profile_id = await lab.pick_writable_profile(name)
    target = ModuleTarget(profile_id=profile_id, enterprise_id=lab.enterprise_id)
    return target, lab.profile_site(profile_id, name)


@dataclass(frozen=True)
class Scenario:
    ops: Ops
    module: str
    segment: str
    existing: tuple[str, ...]
    anchor: str | None

    @property
    def key(self) -> str:
        return LISTS[self.module]

    def doc(self, rules: dict[str, Document]) -> Document:
        return items(self.segment, self.key, rules)

    def three(
        self, *, renamed: bool, edit: str | None = None, b_value: str | None = None
    ) -> Document:
        values = VALUES[self.module]
        first = tag("a2") if renamed else tag("a")
        a_body = spec(self.module, 65041, tag("b"), values[BASE])
        if renamed:
            a_body = {**a_body, "_was": [tag("a")]}
        return self.doc(
            {
                tag("c"): spec(self.module, 65043, self.anchor, edit or values[BASE]),
                tag("b"): spec(self.module, 65042, tag("c"), b_value or values[BASE]),
                first: a_body,
            }
        )

    async def stored(self, name: str) -> dict[str, Any] | None:
        return rule_named(await self.ops.read(), self.segment, self.key, name)

    async def names(self) -> list[str]:
        raw = await self.ops.read()
        return [str(r["name"]) for r in rules_of(raw, self.segment, self.key)]

    async def vco_edit(
        self, *, change_b: str | None, add_ui: bool, move_c: bool
    ) -> None:
        client, target = self.ops.lab.client, self.ops.target
        async with edit_configuration(client, target) as draft:
            module = draft.firewall if self.module == "firewall" else draft.qos
            rules = getattr(segment_entry(module, self.segment), ATTR[self.module])
            listed = keyed(rules)
            if change_b is not None:
                b_rule = listed[tag("b")]
                if self.module == "firewall":
                    b_rule.action.allow_or_deny = change_b
                else:
                    b_rule.action.qos.tx_scheduler.priority = change_b
            if add_ui:
                made = value_of(listed[tag("a")])
                made.name = tag("ui")
                made.rule_logical_id = MISSING
                listed.add(made, after=tag("a"))
            if move_c:
                at = [r.name for r in rules].index(tag("c"))
                if at:
                    listed.move(tag("c"), first=True)
                else:
                    listed.move(tag("c"), after=tag("b"))
        message: str
        try:
            saved = await save_documents(client, target, draft)
        except DocumentError as error:
            message = f"DocumentError {error.rule}"
        else:
            found = () if saved is None else refusals(saved.findings)
            if found:
                message = f"DocumentError {found[0].rule}"
            elif saved is not None and saved.failed is not None:
                error = saved.failed[1]
                message = (
                    failure_text(error) or type(error).__name__
                    if isinstance(error, VcoError)
                    else type(error).__name__
                )
            else:
                return
        pytest.fail(
            f"the change made through the client was refused: {message}", pytrace=False
        )


async def scenario_of(ops: Ops, module: str) -> Scenario:
    raw = await ops.read()
    key = LISTS[module]
    segment = segment_name(raw, key) or await ops.inherited_segment()
    if segment is None:
        pytest.skip(f"no segment of the {module} module holds a {key} list")
    existing = tuple(str(r["name"]) for r in rules_of(raw, segment, key))
    anchor = existing[0] if existing and module == "QOS" else None
    return Scenario(ops, module, segment, existing, anchor)


def rules_touched(edits: tuple[Edit, ...]) -> set[str]:
    found: set[str] = set()
    for edit in edits:
        found.update(
            key_text(step.key) for step in edit.path.steps if isinstance(step, ItemStep)
        )
        if isinstance(edit, Add | Remove) and isinstance(edit.item, dict):
            name = edit.item.get("name")
            if isinstance(name, str):
                found.add(name)
    return found


def shape(edits: tuple[Edit, ...]) -> str:
    kinds = Counter(type(edit).__name__ for edit in edits)
    return (
        ", ".join(f"{count} {kind}" for kind, count in sorted(kinds.items())) or "none"
    )


def of_kind(edits: tuple[Edit, ...], kind: type, name: str) -> list[Edit]:
    return [e for e in edits if isinstance(e, kind) and name in rules_touched((e,))]


def change_of(planned: SlicePlan) -> Change:
    check(
        planned.row.change is not None,
        "the plan with a document before it holds no change",
    )
    assert planned.row.change is not None
    return planned.row.change


def clash_paths(error: DocumentError) -> str:
    places = error.data.get("places")
    if not isinstance(places, list):
        return ""
    shown = [
        re.sub(
            r"\[([^\]]*)\]",
            lambda m: m.group(0) if m.group(1).startswith(SYNTHETIC_PREFIX) else "[*]",
            str(place["path"]),
        )
        for place in places
        if isinstance(place, dict)
    ]
    return " at " + "; ".join(shown)


async def plan_against(ops: Ops, document: Document, before: Document) -> SlicePlan:
    refused: str
    try:
        return await _plan_module_document(
            ops.lab.client,
            ops.target,
            ops.module,
            cast("Json", document),
            before=cast("Json", before),
        )
    except DocumentError as error:
        refused = f"DocumentError {error.rule}{clash_paths(error)}"
    pytest.fail(
        f"the plan against the document before was refused: {refused}", pytrace=False
    )


async def three_way_exercise(
    ops: Ops, module: str, label: str, capsys: pytest.CaptureFixture[str]
) -> None:
    scene = await scenario_of(ops, module)
    values = VALUES[module]
    after_a = scene.three(renamed=False)
    await ops.save(after_a)
    check(
        all([await scene.stored(tag(n)) for n in ("a", "b", "c")]),
        f"{label}: the three rules are not stored",
    )

    await scene.vco_edit(change_b=values[DRIFTED], add_ui=True, move_c=True)

    after_b = scene.three(renamed=True, edit=values[EDITED])
    change = change_of(await plan_against(ops, after_b, after_a))
    intent, drift = change.intent, change.drift
    record(
        capsys,
        f"probe, {label}: the change holds {shape(intent)}"
        f" and the drift {shape(drift)}",
    )
    seen = rules_touched(intent)
    check(
        tag("c") in seen
        and bool(seen & {tag("a"), tag("a2")})
        and not seen & {tag("b"), tag("ui")},
        f"{label}: the intent does not hold exactly the rename and the edit of c;"
        f" it holds {shape(intent)}",
    )
    check(len(intent) == 2, f"{label}: the intent holds {len(intent)} edits, not 2")
    check(
        bool(of_kind(drift, Set, tag("b"))),
        f"{label}: the drift lacks the field of b; it holds {shape(drift)}",
    )
    check(
        module == "firewall" or any(isinstance(e, Move) for e in drift),
        f"{label}: the drift lacks the move; it holds {shape(drift)}",
    )
    check(
        not of_kind(drift, Add, tag("ui")),
        f"{label}: the drift holds the rule the document never named",
    )
    before_names = [tag("a2") if n == tag("a") else n for n in await scene.names()]
    check(change.clashes == (), f"{label}: the plan holds clashes")

    await ops.save(after_b, after_a)
    raw = await ops.read()
    check(
        await scene.stored(tag("a")) is None
        and await scene.stored(tag("a2")) is not None,
        f"{label}: the rename is not stored",
    )
    check(
        varying(module, rule_named(raw, scene.segment, scene.key, tag("b")))
        == values[DRIFTED],
        f"{label}: b lost the value the VCO holds",
    )
    check(
        varying(module, rule_named(raw, scene.segment, scene.key, tag("c")))
        == values[EDITED],
        f"{label}: the edit of c is not stored",
    )
    check(
        rule_named(raw, scene.segment, scene.key, tag("ui")) is not None,
        f"{label}: the rule added in the VCO is gone",
    )
    check(
        await scene.names() == before_names,
        f"{label}: the order the VCO holds was not kept",
    )

    again = await plan_against(ops, after_b, after_b)
    check(again.row.changed is False, f"{label}: a second plan still changes")
    check(len(again.drift) > 0, f"{label}: the second plan no longer reports the drift")
    record(
        capsys,
        f"probe, {label}: the second plan changes nothing and reports"
        f" {len(again.drift)} drift edits",
    )


async def run_three_way(
    lab: Lab, capsys: pytest.CaptureFixture[str], module: str, layer: str
) -> None:
    target, site = await open_site(lab, module, layer)
    label = f"three-way {module} on a {layer}"
    async with restoring(site):
        await three_way_exercise(Ops(lab, target, module, site), module, label, capsys)


@pytest.mark.live_write
@pytest.mark.parametrize("module", ["firewall", "QOS"])
async def test_the_three_way_reading_sends_the_intent_and_keeps_drift_on_a_profile(
    lab: Lab, capsys: pytest.CaptureFixture[str], module: str
) -> None:
    await run_three_way(lab, capsys, module, "profile")


@pytest.mark.live_write
@pytest.mark.parametrize("module", ["firewall", "QOS"])
async def test_the_three_way_reading_sends_the_intent_and_keeps_drift_on_an_edge(
    lab: Lab, capsys: pytest.CaptureFixture[str], module: str
) -> None:
    await run_three_way(lab, capsys, module, "edge")


@pytest.mark.live_write
async def test_a_place_the_change_and_the_vco_both_moved_is_refused_on_a_profile(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    target, site = await open_site(lab, "firewall", "profile")
    label = "both moved, firewall on a profile"
    async with restoring(site):
        ops = Ops(lab, target, "firewall", site)
        scene = await scenario_of(ops, "firewall")
        values = VALUES["firewall"]
        after_a = scene.three(renamed=False)
        await ops.save(after_a)
        await scene.vco_edit(change_b=values[DRIFTED], add_ui=False, move_c=False)
        version = (await site.read_present()).version
        both = scene.three(renamed=False, b_value=values[THIRD])
        refusal = await ops.attempt(both, after_a)
        check(
            refusal == "DocumentError both_changed",
            f"{label}: the save was not refused as both_changed",
        )
        check(
            (await site.read_present()).version == version,
            f"{label}: the refused save changed the stored module",
        )
        check(
            varying("firewall", await scene.stored(tag("b"))) == values[DRIFTED],
            f"{label}: the refused save changed b",
        )
        record(capsys, f"probe, {label}: refused as both_changed, nothing stored")


@pytest.mark.live_write
async def test_a_list_value_the_change_edits_reverts_drift_on_a_profile(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    target, site = await open_site(lab, "firewall", "profile")
    label = "list value, firewall on a profile"
    async with restoring(site):
        ops = Ops(lab, target, "firewall", site)
        scene = await scenario_of(ops, "firewall")
        values = VALUES["firewall"]
        kept: list[Document] = [{"name": name} for name in scene.existing]

        def listed(edit: str | None) -> Document:
            stated = scene.three(renamed=False, edit=edit)
            rules = stated["segments"][scene.segment][scene.key]
            named_rules = [{"name": n, **body} for n, body in rules.items()]
            return {"segments": {scene.segment: {scene.key: [*kept, *named_rules]}}}

        after_a = listed(None)
        await ops.save(after_a)
        await scene.vco_edit(change_b=None, add_ui=True, move_c=False)
        check(await scene.stored(tag("ui")) is not None, f"{label}: no drift made")
        after_c = listed(values[EDITED])
        change = change_of(await plan_against(ops, after_c, after_a))
        record(
            capsys,
            f"probe, {label}: the change holds {shape(change.intent)},"
            f" the drift {shape(change.drift)} and it reverts"
            f" {shape(change.reverting)}",
        )
        check(
            bool(of_kind(change.reverting, Remove, tag("ui"))),
            f"{label}: the plan does not remove the rule added in the VCO;"
            f" it reverts {shape(change.reverting)}, drift {shape(change.drift)},"
            f" intent {shape(change.intent)}",
        )
        await ops.save(after_c, after_a)
        check(
            await scene.stored(tag("ui")) is None,
            f"{label}: the rule added in the VCO is still stored",
        )
        check(
            varying("firewall", await scene.stored(tag("c"))) == values[EDITED],
            f"{label}: the edit of c is not stored",
        )
        now = await scene.names()
        check(
            all(name in now for name in scene.existing),
            f"{label}: a rule the list names was lost",
        )


async def save_documents(
    client: VcoClientProtocol, target: ModuleTarget, draft: ConfigurationDraft
) -> SaveResult | None:
    documents = draft.documents()
    if not documents:
        return None
    return await send_plan(
        client, target, await plan_configuration_document(client, target, documents)
    )


async def swap_in_one_update(
    ops: Ops, segment: str, first: str, second: str
) -> str | None:
    async with edit_configuration(ops.lab.client, ops.target) as draft:
        listed = keyed(segment_entry(draft.qos, segment).rules)
        listed[first].name = tag("swap")
        listed[second].name = first
        listed[tag("swap")].name = second
    refused: str
    try:
        _ = await save_documents(ops.lab.client, ops.target, draft)
    except VcoError as error:
        refused = failure_text(error) or type(error).__name__
    except DocumentError as error:
        refused = f"DocumentError {error.rule}"
    else:
        return None
    return refused


@pytest.mark.live_write
async def test_policy_rule_ids_and_a_swap_of_names_are_recorded_on_a_profile(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    target, site = await open_site(lab, "QOS", "profile")
    label = "ids and swap, QOS on a profile"
    async with restoring(site):
        ops = Ops(lab, target, "QOS", site)
        scene = await scenario_of(ops, "QOS")
        values = VALUES["QOS"]
        one, two, renamed = tag("a"), tag("b"), tag("a2")
        await ops.save(
            scene.doc(
                {
                    one: spec("QOS", 65041, scene.anchor, values[BASE]),
                    two: spec("QOS", 65042, one, values[BASE]),
                }
            )
        )
        first = await scene.stored(one)
        second = await scene.stored(two)
        check(
            first is not None and second is not None,
            f"{label}: the two rules are not stored",
        )
        id_one, id_two = str(rule_id(first)), str(rule_id(second))
        check(
            rule_id(first) is not None and id_one != id_two,
            f"{label}: the rules have no distinct IDs",
        )

        await ops.save(scene.doc({one: edit_body("QOS")}))
        kept_on_edit = rule_id(await scene.stored(one)) == id_one
        record(capsys, f"probe, {label}: id kept on content edit: {yes(kept_on_edit)}")

        await ops.save(scene.doc({renamed: {"_was": [one]}}))
        check(
            await scene.stored(renamed) is not None and await scene.stored(one) is None,
            f"{label}: the rename is not stored",
        )
        kept_on_rename = rule_id(await scene.stored(renamed)) == id_one
        record(capsys, f"probe, {label}: id kept on rename: {yes(kept_on_rename)}")

        refusal = await swap_in_one_update(ops, scene.segment, renamed, two)
        if refusal is not None:
            record(
                capsys, f"probe, {label}: swap of two names in one update accepted: no"
            )
            record(capsys, f"probe, {label}: the refusal: {refusal}")
            return
        swapped_one = await scene.stored(renamed)
        swapped_two = await scene.stored(two)
        check(
            swapped_one is not None and swapped_two is not None,
            f"{label}: the swap left a name unstored",
        )
        record(capsys, f"probe, {label}: swap of two names in one update accepted: yes")
        follows = rule_id(swapped_one) == id_two and rule_id(swapped_two) == id_one
        record(
            capsys,
            f"probe, {label}: ids stay with the rules through a swap: {yes(follows)}",
        )

        swap = scene.doc({id_one: {"name": renamed}, id_two: {"name": two}})
        run = run_of(lab.client)
        sent = run.sent
        refusal = await ops.attempt(swap)
        writes = run.sent - sent
        if refusal is not None:
            record(capsys, f"probe, {label}: swap by ID selectors refused: {refusal}")
            return
        back_one = await scene.stored(renamed)
        back_two = await scene.stored(two)
        check(
            back_one is not None and back_two is not None,
            f"{label}: the swap by IDs left a name unstored",
        )
        follows = rule_id(back_one) == id_one and rule_id(back_two) == id_two
        record(
            capsys,
            f"probe, {label}: swap by ID selectors written in {writes} write(s);"
            f" names follow the selectors: {yes(follows)}",
        )
        record(
            capsys,
            f"probe, {label}: second plan of the swap by IDs: {await ops.replay(swap)}",
        )
