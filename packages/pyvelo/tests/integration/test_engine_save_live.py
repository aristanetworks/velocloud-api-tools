from __future__ import annotations

import uuid
from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast

import pytest
from live_support import (
    Lab,
    Site,
    check,
    failure_text,
    find_module,
    outcome,
    read_profile,
    read_stack,
    record,
    restoring,
    synthetic_name,
)
from pyvelo.client import ModuleWriteError, VcoError
from pyvelo.client.engine_save import (
    ModuleTarget,
    plan_module_document,
    save_module_document,
)
from pyvelo.client.enums.configuration import ConfigurationModuleName as Name
from pyvelo.client.models.configuration import QosData
from pyvelo.engine.document import named
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import schema_of
from pyvelo.engine.templates import TABLE, loaded

if TYPE_CHECKING:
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

    async def save(self, document: Document) -> None:
        message: str
        try:
            _ = await save_module_document(
                self.lab.client, self.target, self.module, cast("Json", document)
            )
        except ModuleWriteError as error:
            message = outcome(error)
        except DocumentError as error:
            message = f"DocumentError {error.rule}"
        else:
            return
        pytest.fail(message, pytrace=False)

    async def attempt(self, document: Document) -> str | None:
        refused: str
        try:
            _ = await save_module_document(
                self.lab.client, self.target, self.module, cast("Json", document)
            )
        except DocumentError as error:
            refused = f"DocumentError {error.rule}"
        except (ModuleWriteError, VcoError) as error:
            refused = failure_text(error) or type(error).__name__
        else:
            return None
        return refused

    async def replay(self, document: Document) -> str:
        try:
            planned = await plan_module_document(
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
        data = getattr(stored, "data")  # noqa: B009
        entry = next(s for s in data.segments if s.segment.name == segment)
        added = next(r for r in entry.outbound if r.name == source).model_copy(
            deep=True
        )
        added.name = name
        added.rule_logical_id = new_id
        entry.outbound.append(added)
        refused: str
        try:
            _ = await self.lab.client.update_module(
                stored, data, enterprise_id=self.lab.enterprise_id
            )
        except (ModuleWriteError, VcoError) as error:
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
        tags_of(action) == [None, None, None],
        f"{label}: direct did not store null outer tags",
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
