import ast
import itertools
from dataclasses import replace
from typing import Any, cast

import pytest
from hypothesis import assume, event, given, reject
from pyvelo.engine import pairing
from pyvelo.engine.change import Change, three_way
from pyvelo.engine.diff import (
    Add,
    Clash,
    Edit,
    EditError,
    Move,
    Remove,
    Replace,
    Set,
    apply,
    apply_checked,
    diff,
)
from pyvelo.engine.document import (
    Context,
    DocumentError,
    nest,
    plan_edits,
    read_document,
    target,
)
from pyvelo.engine.json import ABSENT, Absent, Json, Value, copy_json, is_dict
from pyvelo.engine.owned import OwnedPlace
from pyvelo.engine.pairing import value_at
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import Object
from pyvelo.engine.stated import stated

from .document_support import FIREWALL, PROFILE_FW, PROFILE_QOS, QOS, RULES, qos
from .document_support import rules_of as qos_rules
from .laws import judged
from .strategies import PROPERTY_SETTINGS, ThreeWayCase, three_way_cases
from .test_names import LOOKUP
from .test_owners import engine_sources
from .test_target_lists import rule

CTX = Context(PROFILE_QOS)
FW_CTX = Context(PROFILE_FW)
GLOBAL: dict[str, Json] = {"segment": {"segmentId": 0, "name": "Global Segment"}}
OUTBOUND = Path(
    (FieldStep("segments"), ItemStep("Global Segment"), FieldStep("outbound"))
)


def _rules(document: Json) -> Json:
    return nest(RULES, document)


def _applied(document: Json, stored: Json, ctx: Context = CTX) -> Json:
    return target(QOS if ctx is CTX else FIREWALL, document, stored, ctx=ctx)


def _dscp(value: Json, name: str) -> Value:
    found = next(r for r in qos_rules(value) if is_dict(r) and r["name"] == name)
    assert is_dict(found)
    match = found["match"]
    assert is_dict(match)
    return match.get("dscp", ABSENT)


def _names(value: Json) -> list[Json]:
    return [r["name"] for r in qos_rules(value) if is_dict(r)]


def _rule_at(value: Json, name: str) -> dict[str, Any]:
    found = next(r for r in qos_rules(value) if is_dict(r) and r["name"] == name)
    assert is_dict(found)
    return found


def _changed(value: Json, name: str, **match: Json) -> Json:
    changed = copy_json(value)
    _rule_at(changed, name)["match"].update(match)
    return changed


def _qos(before: Json | None, after: Json, now: Json) -> Change:
    return three_way(QOS, before, after, now, ctx=CTX)


def _fw_rule(name: str, **extra: Json) -> dict[str, Json]:
    return {"name": name, "match": {}, "action": {"allow_or_deny": "allow"}, **extra}


def _allowed() -> dict[str, Json]:
    return {"action": {"allow_or_deny": "allow"}}


def _firewall(*rules: dict[str, Json]) -> Json:
    segment: dict[str, Json] = {**GLOBAL, "outbound": list(rules)}
    return {"segments": [segment]}


def _outbound(document: Json) -> dict[str, Json]:
    return {"segments": {"Global Segment": {"outbound": document}}}


def _fw_names(value: Any) -> list[Any]:
    [segment] = value["segments"]
    return [r["name"] for r in segment["outbound"]]


def test_drift_at_a_place_both_documents_state_alike_is_reported_and_kept() -> None:
    before = _rules({"Web": {"match": {"dscp": 10}}, "Mail": {"match": {"dscp": 10}}})
    after = _rules({"Web": {"match": {"dscp": 12}}, "Mail": {"match": {"dscp": 10}}})
    applied = _applied(before, qos(rule("Web"), rule("Mail")))
    now = _changed(applied, "Mail", dscp=20)
    change = _qos(before, after, now)
    sets = [cast("Set", e) for e in (*change.intent, *change.drift)]
    assert [(type(e), e.after) for e in sets[:1]] == [(Set, 12)]
    assert [(e.path.steps[-3], e.before, e.after) for e in sets[1:]] == [
        (ItemStep("Mail"), 10, 20)
    ]
    assert change.clashes == ()
    assert change.reverting == ()
    assert (_dscp(change.payload, "Web"), _dscp(change.payload, "Mail")) == (12, 20)
    assert change.two_way is False


def test_a_field_the_before_stated_and_the_after_leaves_out_takes_its_default() -> None:
    before = _rules({"Web": {"match": {"dscp": 10}}})
    now = _applied(before, qos(rule("Web")))
    change = _qos(before, _rules({"Web": {}}), now)
    assert _dscp(change.payload, "Web") == -1
    assert change.drift == ()


def test_a_field_with_no_default_the_after_leaves_out_has_its_key_removed() -> None:
    before = _rules({"Web": {"action": {"routePolicy": "auto"}}})
    now = _applied(before, qos(rule("Web")))
    assert _rule_at(now, "Web")["action"]["routePolicy"] == "auto"
    change = _qos(before, _rules({"Web": {}}), now)
    assert "routePolicy" not in _rule_at(change.payload, "Web")["action"]


def test_an_edge_inheritable_field_the_after_leaves_out_inherits() -> None:
    ctx = Context(Scope("edge", "firewall"))
    before: Json = {"syslog_forwarding": True}
    now = target(FIREWALL, before, _firewall(), ctx=ctx)
    change = three_way(FIREWALL, before, {}, now, ctx=ctx)
    inherited = target(FIREWALL, {"syslog_forwarding": None}, now, ctx=ctx)
    assert change.payload != now
    assert diff(FIREWALL, inherited, change.payload, ctx.scope) == ()


def test_an_item_the_before_stated_and_the_after_leaves_out_is_removed() -> None:
    before = _rules({"Web": {}, "Mail": {}})
    now = _applied(before, qos(rule("Web"), rule("Mail"), rule("Voice")))
    change = _qos(before, _rules({"Web": {}}), now)
    assert [type(e) for e in change.intent] == [Remove]
    assert _names(change.payload) == ["Web", "Voice"]


def test_the_same_rename_in_the_change_and_the_vco_is_no_clash() -> None:
    before = _outbound({"Web": _allowed()})
    after = _outbound({"Site": {"_was": ["Web"], **_allowed()}})
    now = target(FIREWALL, before, _firewall(_fw_rule("Web")), ctx=FW_CTX)
    renamed = target(FIREWALL, after, now, ctx=FW_CTX)
    change = three_way(FIREWALL, before, after, renamed, ctx=FW_CTX)
    assert change.clashes == ()
    assert _fw_names(change.payload) == ["Site"]
    assert diff(FIREWALL, renamed, change.payload, PROFILE_FW) == ()


def test_an_item_deleted_in_the_vco_that_both_documents_state_is_drift_only() -> None:
    before = _rules({"Web": {"match": {"dscp": 10}}, "Mail": {"match": {"dscp": 10}}})
    after = _rules({"Web": {"match": {"dscp": 10}}, "Mail": {"match": {"dscp": 10}}})
    applied = _applied(before, qos(rule("Web"), rule("Mail")))
    now = copy_json(applied)
    del qos_rules(now)[1]
    first = _qos(before, after, now)
    assert (first.intent, first.clashes) == ((), ())
    assert [(type(e), e.path.steps[-1]) for e in first.drift] == [
        (Remove, ItemStep("Mail"))
    ]
    assert first.payload == now
    second = _qos(after, after, first.payload)
    assert second.intent == ()
    assert second.drift == first.drift
    assert second.payload == now


def _placed() -> tuple[Json, Json]:
    before = _rules(
        {
            "Web": {"match": {"dscp": 10}},
            "Mail": {"_position": {"after": "Web"}},
            "Voice": {"_position": {"after": "Mail"}},
        }
    )
    stored = _applied(before, qos(rule("Web"), rule("Mail"), rule("Voice")))
    assert _names(stored) == ["Web", "Mail", "Voice"]
    reordered = copy_json(stored)
    rules = qos_rules(reordered)
    rules.insert(0, rules.pop(1))
    return before, reordered


def test_a_vco_reorder_keeps_a_value_edit_and_refuses_a_move() -> None:
    before, now = _placed()
    edited = _rules(
        {
            "Web": {"match": {"dscp": 12}},
            "Mail": {"_position": {"after": "Web"}},
            "Voice": {"_position": {"after": "Mail"}},
        }
    )
    change = _qos(before, edited, now)
    assert change.clashes == ()
    assert [type(e) for e in change.intent] == [Set]
    assert [type(e) for e in change.drift] == [Move]
    assert _names(change.payload) == ["Mail", "Web", "Voice"]
    assert _dscp(change.payload, "Web") == 12
    moved = _rules(
        {
            "Web": {"match": {"dscp": 10}},
            "Voice": {"_position": {"after": "Web"}},
            "Mail": {"_position": {"after": "Voice"}},
        }
    )
    refused = _qos(before, moved, now)
    assert refused.clashes
    assert all(c.path.steps[:-1] == RULES.steps for c in refused.clashes)
    assert refused.payload == now


def test_a_change_both_moved_is_refused_with_each_place() -> None:
    before = _rules({"Web": {"match": {"dscp": 10}}, "Mail": {"match": {"dscp": 10}}})
    after = _rules({"Web": {"match": {"dscp": 12}}, "Mail": {"match": {"dscp": 12}}})
    applied = _applied(before, qos(rule("Web"), rule("Mail")))
    now = _changed(_changed(applied, "Web", dscp=20), "Mail", dscp=30)
    change = _qos(before, after, now)
    dscp = (FieldStep("match"), FieldStep("dscp"))
    assert change.clashes == (
        Clash(Path((*RULES.steps, ItemStep("Web"), *dscp)), 10, 12, 20),
        Clash(Path((*RULES.steps, ItemStep("Mail"), *dscp)), 10, 12, 30),
    )
    assert change.payload == now
    assert change.reverting == ()


def test_a_list_value_the_change_edits_reverts_an_item_added_in_the_vco() -> None:
    before = _rules([rule("Web"), rule("Mail")])
    after = _rules([rule("Web", match={"dscp": 12}), rule("Mail")])
    now = _applied(before, qos(rule("Web"), rule("Mail")))
    qos_rules(now).append(rule("Voice"))
    change = _qos(before, after, now)
    assert change.clashes == ()
    assert [type(e) for e in change.drift] == [Add]
    assert [(type(e), e.path.steps[-1]) for e in change.reverting] == [
        (Remove, ItemStep("Voice"))
    ]
    assert _names(change.payload) == ["Web", "Mail"]
    assert _dscp(change.payload, "Web") == 12


def test_a_list_value_the_change_leaves_alone_keeps_an_item_added_in_the_vco() -> None:
    before = _outbound([_fw_rule("Web"), _fw_rule("Mail")])
    after = {**_outbound([_fw_rule("Web"), _fw_rule("Mail")]), "atp_enabled": True}
    now = target(FIREWALL, before, _firewall(), ctx=FW_CTX)
    cast("Any", now)["segments"][0]["outbound"].append(_fw_rule("Voice"))
    change = three_way(FIREWALL, before, after, now, ctx=FW_CTX)
    assert change.clashes == ()
    assert change.reverting == ()
    assert [type(e) for e in change.drift] == [Add]
    assert [e.path for e in change.intent] == [Path((FieldStep("atp_enabled"),))]
    assert _fw_names(change.payload) == ["Web", "Mail", "Voice"]


def test_one_gone_and_one_new_rule_is_a_likely_rename() -> None:
    before = _outbound({"Web": {}, "Mail": {}})
    after = _outbound({"Web": {}, "Post": _allowed()})
    now = target(
        FIREWALL, before, _firewall(_fw_rule("Web"), _fw_rule("Mail")), ctx=FW_CTX
    )
    change = three_way(FIREWALL, before, after, now, ctx=FW_CTX)
    likely = [n for n in change.notes if n.rule == "likely_rename"]
    assert [(n.path, n.names) for n in likely] == [
        (OUTBOUND.child(ItemStep("Mail")), ("Mail", "Post"))
    ]
    assert _fw_names(change.payload) == ["Web", "Post"]


def test_no_before_document_is_the_two_way_reading() -> None:
    now = qos(rule("Web"), rule("Mail"))
    after = _rules({"Web": {"match": {"dscp": 12}}})
    change = _qos(None, after, now)
    assert change.two_way is True
    assert change.drift == ()
    assert diff(QOS, now, change.payload, PROFILE_QOS) == change.intent
    assert diff(QOS, _applied(after, now), change.payload, PROFILE_QOS) == ()


def _imports(source: str) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
            found.update(f"{node.module}.{alias.name}" for alias in node.names)
        elif isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
    return found


def test_the_three_way_reading_is_imported_by_the_row_contract_alone() -> None:
    sources = engine_sources()
    importers = {
        module
        for module, source in sources.items()
        if "pyvelo.engine.change" in _imports(source)
    }
    assert importers == {"pyvelo.engine.contracts"}
    for module in ("pyvelo.engine.change", "pyvelo.engine.stated"):
        assert "pyvelo.engine.repairs" not in _imports(sources[module])


def _three_way(case: ThreeWayCase) -> Change:
    root, ctx, before, after, now, _ = case
    try:
        return three_way(root, before, after, now, ctx=_counted(ctx))
    except DocumentError as error:
        event(f"refused: {error.rule}")
        return reject()


def _counted(ctx: Context) -> Context:
    ids = itertools.count()
    return replace(ctx, new_id=lambda: f"00000000-0000-4000-9000-{next(ids):012d}")


def _idempotent(case: ThreeWayCase, document: Json, stored: Json) -> bool:
    root, ctx, *_ = case
    try:
        reading = read_document(root, document, stored, ctx=ctx)
    except DocumentError as error:
        event(f"refused: {error.rule}")
        return False
    return not any(n.rule == "not_idempotent" for n in reading.notes)


def _goal(case: ThreeWayCase) -> Json:
    root, ctx, before, after, now, _ = case
    held = stated(root, before, now, ctx.scope)
    places = tuple(OwnedPlace(p) for p in held.places | held.items)
    return read_document(root, after, now, owns=places, ctx=_counted(ctx)).value


def _exact(case: ThreeWayCase, change: Change) -> list[Path]:
    root, ctx, _, after, now, _ = case
    lists = stated(root, after, now, ctx.scope).lists
    return [
        at
        for at in lists
        if any(e.path.steps[: len(at.steps)] == at.steps for e in change.intent)
    ]


def _under(path: Path, above: Path) -> bool:
    return path.steps[: len(above.steps)] == above.steps


@PROPERTY_SETTINGS
@given(three_way_cases(LOOKUP))
def test_t1_with_no_drift_the_intent_is_the_two_way_reading_owning_the_before(
    case: ThreeWayCase,
) -> None:
    root, ctx, before, after, now, drifted = case
    assume(not drifted and _idempotent(case, before, now))
    change = _three_way(case)
    owned = stated(root, before, now, ctx.scope)
    places = tuple(OwnedPlace(p) for p in owned.places | owned.items)
    reading = read_document(root, after, now, owns=places, ctx=_counted(ctx))
    alone = _three_way((root, ctx, None, after, now, drifted))
    two_way = read_document(root, after, now, ctx=_counted(ctx))
    judged()
    assert change.intent == plan_edits(root, now, reading, ctx.scope)
    assert alone.intent == plan_edits(root, now, two_way, ctx.scope)
    assert alone.drift == ()


def _related(a: Path, b: Path) -> bool:
    return _under(a, b) or _under(b, a)


def _last_at(edits: tuple[Edit, ...], index: int) -> bool:
    path = edits[index].path
    for later in edits[index + 1 :]:
        if _related(later.path, path):
            return False
        item = Path(later.path.steps[:-1])
        if item.steps and isinstance(item.steps[-1], ItemStep) and _under(path, item):
            return False
    return True


def _adds_a_held_value(
    root: Object, now: Json, edits: tuple[Edit, ...], scope: Scope
) -> bool:
    for edit in edits:
        if isinstance(edit, Add):
            held = value_at(root, now, edit.path, scope=scope)
            if isinstance(held, list) and edit.item in held:
                event("an add of a value the list holds")
                return True
    return False


def _renamed(edit: Set | Replace) -> Set | Replace:
    steps, after = edit.path.steps, edit.after
    if len(steps) < 2 or not isinstance(steps[-2], ItemStep):
        return edit
    if not isinstance(after, str | int) or isinstance(after, bool):
        return edit
    return replace(edit, path=Path((*steps[:-2], ItemStep(after), steps[-1])))


def _holds(root: Object, result: Json, edit: Set | Replace, scope: Scope) -> bool:
    held = value_at(root, result, edit.path, scope=scope)
    if isinstance(held, Absent) and _renamed(edit) != edit:
        edit = _renamed(edit)
        held = value_at(root, result, edit.path, scope=scope)
    try:
        again = apply(root, [Set(edit.path, held, edit.after)], result, scope)
    except EditError:
        return isinstance(held, Absent) and isinstance(edit.after, Absent)
    return diff(root, result, again, scope) == ()


@PROPERTY_SETTINGS
@given(three_way_cases(LOOKUP))
def test_t3_a_checked_apply_changes_all_or_nothing(case: ThreeWayCase) -> None:
    root, ctx, _, _, now, _ = case
    change = _three_way(case)
    exact = _exact(case, change)
    scope = ctx.scope
    result, clashes = apply_checked(
        root, change.intent, now, scope, drift=change.drift, exact=exact
    )
    judged()
    if clashes:
        assert result is now
        return
    if not change.drift and not _adds_a_held_value(root, now, change.intent, scope):
        assert diff(root, apply(root, change.intent, now, scope), result, scope) == ()
    for index, edit in enumerate(change.intent):
        if isinstance(edit, Set | Replace) and _last_at(change.intent, index):
            assert _holds(root, result, edit, scope), edit


@PROPERTY_SETTINGS
@given(three_way_cases(LOOKUP))
def test_t4_outside_the_intent_and_exact_places_the_payload_is_as_stored(
    case: ThreeWayCase,
) -> None:
    root, ctx, _, _, now, _ = case
    change = _three_way(case)
    assume(not change.clashes)
    exact = _exact(case, change)
    goal = _goal(case)
    judged()
    for edit in diff(root, now, change.payload, ctx.scope):
        assert any(_under(edit.path, e.path) for e in change.intent) or any(
            _under(edit.path, at) for at in exact
        ), edit
    for edit in diff(root, change.payload, goal, ctx.scope):
        assert not any(_under(edit.path, at) for at in exact), edit


@PROPERTY_SETTINGS
@given(three_way_cases(LOOKUP))
def test_t5_the_after_document_as_the_before_has_no_intent(
    case: ThreeWayCase,
) -> None:
    root, ctx, _, after, now, _ = case
    assume(_idempotent(case, after, now))
    change = _three_way(case)
    assume(not change.clashes)
    try:
        again = three_way(root, after, after, change.payload, ctx=ctx)
    except DocumentError as error:
        event(f"refused: {error.rule}")
        reject()
    judged()
    assert again.intent == ()


def _calls(monkeypatch: pytest.MonkeyPatch, count: int) -> int:
    counted = [0]
    real = pairing.key_of

    def key_of(*args: Any) -> Any:
        counted[0] += 1
        return real(*args)

    monkeypatch.setattr(pairing, "key_of", key_of)
    stored = qos(*(rule(f"r{n}", match={"dscp": 1}) for n in range(count)))
    after = qos(*(rule(f"r{n}", match={"dscp": 2}) for n in range(count)))
    drifted = qos(*(rule(f"r{n}", match={"dscp": 1}) for n in range(count)))
    qos_rules(drifted).reverse()
    edits = diff(QOS, stored, after, PROFILE_QOS)
    drift = diff(QOS, stored, drifted, PROFILE_QOS)
    counted[0] = 0
    result, clashes = apply_checked(QOS, edits, drifted, PROFILE_QOS, drift=drift)
    assert clashes == ()
    assert all(_dscp(result, f"r{n}") == 2 for n in range(count))
    monkeypatch.undo()
    return counted[0]


def test_a_checked_apply_finds_each_item_once(monkeypatch: pytest.MonkeyPatch) -> None:
    small, large = _calls(monkeypatch, 2500), _calls(monkeypatch, 5000)
    assert small > 0
    assert large <= 2 * small + 10, (small, large)
