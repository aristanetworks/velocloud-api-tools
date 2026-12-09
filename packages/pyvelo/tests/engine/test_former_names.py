import itertools
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Final, cast

import pytest
from document_selectors import document_path, document_step
from hypothesis import event, given, reject
from hypothesis import strategies as st
from pyvelo.engine.diff import Set, apply, diff
from pyvelo.engine.document import (
    Context,
    DocumentError,
    Reading,
    compose,
    nest,
    plan_edits,
    read_document,
    target,
)
from pyvelo.engine.json import Json, copy_json, is_dict, is_list
from pyvelo.engine.pairing import alt_of, item_step, key_of
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import (
    Layer,
    Place,
    Scope,
    field_place,
    item_place,
    root_place,
    variant,
)
from pyvelo.engine.schema import MODULE_ROOTS, Keyed, List, Object, schema_of
from pyvelo.engine.text import key_text
from pyvelo.engine.writing import document as written_document

from .document_support import (
    EDGE_FW,
    FIREWALL,
    PROFILE_FW,
    PROFILE_QOS,
    QOS,
    RULES,
    qos,
    rules_of,
)
from .laws import judged
from .strategies import LAW_MODULES, PROPERTY_SETTINGS, documents, strip_secrets
from .test_alt_key_workflows import NEIGHBORS
from .test_names import LOOKUP
from .test_target_lists import rule

WEB_ID = "11111111-1111-4111-8111-111111111111"
MAIL_ID = "22222222-2222-4222-8222-222222222222"
NOBODY_ID = "99999999-9999-4999-8999-999999999999"
CTX = Context(PROFILE_QOS)
GLOBAL_ENTRY: Json = {"segment": {"segmentId": 0, "name": "Global Segment"}}


def _plan(document: Json, stored: Json) -> tuple[Set, ...]:
    reading = read_document(QOS, nest(RULES, document), stored, ctx=CTX)
    return cast("tuple[Set, ...]", plan_edits(QOS, stored, reading, PROFILE_QOS))


def _refusal(root: Object, document: Json, stored: Json, scope: Scope) -> str:
    with pytest.raises(DocumentError) as raised:
        _ = read_document(root, document, stored, ctx=Context(scope))
    return raised.value.rule


def _not_idempotent(document: Json, stored: Json, root: Object = QOS) -> bool:
    scope = PROFILE_QOS if root is QOS else PROFILE_FW
    reading = read_document(root, document, stored, ctx=Context(scope))
    return any(note.rule == "not_idempotent" for note in reading.notes)


def test_a_former_name_renames_the_stored_item() -> None:
    stored = qos(rule("Voice", ruleLogicalId=WEB_ID, priority="high"))
    found = target(QOS, nest(RULES, {"Voice-HD": {"_was": ["Voice"]}}), stored, ctx=CTX)
    wanted = qos(rule("Voice-HD", ruleLogicalId=WEB_ID, priority="high"))
    assert diff(QOS, wanted, found, PROFILE_QOS) == ()
    edits = _plan({"Voice-HD": {"_was": ["Voice"]}}, stored)
    assert [(e.before, e.after) for e in edits] == [("Voice", "Voice-HD")]
    assert not _not_idempotent(nest(RULES, {"Voice-HD": {"_was": ["Voice"]}}), stored)


def test_a_former_name_is_read_only_when_the_name_finds_nothing() -> None:
    stored = qos(rule("Voice-HD"))
    assert _plan({"Voice-HD": {"_was": ["Voice"]}}, stored) == ()


@pytest.mark.parametrize(
    ("statement", "idempotent"),
    [
        ({"Web2": {"_was": ["Web"]}, "Mail": {"_position": {"before": "Web2"}}}, True),
        ({"Web2": {"_was": ["Web"]}, "Mail": {"_position": {"before": "Web"}}}, True),
        ({"Web": {"name": "Web2"}, "Mail": {"_position": {"before": "Web2"}}}, False),
    ],
    ids=["new name", "former name", "body rename"],
)
def test_an_anchor_names_an_item_this_document_renames(
    statement: Json, *, idempotent: bool
) -> None:
    stored = qos(rule("Web"), rule("Mail"))
    document = nest(RULES, statement)
    first = target(QOS, document, stored, ctx=CTX)
    assert diff(QOS, qos(rule("Mail"), rule("Web2")), first, PROFILE_QOS) == ()
    if idempotent:
        again = read_document(QOS, document, first, ctx=CTX)
        assert plan_edits(QOS, first, again, PROFILE_QOS) == ()


def test_a_name_and_a_former_name_both_stored_is_refused() -> None:
    stored = qos(rule("Voice"), rule("Voice-HD"))
    document = nest(RULES, {"Voice-HD": {"_was": ["Voice"]}})
    with pytest.raises(DocumentError) as raised:
        _ = read_document(QOS, document, stored, ctx=CTX)
    assert raised.value.rule == "both_names"
    assert raised.value.data == {"name": "Voice-HD", "was": "Voice"}


def test_was_beside_a_statement_of_the_same_stored_item_is_a_duplicate() -> None:
    stored = qos(rule("Voice"))
    document = nest(
        RULES, {"Voice": {"priority": "low"}, "Voice-HD": {"_was": ["Voice"]}}
    )
    with pytest.raises(DocumentError) as raised:
        _ = read_document(QOS, document, stored, ctx=CTX)
    assert raised.value.rule == "duplicate"
    assert raised.value.data == {"names": ["Voice", "Voice-HD"]}


def test_was_on_a_key_of_substance_is_refused() -> None:
    document = NEIGHBORS.doc({"10.0.0.9": {"_was": ["10.0.0.1"]}})
    rule_ = _refusal(NEIGHBORS.root, document, NEIGHBORS.start, NEIGHBORS.scope)
    assert rule_ == "substance"


@pytest.mark.parametrize(
    "statement",
    [
        {"Voice": {"_op": "delete", "_was": ["Web"]}},
        {"Voice": {"_op": "add", "_was": ["Web"], "match": {}}},
        {"Voice": {"_was": "Web"}},
        {"Voice": {"_was": []}},
        {"Voice": {"_was": [1]}},
    ],
)
def test_was_is_a_list_of_names_and_never_beside_an_operation(statement: Json) -> None:
    assert _refusal(QOS, nest(RULES, statement), qos(rule("Web")), PROFILE_QOS) == (
        "directive"
    )


def test_a_lasting_id_selector_renames_and_is_idempotent() -> None:
    stored = qos(rule("Web", ruleLogicalId=WEB_ID), rule("Mail", ruleLogicalId=MAIL_ID))
    document = nest(RULES, {WEB_ID: {"name": "Web2"}})
    assert not _not_idempotent(document, stored)
    first = target(QOS, document, stored, ctx=CTX)
    wanted = qos(
        rule("Web2", ruleLogicalId=WEB_ID), rule("Mail", ruleLogicalId=MAIL_ID)
    )
    assert diff(QOS, wanted, first, PROFILE_QOS) == ()
    again = read_document(QOS, document, first, ctx=CTX)
    assert plan_edits(QOS, first, again, PROFILE_QOS) == ()


def test_a_body_stating_a_lasting_id_renames_the_item_its_name_does_not_find() -> None:
    stored = qos(rule("Web", ruleLogicalId=WEB_ID))
    edits = _plan({"Web2": {"ruleLogicalId": WEB_ID}}, stored)
    assert [(e.before, e.after) for e in edits] == [("Web", "Web2")]


def test_a_lasting_id_that_names_nothing_is_refused() -> None:
    stored = qos(rule("Web", ruleLogicalId=WEB_ID))
    document = nest(RULES, {NOBODY_ID: {"name": "Web2"}})
    assert _refusal(QOS, document, stored, PROFILE_QOS) == "no_item"


def test_a_selector_in_id_form_that_names_nothing_is_refused() -> None:
    stored = qos(rule("Web", ruleLogicalId=WEB_ID), rule("Mail", ruleLogicalId=MAIL_ID))
    document = nest(RULES, {NOBODY_ID: {"priority": "low"}})
    assert _refusal(QOS, document, stored, PROFILE_QOS) == "no_item"


def _two_segments() -> Json:
    return {
        "segments": [
            {"segment": {"segmentId": 0, "name": "Global Segment"}, "rules": []},
            {"segment": {"segmentId": 1, "name": "Guest"}, "rules": []},
        ]
    }


@pytest.mark.parametrize(
    "segments",
    [
        {"Renamed": {"_was": ["Guest"]}},
        {"1": {"segment": {"name": "Renamed"}}},
        {"Renamed": {"segment": {"segmentId": 1}}},
    ],
    ids=["former name", "id selector", "stated id"],
)
def test_a_segment_entry_is_never_renamed(segments: Json) -> None:
    with pytest.raises(DocumentError) as raised:
        _ = read_document(QOS, {"segments": segments}, _two_segments(), ctx=CTX)
    assert raised.value.rule == "record"
    assert raised.value.data["record"] == "segment"


def test_a_segment_entry_renamed_by_its_id_names_the_segment() -> None:
    document: Json = {"segments": {"1": {"segment": {"name": "Renamed"}}}}
    with pytest.raises(DocumentError) as raised:
        _ = read_document(QOS, document, _two_segments(), ctx=CTX)
    assert raised.value.data == {"record": "segment", "segment": "Guest"}


def test_a_segment_entry_selected_by_its_id_is_still_edited() -> None:
    document: Json = {"segments": {"1": {"rules": {"Web": {"match": {}}}}}}
    found = cast(
        "dict[str, list[dict[str, Json]]]",
        target(QOS, document, _two_segments(), ctx=CTX),
    )
    assert found["segments"][1]["segment"] == {"segmentId": 1, "name": "Guest"}


@pytest.mark.parametrize(
    "segments",
    [
        {
            "Global Segment": {"_op": "delete"},
            "Other": {"_op": "add", "segment": {"segmentId": 0, "name": "Other"}},
        },
        {"Guest": {"segment": {"segmentId": 7, "name": "Guest"}}},
        [GLOBAL_ENTRY, {"segment": {"segmentId": 7, "name": "Guest"}}],
    ],
    ids=["an old id under a new name", "a pair of no record", "a list value"],
)
def test_a_segment_entry_must_name_a_loaded_segment_record(segments: Json) -> None:
    stored: Json = {"segments": [GLOBAL_ENTRY]}
    ctx = Context(PROFILE_FW, names=LOOKUP)
    with pytest.raises(DocumentError) as raised:
        _ = read_document(FIREWALL, {"segments": segments}, stored, ctx=ctx)
    assert raised.value.rule == "record"
    assert raised.value.data["record"] == "segment"
    plain = Context(PROFILE_FW)
    assert read_document(FIREWALL, {"segments": segments}, stored, ctx=plain)


@pytest.mark.parametrize(
    "guest", [{"segment": {"segmentId": 3, "name": "Guest"}}, {}], ids=["pair", "name"]
)
def test_a_segment_entry_that_names_its_record_is_added(guest: Json) -> None:
    stored: Json = {"segments": [GLOBAL_ENTRY]}
    ctx = Context(PROFILE_FW, names=LOOKUP)
    found = target(FIREWALL, {"segments": {"Guest": guest}}, stored, ctx=ctx)
    added = cast("dict[str, list[dict[str, dict[str, Json]]]]", found)["segments"][1]
    assert (added["segment"]["name"], added["segment"]["segmentId"]) == ("Guest", 3)


def _segment_named_zero() -> Json:
    return {
        "segments": [
            {
                "segment": {"segmentId": 0, "name": "Global Segment"},
                "rules": [rule("A")],
            },
            {"segment": {"segmentId": 3, "name": "0"}, "rules": [rule("B")]},
        ]
    }


def test_a_segment_selector_that_is_one_segments_name_and_anothers_id_is_refused() -> (
    None
):
    stored = _segment_named_zero()
    document: Json = {"segments": {"0": {"rules": {"B": {"priority": "low"}}}}}
    with pytest.raises(DocumentError) as raised:
        _ = read_document(QOS, document, stored, ctx=CTX)
    assert raised.value.rule == "name_is_another_id"
    assert raised.value.data == {"by_name": [1], "by_id": [0]}


def test_a_segment_named_like_another_segments_id_is_edited_through_its_own_id() -> (
    None
):
    stored = _segment_named_zero()
    document: Json = {"segments": {"3": {"rules": {"B": {"priority": "low"}}}}}
    reading = read_document(QOS, document, stored, ctx=CTX)
    edits = plan_edits(QOS, stored, reading, PROFILE_QOS)
    rules = Path((FieldStep("segments"), ItemStep("0"), FieldStep("rules")))
    b = rules.child(ItemStep("B")).steps
    assert edits
    assert all(e.path.steps[: len(b)] == b for e in edits)


def test_the_writer_names_a_segment_called_like_another_segment_id() -> None:
    stored = _segment_named_zero()
    wanted = copy_json(stored)
    cast("dict[str, list[dict[str, Json]]]", wanted)["segments"][1]["rules"] = []
    edits = diff(QOS, stored, wanted, PROFILE_QOS)
    written = written_document(QOS, edits, stored, PROFILE_QOS)
    found = target(QOS, written, stored, ctx=CTX)
    assert diff(QOS, wanted, found, PROFILE_QOS) == ()


@pytest.mark.parametrize(
    "later",
    [{"_op": "delete"}, {"_op": "replace", "match": {}, "action": {}}],
    ids=["delete", "replace"],
)
def test_a_later_level_over_an_earlier_former_name_is_refused(later: Json) -> None:
    p = nest(RULES, {"Voice-HD": {"_was": ["Voice"]}})
    q = nest(RULES, {"Voice-HD": later})
    with pytest.raises(DocumentError) as raised:
        _ = compose(QOS, p, q)
    assert raised.value.rule == "compose"
    assert raised.value.path == RULES.child(ItemStep("Voice-HD"))
    assert raised.value.data["first"] == 'segments["Global Segment"].rules[Voice-HD]'


def test_a_former_name_composed_beside_its_stored_name_is_a_duplicate() -> None:
    p = nest(RULES, {"Voice": {"priority": "low"}})
    q = nest(RULES, {"Voice-HD": {"_was": ["Voice"]}})
    composed = compose(QOS, p, q)
    assert _refusal(QOS, composed, qos(rule("Voice")), PROFILE_QOS) == "duplicate"


def test_a_firewall_id_selector_is_still_not_idempotent() -> None:
    fw_rule: Json = {
        "name": "Web",
        "match": {},
        "action": {"allow_or_deny": "allow"},
        "ruleLogicalId": WEB_ID,
    }
    stored: Json = {
        "segments": [
            {
                "segment": {"segmentId": 0, "name": "Global Segment"},
                "outbound": [fw_rule],
            }
        ]
    }
    document: Json = {
        "segments": {"Global Segment": {"outbound": {WEB_ID: {"name": "Web2"}}}}
    }
    assert _not_idempotent(document, stored, FIREWALL)


def test_composed_former_names_are_the_union_earlier_first() -> None:
    p = nest(RULES, {"C": {"_was": ["A"]}})
    q = nest(RULES, {"C": {"_was": ["B", "A"]}})
    assert compose(QOS, p, q) == nest(RULES, {"C": {"_was": ["A", "B"]}})


def _rule_list(place: Place) -> bool:
    node = place.node
    return (
        isinstance(node, List)
        and isinstance(node.identity, Keyed)
        and node.identity.key == ("name",)
        and node.identity.alt == "rule_logical_id"
    )


def _rule_lists(
    place: Place, value: Json, scope: Scope
) -> Iterator[tuple[Place, list[Json]]]:
    if isinstance(place.node, List):
        if not is_list(value):
            return
        if _rule_list(place):
            yield place, value
            return
        for index, item in enumerate(value):
            step = item_step(place, value, index, scope)
            yield from _rule_lists(item_place(place, step), item, scope)
        return
    chosen = variant(place, value)
    if chosen is None or not isinstance(chosen.node, Object) or not is_dict(value):
        return
    for named in chosen.node.fields:
        if named.wire in value:
            yield from _rule_lists(field_place(chosen, named), value[named.wire], scope)


@dataclass(frozen=True)
class RuleCase:
    root: Object
    ctx: Context
    s: Json
    which: int
    index: int
    fresh: str

    @property
    def scope(self) -> Scope:
        return self.ctx.scope

    def found(self, value: Json) -> tuple[Place, list[Json]]:
        lists = list(_rule_lists(root_place(self.root), value, self.scope))
        return lists[self.which]

    @property
    def place(self) -> Place:
        return self.found(self.s)[0]

    @property
    def stored(self) -> dict[str, Json]:
        return cast("dict[str, Json]", self.found(self.s)[1][self.index])

    @property
    def old(self) -> str:
        return cast("str", self.stored["name"])

    def edited(self, change: Callable[[list[Json]], None]) -> Json:
        value = copy_json(self.s)
        change(self.found(value)[1])
        return value

    def renamed(self) -> Json:
        def change(items: list[Json]) -> None:
            cast("dict[str, Json]", items[self.index])["name"] = self.fresh

        return self.edited(change)

    def removed(self) -> Json:
        def change(items: list[Json]) -> None:
            del items[self.index]

        return self.edited(change)

    def document(self, statement: Json) -> Json:
        return nest(
            document_path(self.root, self.s, self.place.path, self.scope), statement
        )

    def read(self, document: Json, held: Json) -> Reading:
        return read_document(self.root, document, held, ctx=self.ctx)


_LAYERS: tuple[Layer, ...] = ("edge", "profile")


def _holds_rule_list(place: Place, seen: frozenset[type]) -> bool:
    node = place.node
    if _rule_list(place):
        return True
    if isinstance(node, List):
        return _holds_rule_list(item_place(place, AtStep(0)), seen)
    if not isinstance(node, Object) or node.cls in seen:
        return False
    inner = seen | {node.cls}
    return any(
        _holds_rule_list(field_place(place, named), inner) for named in node.fields
    )


_RULE_MODULES: Final = tuple(
    m
    for m in LAW_MODULES
    if _holds_rule_list(root_place(schema_of(MODULE_ROOTS[m])), frozenset())
)


def _named_rules(
    root: Object, s: Json, lists: list[tuple[Place, list[Json]]], scope: Scope
) -> list[tuple[int, int]]:
    return [
        (which, index)
        for which, (place, items) in enumerate(lists)
        if all(
            isinstance(step, ItemStep | FieldStep)
            for step in document_path(root, s, place.path, scope).steps
        )
        for index in range(len(items))
        if isinstance(document_step(place, items, index, scope), ItemStep)
        and isinstance(cast("dict[str, Json]", items[index]).get("name"), str)
    ]


@st.composite
def rule_cases(draw: st.DrawFn) -> RuleCase:
    module = draw(st.sampled_from(_RULE_MODULES))
    layer = draw(st.sampled_from(_LAYERS))
    root, scope = schema_of(MODULE_ROOTS[module]), Scope(layer, module)
    for _ in range(10):
        s = strip_secrets(root, draw(documents(root, layer)))
        lists = list(_rule_lists(root_place(root), s, scope))
        usable = _named_rules(root, s, lists, scope)
        if usable:
            break
    else:
        event("no named rule")
        return reject()
    which, index = draw(st.sampled_from(usable))
    place, items = lists[which]
    taken = {
        key_text(found)
        for item in items
        for found in (key_of(place, item, scope), alt_of(place, item, scope))
        if found is not None
    }
    fresh = draw(_FRESH.filter(lambda text: text not in taken))
    return RuleCase(root, Context(scope, names=LOOKUP), s, which, index, fresh)


_FRESH = st.text("abcdefgh", min_size=1, max_size=6).map(lambda t: f"renamed {t}")


def _ways(case: RuleCase) -> list[Json]:
    ways = [case.document({case.fresh: {"_was": [case.old]}})]
    alt = alt_of(case.place, case.stored, case.scope)
    identity = cast("Keyed", cast("List", case.place.node).identity)
    if identity.lasting and isinstance(alt, str) and alt and alt != case.old:
        ways.append(case.document({alt: {"name": case.fresh}}))
    return ways


@PROPERTY_SETTINGS
@given(rule_cases())
def test_r1_a_rename_keeps_the_item(case: RuleCase) -> None:
    for document in _ways(case):
        try:
            reading = case.read(document, case.s)
        except DocumentError as error:
            event(f"refused: {error.rule}")
            continue
        assert not any(n.rule == "not_idempotent" for n in reading.notes)
        judged()
        assert diff(case.root, case.renamed(), reading.value, case.scope) == ()


def _others(case: RuleCase) -> list[str]:
    items = case.found(case.s)[1]
    steps = (
        document_step(case.place, items, index, case.scope)
        for index in range(len(items))
        if index != case.index
    )
    return [key_text(step.key) for step in steps if isinstance(step, ItemStep)]


@PROPERTY_SETTINGS
@given(rule_cases())
def test_r2_a_former_name_is_idempotent_from_each_state(case: RuleCase) -> None:
    body = {k: v for k, v in case.stored.items() if k not in {"name", "ruleLogicalId"}}
    statement: dict[str, Json] = {case.fresh: {"_was": [case.old], **body}}
    documents = [case.document(statement)]
    others = _others(case)
    if others:
        anchored: dict[str, Json] = {
            **statement,
            others[0]: {"_position": {"after": case.fresh}},
        }
        documents.append(case.document(anchored))
    for document, state in itertools.product(
        documents, (case.s, case.renamed(), case.removed())
    ):
        try:
            first = case.read(document, state)
        except DocumentError as error:
            if error.rule == "anchor":
                pytest.fail(f"anchor refused from {state}")
            event(f"refused: {error.rule}")
            continue
        assert not any(n.rule == "not_idempotent" for n in first.notes)
        judged()
        t = apply(
            case.root,
            plan_edits(case.root, state, first, case.scope),
            state,
            case.scope,
        )
        again = case.read(document, t)
        assert plan_edits(case.root, t, again, case.scope) == ()


def test_r2_anchors_only_on_a_rule_its_name_selects() -> None:
    action: Json = {"type": "port_forwarding"}
    s: Json = {
        "inboundV6": [
            {"name": "a", "match": {}, "action": action, "ruleLogicalId": "1"},
            {"name": "1", "match": {}, "action": action},
            {"name": "b", "match": {}, "action": action},
        ]
    }
    case = RuleCase(FIREWALL, Context(EDGE_FW, names=LOOKUP), s, 0, 0, "renamed a")
    assert _others(case) == ["b"]


def test_a_former_name_onto_a_stored_name_the_document_removes_renames() -> None:
    stored = qos(rule("Web", ruleLogicalId=WEB_ID), rule("Mail", ruleLogicalId=MAIL_ID))
    document = nest(RULES, {MAIL_ID: {"_op": "delete"}, "Mail": {"_was": ["Web"]}})
    found = target(QOS, document, stored, ctx=CTX)
    wanted = qos(rule("Mail", ruleLogicalId=WEB_ID))
    assert diff(QOS, wanted, found, PROFILE_QOS) == ()


def test_a_former_name_onto_a_stored_name_a_complete_document_leaves_out_renames() -> (
    None
):
    stored = qos(rule("Web", ruleLogicalId=WEB_ID), rule("Mail", ruleLogicalId=MAIL_ID))
    document: Json = {
        "_form": "complete",
        **cast("dict[str, Json]", nest(RULES, {"Mail": {"_was": ["Web"]}})),
    }
    found = cast(
        "list[dict[str, Json]]", rules_of(target(QOS, document, stored, ctx=CTX))
    )
    assert [(r["name"], r["ruleLogicalId"]) for r in found] == [("Mail", WEB_ID)]
