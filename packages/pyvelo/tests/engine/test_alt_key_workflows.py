import itertools
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, cast

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.engine.diff import Remove, Set, diff
from pyvelo.engine.document import (
    Context,
    DocumentError,
    compose,
    conflicts,
    document,
    nest,
    read_document,
    target,
)
from pyvelo.engine.json import Json
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.records import ID_FREED_AND_TAKEN
from pyvelo.engine.schema import Object, schema_of
from pyvelo.engine.text import key_text

from .document_support import PROFILE_QOS, QOS, RULES, qos, rules_of
from .test_target_lists import body, rule

type Alt = str | int
type Pair = tuple[str, Alt]

DEVICE = schema_of(DeviceSettingsData)
EDGE_DEVICE = Scope("edge", "deviceSettings")


def uid(n: int) -> str:
    return str(uuid.UUID(int=n))


@dataclass(frozen=True)
class Kind:
    label: str
    root: Object
    scope: Scope
    keys: tuple[str, str, str]
    ids: tuple[Alt, Alt, Alt]
    fresh_key: str
    fresh_id: Alt
    spare_id: Alt
    prefix: Path
    item: Callable[[str, Alt], dict[str, Json]]
    alt_body: Callable[[Alt], Json]
    key_body: Callable[[str], Json]
    pair_of: Callable[[dict[str, Any]], Pair]
    wire: tuple[str, ...]

    def stored(self, items: list[Json]) -> Json:
        if not self.wire:
            return {"segments": items}
        leaf: Json = {self.wire[1]: items}
        return {
            "segments": [{"segment": {"segmentId": 0, "name": "g"}, self.wire[0]: leaf}]
        }

    def doc(self, statement: Json) -> Json:
        if not self.wire:
            return {"segments": statement}
        return {"segments": {"g": {self.wire[0]: {self.wire[1]: statement}}}}

    @property
    def start(self) -> Json:
        return self.stored(
            [self.item(key, alt) for key, alt in zip(self.keys, self.ids, strict=True)]
        )

    @property
    def k0(self) -> str:
        return self.keys[0]

    @property
    def k1(self) -> str:
        return self.keys[1]

    @property
    def k2(self) -> str:
        return self.keys[2]

    @property
    def i0(self) -> Alt:
        return self.ids[0]

    @property
    def i1(self) -> Alt:
        return self.ids[1]

    @property
    def i2(self) -> Alt:
        return self.ids[2]

    @property
    def ctx(self) -> Context:
        return Context(self.scope)

    def listed(self, value: Json) -> list[dict[str, Any]]:
        here = cast("dict[str, Any]", value)["segments"]
        if not self.wire:
            return cast("list[dict[str, Any]]", here)
        return cast("list[dict[str, Any]]", here[0][self.wire[0]][self.wire[1]])

    def pairs_of(self, value: Json) -> list[Pair]:
        return [self.pair_of(found) for found in self.listed(value)]

    def read(self, statement: Json) -> Json:
        return target(self.root, self.doc(statement), self.start, ctx=self.ctx)

    def pairs(self, statement: Json) -> list[Pair]:
        return self.pairs_of(self.read(statement))

    def refusal(self, statement: Json) -> tuple[str, Path]:
        with pytest.raises(DocumentError) as raised:
            _ = read_document(self.root, self.doc(statement), self.start, ctx=self.ctx)
        return raised.value.rule, raised.value.path

    def at(self, key: str) -> Path:
        return self.prefix.child(ItemStep(key))

    def made(self, wanted: list[Pair]) -> Json:
        return self.stored([self.item(key, alt) for key, alt in wanted])

    def written(self, wanted: list[Pair]) -> Json:
        edits = diff(self.root, self.start, self.made(wanted), self.scope)
        return document(self.root, edits, self.start, self.scope)

    def round_trip(self, wanted: list[Pair]) -> list[Pair]:
        found = target(self.root, self.written(wanted), self.start, ctx=self.ctx)
        return self.pairs_of(found)

    def selector(self, alt: Alt) -> str:
        return key_text(alt)


SEGMENTS = Kind(
    label="segments",
    root=QOS,
    scope=PROFILE_QOS,
    keys=("Global Segment", "Guest", "Corp"),
    ids=(0, 1, 2),
    fresh_key="Visitors",
    fresh_id=7,
    spare_id=8,
    prefix=Path((FieldStep("segments"),)),
    item=lambda key, alt: {"segment": {"segmentId": alt, "name": key}, "rules": []},
    alt_body=lambda alt: {"segment": {"segmentId": alt}},
    key_body=lambda key: {"segment": {"name": key}},
    pair_of=lambda found: (found["segment"]["name"], found["segment"]["segmentId"]),
    wire=(),
)

PROBES = Kind(
    label="probes",
    root=DEVICE,
    scope=EDGE_DEVICE,
    keys=("p1", "p2", "p3"),
    ids=(uid(1), uid(2), uid(3)),
    fresh_key="p9",
    fresh_id=uid(9),
    spare_id=uid(8),
    prefix=Path(
        (
            FieldStep("segments"),
            ItemStep("g"),
            FieldStep("routes"),
            FieldStep("icmpProbes"),
        )
    ),
    item=lambda key, alt: {
        "name": key,
        "logicalId": alt,
        "destinationIp": "1.1.1.1",
        "enabled": True,
        "frequencySeconds": 5,
        "threshold": 3,
        "probeType": "NONE",
        "nextHopIp": "",
        "sourceIp": "",
        "vlanId": -1,
    },
    alt_body=lambda alt: {"logicalId": alt},
    key_body=lambda key: {"name": key},
    pair_of=lambda found: (found["name"], found["logicalId"]),
    wire=("routes", "icmpProbes"),
)

NEIGHBORS = Kind(
    label="neighbors",
    root=DEVICE,
    scope=EDGE_DEVICE,
    keys=("10.0.0.1", "10.0.0.2", "10.0.0.3"),
    ids=(uid(1), uid(2), uid(3)),
    fresh_key="10.0.0.9",
    fresh_id=uid(9),
    spare_id=uid(8),
    prefix=Path(
        (FieldStep("segments"), ItemStep("g"), FieldStep("bgp"), FieldStep("neighbors"))
    ),
    item=lambda key, alt: {"neighborIp": key, "neighborAS": "65000", "id": alt},
    alt_body=lambda alt: {"id": alt},
    key_body=lambda key: {"neighborIp": key},
    pair_of=lambda found: (found["neighborIp"], found["id"]),
    wire=("bgp", "neighbors"),
)

KINDS = (SEGMENTS, PROBES, NEIGHBORS)
EACH = pytest.mark.parametrize("kind", list(KINDS), ids=lambda kind: kind.label)
MOVABLE = pytest.mark.parametrize(
    "kind", [PROBES, NEIGHBORS], ids=lambda kind: kind.label
)
BY_ID = pytest.mark.parametrize("kind", [SEGMENTS, PROBES], ids=lambda kind: kind.label)
MOVABLE_BY_ID = pytest.mark.parametrize("kind", [PROBES], ids=lambda kind: kind.label)
COMPOSED = pytest.mark.parametrize(
    "kind", [SEGMENTS, PROBES], ids=lambda kind: kind.label
)

DELETE: Json = {"_op": "delete"}


def sequential(kind: Kind, *statements: Json) -> list[Pair]:
    here = kind.start
    for statement in statements:
        here = target(kind.root, kind.doc(statement), here, ctx=kind.ctx)
    return kind.pairs_of(here)


@EACH
def test_a_list_value_restating_every_id_reordered_with_one_item_removed_is_read(
    kind: Kind,
) -> None:
    statement: Json = [kind.item(kind.k2, kind.i2), kind.item(kind.k0, kind.i0)]
    assert kind.pairs(statement) == [(kind.k2, kind.i2), (kind.k0, kind.i0)]


@MOVABLE
def test_a_list_value_names_the_new_key_under_the_same_id_as_a_rename(
    kind: Kind,
) -> None:
    statement: Json = [
        kind.item(kind.k0, kind.i0),
        kind.item(kind.fresh_key, kind.i1),
        kind.item(kind.k2, kind.i2),
    ]
    assert kind.pairs(statement) == [
        (kind.k0, kind.i0),
        (kind.fresh_key, kind.i1),
        (kind.k2, kind.i2),
    ]


@MOVABLE
def test_a_list_value_that_drops_an_item_and_gives_its_id_to_another_key_is_read(
    kind: Kind,
) -> None:
    statement: Json = [kind.item(kind.k0, kind.i0), kind.item(kind.k2, kind.i1)]
    assert kind.pairs(statement) == [(kind.k0, kind.i0), (kind.k2, kind.i1)]


@MOVABLE
def test_a_list_value_may_state_the_id_of_a_dropped_item_under_a_new_key(
    kind: Kind,
) -> None:
    statement: Json = [kind.item(kind.k0, kind.i0), kind.item(kind.fresh_key, kind.i1)]
    assert kind.pairs(statement) == [(kind.k0, kind.i0), (kind.fresh_key, kind.i1)]


@BY_ID
def test_a_map_renames_an_item_selected_by_its_id(kind: Kind) -> None:
    statement: Json = {kind.selector(kind.i1): kind.key_body(kind.fresh_key)}
    if kind is SEGMENTS:
        assert kind.refusal(statement) == ("record", kind.at(kind.k1))
        return
    assert kind.pairs(statement) == [
        (kind.k0, kind.i0),
        (kind.fresh_key, kind.i1),
        (kind.k2, kind.i2),
    ]


@MOVABLE
def test_a_list_value_that_swaps_two_ids_is_read(kind: Kind) -> None:
    statement: Json = [
        kind.item(kind.k0, kind.i1),
        kind.item(kind.k1, kind.i0),
        kind.item(kind.k2, kind.i2),
    ]
    assert kind.pairs(statement) == [
        (kind.k0, kind.i1),
        (kind.k1, kind.i0),
        (kind.k2, kind.i2),
    ]


@MOVABLE
def test_a_map_that_swaps_two_ids_is_read(kind: Kind) -> None:
    statement: Json = {kind.k0: kind.alt_body(kind.i1), kind.k1: kind.alt_body(kind.i0)}
    assert kind.pairs(statement) == [
        (kind.k0, kind.i1),
        (kind.k1, kind.i0),
        (kind.k2, kind.i2),
    ]


@MOVABLE
def test_a_map_that_rotates_three_ids_is_read(kind: Kind) -> None:
    statement: Json = {
        kind.k0: kind.alt_body(kind.i1),
        kind.k1: kind.alt_body(kind.i2),
        kind.k2: kind.alt_body(kind.i0),
    }
    assert kind.pairs(statement) == [
        (kind.k0, kind.i1),
        (kind.k1, kind.i2),
        (kind.k2, kind.i0),
    ]


@EACH
def test_a_map_may_add_an_item_stating_the_id_of_one_it_deletes(kind: Kind) -> None:
    statement: Json = {
        kind.k1: DELETE,
        kind.fresh_key: {"_op": "add", **kind.item(kind.fresh_key, kind.i1)},
    }
    assert kind.pairs(statement) == [
        (kind.k0, kind.i0),
        (kind.k2, kind.i2),
        (kind.fresh_key, kind.i1),
    ]


@BY_ID
def test_a_map_selecting_by_id_may_delete_and_add_the_same_id_under_a_new_key(
    kind: Kind,
) -> None:
    statement: Json = {
        kind.selector(kind.i1): DELETE,
        kind.fresh_key: {"_op": "add", **kind.item(kind.fresh_key, kind.i1)},
    }
    assert kind.pairs(statement) == [
        (kind.k0, kind.i0),
        (kind.k2, kind.i2),
        (kind.fresh_key, kind.i1),
    ]


@MOVABLE
def test_an_item_may_be_given_a_new_key_by_a_delete_and_a_rename_into_its_key(
    kind: Kind,
) -> None:
    statement: Json = {kind.k2: DELETE, kind.k1: kind.key_body(kind.k2)}
    assert kind.pairs(statement) == [(kind.k0, kind.i0), (kind.k2, kind.i1)]


@MOVABLE
def test_a_map_that_frees_an_id_in_one_edit_lets_another_edit_take_it(
    kind: Kind,
) -> None:
    statement: Json = {
        kind.k1: kind.alt_body(kind.spare_id),
        kind.k2: kind.alt_body(kind.i1),
    }
    assert kind.pairs(statement) == [
        (kind.k0, kind.i0),
        (kind.k1, kind.spare_id),
        (kind.k2, kind.i1),
    ]


def test_a_new_neighbor_without_an_id_is_given_one_no_other_holds() -> None:
    kind = NEIGHBORS
    statement: Json = {kind.fresh_key: {"_op": "add", "neighborAS": "65001"}}
    found = kind.pairs(statement)
    assert found[:3] == list(zip(kind.keys, kind.ids, strict=True))
    assert found[3][0] == kind.fresh_key
    assert found[3][1] not in kind.ids
    assert uuid.UUID(str(found[3][1]))


def test_a_list_value_of_neighbors_without_ids_keeps_the_stored_ids() -> None:
    kind = NEIGHBORS
    statement: Json = [
        {"neighborIp": kind.k2, "neighborAS": "65000"},
        {"neighborIp": kind.k0, "neighborAS": "65000"},
    ]
    assert kind.pairs(statement) == [(kind.k2, kind.i2), (kind.k0, kind.i0)]


def test_a_new_neighbor_in_a_list_value_without_an_id_is_given_a_fresh_one() -> None:
    kind = NEIGHBORS
    statement: Json = [
        *(kind.item(key, alt) for key, alt in zip(kind.keys, kind.ids, strict=True)),
        {"neighborIp": kind.fresh_key, "neighborAS": "65000"},
    ]
    found = kind.pairs(statement)
    assert found[:3] == list(zip(kind.keys, kind.ids, strict=True))
    assert found[3][1] not in kind.ids


@MOVABLE_BY_ID
def test_an_item_edited_to_the_id_of_an_item_the_document_deletes_is_refused(
    kind: Kind,
) -> None:
    statement: Json = {kind.k1: DELETE, kind.k2: kind.alt_body(kind.i1)}
    assert kind.refusal(statement) == ("exists", kind.at(kind.k2))


@MOVABLE_BY_ID
def test_an_item_edited_to_the_id_of_a_kept_item_is_refused(kind: Kind) -> None:
    assert kind.refusal({kind.k2: kind.alt_body(kind.i1)}) == (
        "exists",
        kind.at(kind.k2),
    )


@BY_ID
def test_an_add_stating_the_id_of_a_kept_item_is_refused(kind: Kind) -> None:
    statement: Json = {
        kind.fresh_key: {"_op": "add", **kind.item(kind.fresh_key, kind.i1)}
    }
    assert kind.refusal(statement) == ("exists", kind.at(kind.fresh_key))


@BY_ID
def test_two_adds_stating_one_id_are_refused(kind: Kind) -> None:
    other = kind.keys[0] + "8"
    statement: Json = {
        kind.fresh_key: {"_op": "add", **kind.item(kind.fresh_key, kind.fresh_id)},
        other: {"_op": "add", **kind.item(other, kind.fresh_id)},
    }
    assert kind.refusal(statement) == ("exists", kind.at(kind.fresh_key))


@EACH
def test_a_delete_and_an_add_of_one_key_and_id_are_refused(kind: Kind) -> None:
    statement: Json = {
        kind.k1: DELETE,
        "+": {"_op": "add", **kind.item(kind.k1, kind.i1)},
    }
    assert kind.refusal(statement) == ("duplicate", kind.at("+"))


@BY_ID
def test_a_list_value_stating_one_id_under_two_keys_is_refused(kind: Kind) -> None:
    statement: Json = [kind.item(kind.k0, kind.i0), kind.item(kind.fresh_key, kind.i0)]
    assert kind.refusal(statement) == ("duplicate", kind.at(kind.fresh_key))


@MOVABLE
def test_a_draft_that_removes_an_item_and_gives_its_id_to_another_is_read_back(
    kind: Kind,
) -> None:
    wanted: list[Pair] = [(kind.k0, kind.i0), (kind.k2, kind.i1)]
    assert kind.round_trip(wanted) == wanted


@MOVABLE
def test_a_draft_that_swaps_two_ids_and_reorders_is_read_back(kind: Kind) -> None:
    wanted: list[Pair] = [(kind.k2, kind.i1), (kind.k0, kind.i0), (kind.k1, kind.i2)]
    assert kind.round_trip(wanted) == wanted


@MOVABLE
def test_a_draft_that_recreates_a_deleted_item_under_its_id_is_read_back(
    kind: Kind,
) -> None:
    wanted: list[Pair] = [
        (kind.k0, kind.i0),
        (kind.k2, kind.i2),
        (kind.fresh_key, kind.i1),
    ]
    assert kind.round_trip(wanted) == wanted


@MOVABLE_BY_ID
def test_a_draft_that_renames_an_item_under_its_id_writes_the_new_key(
    kind: Kind,
) -> None:
    wanted: list[Pair] = [
        (kind.k0, kind.i0),
        (kind.fresh_key, kind.i1),
        (kind.k2, kind.i2),
    ]
    assert kind.written(wanted) == kind.doc(
        {key_text(kind.k1): kind.key_body(kind.fresh_key)}
    )
    assert kind.round_trip(wanted) == wanted


def test_a_hand_written_removal_with_an_id_change_is_written_and_read_back() -> None:
    kind = NEIGHBORS
    item = kind.item(kind.k1, kind.i1)
    edits = (
        Remove(kind.at(kind.k1), item),
        Set(kind.at(kind.k2).child(FieldStep("id")), kind.i2, kind.i1),
    )
    text = document(kind.root, edits, kind.start, kind.scope)
    found = target(kind.root, text, kind.start, ctx=kind.ctx)
    assert kind.pairs_of(found) == [(kind.k0, kind.i0), (kind.k2, kind.i1)]


def _every_draft(kind: Kind) -> list[list[Pair]]:
    keys = (*kind.keys, kind.fresh_key)
    ids = (*kind.ids, kind.fresh_id)
    return [
        list(zip(chosen_keys, chosen_ids, strict=True))
        for size in range(4)
        for chosen_keys in itertools.permutations(keys, size)
        for chosen_ids in itertools.permutations(ids, size)
    ]


def test_every_draft_over_three_items_and_four_ids_is_written_and_read_back() -> None:
    drafts = _every_draft(NEIGHBORS)
    assert len(drafts) == 737
    assert all(NEIGHBORS.round_trip(wanted) == wanted for wanted in drafts)


def _keeps_stored_segments(kind: Kind, wanted: list[Pair]) -> bool:
    stored = dict(zip(kind.keys, kind.ids, strict=True))
    held = {alt: key for key, alt in zip(kind.keys, kind.ids, strict=True)}
    return all(
        stored.get(key, alt) == alt and held.get(alt, key) == key for key, alt in wanted
    )


def _segment_outcome(wanted: list[Pair]) -> list[Pair] | str:
    try:
        return SEGMENTS.round_trip(wanted)
    except DocumentError as error:
        return f"{error.rule}: {error.data.get('kind')}"


def test_every_segment_draft_is_read_back_or_refused_for_a_fixed_value() -> None:
    refused = "not_expressible: a_changed_value_fixed_once_stored"
    outcomes = [(wanted, _segment_outcome(wanted)) for wanted in _every_draft(SEGMENTS)]
    kept = [wanted for wanted, found in outcomes if found == wanted]
    assert kept
    assert all(
        found == refused and not _keeps_stored_segments(SEGMENTS, wanted)
        for wanted, found in outcomes
        if found != wanted
    )


@pytest.mark.parametrize(
    "statement",
    [
        [
            SEGMENTS.item("Global Segment", 0),
            SEGMENTS.item("Visitors", 1),
            SEGMENTS.item("Corp", 2),
        ],
        [SEGMENTS.item("Global Segment", 0), SEGMENTS.item("Corp", 1)],
        [SEGMENTS.item("Global Segment", 1), SEGMENTS.item("Guest", 0)],
        {"Global Segment": {"segment": {"segmentId": 1}}},
        {"Guest": {"segment": {"segmentId": 8}}},
        {"Corp": DELETE, "Guest": {"segment": {"name": "Corp"}}},
        {"Guest": DELETE, "Corp": {"segment": {"segmentId": 1}}},
        {"Guest": {"segment": {"name": "Visitors"}}},
    ],
    ids=[
        "list rename",
        "list id given",
        "list swap",
        "map id taken",
        "map id changed",
        "rename into a deleted key",
        "id of a deleted item",
        "name selector rename",
    ],
)
def test_a_stored_segment_entry_never_takes_another_name_or_id(
    statement: Json,
) -> None:
    with pytest.raises(DocumentError) as raised:
        _ = read_document(
            SEGMENTS.root, SEGMENTS.doc(statement), SEGMENTS.start, ctx=SEGMENTS.ctx
        )
    assert raised.value.rule == "record"
    assert raised.value.data["record"] == "segment"
    assert raised.value.data["segment"] in SEGMENTS.keys


def test_a_segment_name_edit_is_not_expressible() -> None:
    wanted: list[Pair] = [("Global Segment", 0), ("Visitors", 1), ("Corp", 2)]
    with pytest.raises(DocumentError) as raised:
        _ = SEGMENTS.written(wanted)
    assert raised.value.rule == "not_expressible"
    assert raised.value.data == {"kind": "a_changed_value_fixed_once_stored"}


@COMPOSED
def test_a_deleted_item_then_the_id_added_by_a_later_document_composes(
    kind: Kind,
) -> None:
    p: Json = {kind.k1: DELETE}
    q: Json = {kind.fresh_key: {"_op": "add", **kind.item(kind.fresh_key, kind.i1)}}
    assert conflicts(kind.root, kind.doc(p), kind.doc(q)) == ()
    composed = compose(kind.root, kind.doc(p), kind.doc(q))
    found = target(kind.root, composed, kind.start, ctx=kind.ctx)
    assert kind.pairs_of(found) == sequential(kind, p, q)


@pytest.mark.parametrize("kind", [PROBES], ids=lambda kind: kind.label)
def test_an_id_changed_by_one_document_and_taken_by_the_next_composes(
    kind: Kind,
) -> None:
    p: Json = {kind.k1: kind.alt_body(kind.spare_id)}
    q: Json = {kind.k2: kind.alt_body(kind.i1)}
    assert conflicts(kind.root, kind.doc(p), kind.doc(q)) == ()
    composed = compose(kind.root, kind.doc(p), kind.doc(q))
    found = target(kind.root, composed, kind.start, ctx=kind.ctx)
    assert kind.pairs_of(found) == sequential(kind, p, q)


@pytest.mark.parametrize("kind", [PROBES], ids=lambda kind: kind.label)
def test_a_delete_then_a_hand_over_of_the_freed_id_is_refused_when_composed(
    kind: Kind,
) -> None:
    p: Json = {kind.k1: DELETE}
    q: Json = {kind.k2: kind.alt_body(kind.i1)}
    assert sequential(kind, p, q) == [(kind.k0, kind.i0), (kind.k2, kind.i1)]
    assert conflicts(kind.root, kind.doc(p), kind.doc(q)) == ()
    composed = compose(kind.root, kind.doc(p), kind.doc(q))
    with pytest.raises(DocumentError) as raised:
        _ = target(kind.root, composed, kind.start, ctx=kind.ctx)
    assert raised.value.rule == "exists"
    assert raised.value.path == kind.at(kind.k2)
    assert raised.value.data == {
        "kind": "an_id_freed_and_taken",
        "freed": kind.k1,
        "why": ID_FREED_AND_TAKEN,
    }


@pytest.mark.parametrize("kind", [PROBES], ids=lambda kind: kind.label)
@pytest.mark.parametrize("which", ["own", "unused"])
def test_a_delete_then_another_item_stating_an_id_not_freed_composes(
    kind: Kind, which: str
) -> None:
    p: Json = {kind.k1: DELETE}
    q: Json = {kind.k2: kind.alt_body(kind.i2 if which == "own" else kind.spare_id)}
    composed = compose(kind.root, kind.doc(p), kind.doc(q))
    found = target(kind.root, composed, kind.start, ctx=kind.ctx)
    assert kind.pairs_of(found) == sequential(kind, p, q)


def _rules() -> Json:
    return qos(
        rule("Web", ruleLogicalId="a"),
        rule("Mail", ruleLogicalId="b"),
        rule("Ftp", ruleLogicalId="c"),
    )


def _rule_ids(value: Json) -> list[tuple[Json, Json]]:
    return [
        (found["name"], found.get("ruleLogicalId"))
        for found in rules_of(value)
        if isinstance(found, dict)
    ]


def test_a_list_value_restating_rule_ids_reordered_with_one_removed_is_read() -> None:
    statement: Json = [rule("Ftp", ruleLogicalId="c"), rule("Web", ruleLogicalId="a")]
    found = target(QOS, nest(RULES, statement), _rules(), ctx=Context(PROFILE_QOS))
    assert _rule_ids(found) == [("Ftp", "c"), ("Web", "a")]


def test_a_rule_delete_then_another_rule_restating_its_own_id_composes() -> None:
    ctx = Context(PROFILE_QOS)
    p, q = nest(RULES, {"Web": DELETE}), nest(RULES, {"Mail": {"ruleLogicalId": "b"}})
    in_turn = target(QOS, q, target(QOS, p, _rules(), ctx=ctx), ctx=ctx)
    found = target(QOS, compose(QOS, p, q), _rules(), ctx=ctx)
    assert _rule_ids(found) == _rule_ids(in_turn) == [("Mail", "b"), ("Ftp", "c")]


def test_a_list_value_renames_a_rule_under_its_server_owned_id() -> None:
    statement: Json = [
        rule("Web2", ruleLogicalId="a"),
        rule("Mail", ruleLogicalId="b"),
        rule("Ftp", ruleLogicalId="c"),
    ]
    found = target(QOS, nest(RULES, statement), _rules(), ctx=Context(PROFILE_QOS))
    assert _rule_ids(found) == [("Web2", "a"), ("Mail", "b"), ("Ftp", "c")]


@pytest.mark.parametrize(
    "statement",
    [
        {"Web": DELETE, "New": {"_op": "add", **body(ruleLogicalId="a")}},
        {"Web": {"ruleLogicalId": "b"}, "Mail": {"ruleLogicalId": "a"}},
        {"Web": DELETE, "Mail": {"ruleLogicalId": "a"}},
    ],
    ids=["re-created", "swapped", "taken"],
)
def test_a_server_owned_id_is_never_stated_in_a_map(statement: Json) -> None:
    with pytest.raises(DocumentError) as raised:
        _ = read_document(
            QOS, nest(RULES, statement), _rules(), ctx=Context(PROFILE_QOS)
        )
    assert raised.value.rule == "server_owned"
    assert raised.value.path.steps[-1] == FieldStep("ruleLogicalId")
