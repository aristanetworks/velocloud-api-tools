import json
import random
from collections import Counter
from collections.abc import Iterator, Sequence
from typing import Any, cast

import pytest
from hypothesis import find, given, reject, settings
from hypothesis import strategies as st
from pyvelo.client.models.configuration import (
    DeviceSettingsData,
    FirewallData,
    QosData,
)
from pyvelo.client.models.configuration.device_settings.families import FAMILIES
from pyvelo.core.layers import Profile
from pyvelo.engine.diff import diff
from pyvelo.engine.document import Context, document, target
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    copy_json,
    is_dict,
    is_list,
    same_json,
)
from pyvelo.engine.normalize import new_item_id_field
from pyvelo.engine.paths import AtStep, FieldStep, Path
from pyvelo.engine.places import Layer, Scope, root_place
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    WRITTEN_ROOTS,
    Keyed,
    List,
    Map,
    Node,
    Object,
    Scalar,
    Tuple,
    Union,
    schema_of,
)

from . import strategies
from .conform import find_at
from .document_support import EDGE_FW, EDGE_QOS, FIREWALL, profile_for, qos
from .ds_typical import (
    allowed_addressing,
    ds_typical,
    typical_document,
    ui_shaped,
)
from .generate import generate, text
from .mutate import MUTATIONS, disable_lag, drop_optional, edit, fixed_lists
from .strategies import (
    LAW_MODULES,
    PROPERTY_SETTINGS,
    _item_operation,  # pyright: ignore[reportPrivateUsage]
    _paired_profile,  # pyright: ignore[reportPrivateUsage]
    _sites,  # pyright: ignore[reportPrivateUsage]
    completed,
    conforms,
    documents,
    documents_and_edits,
    drawn,
    edited,
    expected_refusal,
    opaque_json,
    paired_profiles,
    patches,
    reachable,
    values,
)
from .test_target_lists import rule
from .test_templates import outbound_of

ROOT_SCHEMAS = [schema_of(cls) for cls in WRITTEN_ROOTS.values()]
LAW_SCHEMAS = [schema_of(MODULE_ROOTS[module]) for module in LAW_MODULES]
DEVICE = schema_of(DeviceSettingsData)
QOS = schema_of(QosData)
QOS_DOC = generate(QOS, random.Random(3), extras=True)


def depth_of(value: Json) -> int:
    if is_list(value):
        return 1 + max(map(depth_of, value), default=0)
    if is_dict(value):
        return 1 + max(map(depth_of, value.values()), default=0)
    return 0


@PROPERTY_SETTINGS
@given(
    st.sampled_from(LAW_SCHEMAS).flatmap(lambda r: st.tuples(st.just(r), documents(r)))
)
def test_documents_have_their_root_shape(case: tuple[Object, Json]) -> None:
    root, doc = case
    assert conforms(root, doc)


@PROPERTY_SETTINGS
@given(
    st.sampled_from(LAW_SCHEMAS).flatmap(
        lambda r: st.tuples(st.just(r), documents_and_edits(r))
    )
)
def test_an_edited_document_keeps_its_shape_and_differs(
    case: tuple[Object, tuple[Json, Json]],
) -> None:
    root, (doc, changed) = case
    assert conforms(root, changed)
    assert not same_json(doc, changed)


def test_keyed_items_have_distinct_keys() -> None:
    rules = cast(
        "List",
        cast("Object", cast("List", schema_of(QosData).field("segments").node).item)
        .field("rules")
        .node,
    )

    @PROPERTY_SETTINGS
    @given(values(rules))
    def check(items: Json) -> None:
        names = [
            cast("dict[str, Json]", i).get("name") for i in cast("list[Json]", items)
        ]
        present = [n for n in names if n is not None]
        assert len(present) == len(set(map(json.dumps, present)))

    check()


def pick_variant(union: Union, value: Json) -> Node | None:
    if union.tag is not None:
        index = union.tag.read(value) if is_dict(value) else None
        return None if index is None else union.variants[index]
    shaped = Object | Map if is_dict(value) else List | Tuple if is_list(value) else ()
    return next((v for v in union.variants if isinstance(v, shaped)), None)


def children(node: Node, value: Json) -> Iterator[tuple[Node, Json]]:
    if isinstance(node, Union):
        variant = pick_variant(node, value)
        if variant is not None:
            yield variant, value
    elif isinstance(node, Object) and is_dict(value):
        yield from ((f.node, value[f.wire]) for f in node.fields if f.wire in value)
    elif isinstance(node, List) and is_list(value):
        yield from ((node.item, item) for item in value)
    elif isinstance(node, Map) and is_dict(value):
        yield from ((node.value, item) for item in value.values())
    elif isinstance(node, Tuple) and is_list(value):
        yield from zip(node.items, value, strict=False)


def keyed_lists(node: Node, value: Json) -> Iterator[tuple[List, list[Json]]]:
    if isinstance(node, List) and isinstance(node.identity, Keyed) and is_list(value):
        yield node, value
    for child, item in children(node, value):
        yield from keyed_lists(child, item)


def read_attrs(node: Node, item: Json, dotted: str) -> Value:
    current: Value = item
    for attr in dotted.split("."):
        target = pick_variant(node, current) if isinstance(node, Union) else node
        if not (isinstance(target, Object) and is_dict(current)):
            return ABSENT
        f = next((f for f in target.fields if f.attr == attr), None)
        if f is None or f.wire not in current:
            return ABSENT
        node, current = f.node, current[f.wire]
    return current


def canon(value: Value, *, fold: bool) -> str:
    if isinstance(value, Absent):
        return "absent"
    if isinstance(value, str) and fold:
        value = value.lower()
    if isinstance(value, int | float) and not isinstance(value, bool):
        value = float(value)
    return json.dumps(value)


def assert_distinct_keys(root: Object, doc: Json) -> int:
    several = 0
    for node, items in keyed_lists(root, doc):
        identity = cast("Keyed", node.identity)
        fold = identity.fold_case
        keys: list[tuple[str, ...]] = []
        alts: list[str] = []
        for item in items:
            parts = [read_attrs(node.item, item, path) for path in identity.key]
            assert not any(
                isinstance(p, Absent) and path not in identity.optional
                for p, path in zip(parts, identity.key, strict=True)
            )
            keys.append(tuple(canon(p, fold=fold) for p in parts))
            alt = read_attrs(node.item, item, identity.alt) if identity.alt else ABSENT
            if not isinstance(alt, Absent):
                alts.append(canon(alt, fold=False))
        assert len(keys) == len(set(keys))
        assert len(alts) == len(set(alts))
        several += len(items) > 1
    return several


@PROPERTY_SETTINGS
@given(
    st.sampled_from(LAW_SCHEMAS).flatmap(
        lambda r: st.tuples(st.just(r), documents_and_edits(r))
    )
)
def test_every_keyed_list_has_distinct_keys_and_alt_keys(
    case: tuple[Object, tuple[Json, Json]],
) -> None:
    root, (doc, changed) = case
    _ = assert_distinct_keys(root, doc)
    _ = assert_distinct_keys(root, changed)


def test_chained_edits_keep_keys_distinct_and_lists_hold_several_items() -> None:
    several = 0
    for seed in range(150):
        rng = random.Random(seed)
        for root in ROOT_SCHEMAS:
            doc = generate(root, rng, extras=True)
            several += assert_distinct_keys(root, doc)
            for _ in range(3):
                doc = edit(root, doc, rng)
                several += assert_distinct_keys(root, doc)
    assert several > 1000


def test_no_stored_rule_is_drawn_with_an_empty_rule_id() -> None:
    held = 0
    for seed in range(300):
        rng = random.Random(seed)
        for cls in (FirewallData, QosData):
            root = schema_of(cls)
            doc = generate(root, rng, extras=True)
            for _ in range(3):
                held += doc_holds_rule_id(doc)
                assert '"ruleLogicalId": ""' not in json.dumps(doc)
                doc = edit(root, doc, rng)
    assert held > 100


def doc_holds_rule_id(doc: Json) -> int:
    return json.dumps(doc).count('"ruleLogicalId"')


def list_at(root: Object, *path: str) -> List:
    node = root
    for attr in path[:-1]:
        node = cast("Object", node.field(attr).node)
    return cast("List", node.field(path[-1]).node)


SEGMENT = cast("Object", list_at(DEVICE, "segments").item)
TAGGED_LISTS = [
    list_at(DEVICE, "lan", "interfaces"),
    list_at(DEVICE, "routed_interfaces"),
    list_at(SEGMENT, "routes", "nsd"),
]


@PROPERTY_SETTINGS
@given(
    st.sampled_from(TAGGED_LISTS).flatmap(
        lambda node: st.tuples(st.just(node), values(node))
    )
)
def test_a_value_of_a_callable_tagged_union_is_read_as_its_variant(
    case: tuple[List, Json],
) -> None:
    node, items = case
    union = cast("Union", node.item)
    assert union.tag is not None
    for item in cast("list[Json]", items):
        index = union.tag.read(item)
        assert index is not None
        assert conforms(union.variants[index], item)


def test_every_variant_of_a_callable_tagged_union_is_generated() -> None:
    for node in TAGGED_LISTS:
        union = cast("Union", node.item)
        assert union.tag is not None
        seen: set[int | None] = set()
        for seed in range(200):
            items = generate(node, random.Random(seed))
            seen.update(union.tag.read(item) for item in cast("list[Json]", items))
        assert seen == set(range(len(union.variants)))


def test_documents_carry_extra_keys() -> None:
    _ = find(
        documents(QOS),
        lambda doc: "extra_1" in cast("dict[str, Json]", doc),
        settings=PROPERTY_SETTINGS,
    )


@PROPERTY_SETTINGS
@given(opaque_json())
def test_opaque_json_is_json_of_depth_at_most_three(value: Json) -> None:
    assert depth_of(value) <= 3
    assert same_json(json.loads(json.dumps(value)), value)


def test_edits_run_outside_hypothesis() -> None:
    for seed in range(40):
        rng = random.Random(seed)
        root = ROOT_SCHEMAS[seed % len(ROOT_SCHEMAS)]
        doc = generate(root, rng, extras=True)
        before = copy_json(doc)
        changed = edit(root, doc, rng)
        assert same_json(doc, before)
        assert conforms(root, changed)
        assert not same_json(doc, changed)


def test_an_edit_leaves_the_edited_document_alone() -> None:
    rng = random.Random(7)
    doc = generate(QOS, rng, extras=True)
    before = copy_json(doc)
    for _ in range(20):
        _ = edit(QOS, doc, rng)
    assert same_json(doc, before)


def test_an_edit_of_a_document_the_generator_never_makes() -> None:
    odd: Json = {
        "segments": [
            {"segment": {"name": 5, "segmentId": None}, "rules": "not a list"},
            7,
            None,
            {"rules": [{"name": "a"}, {"name": "a"}, 3, None]},
        ],
        "unknown": [1, {"x": None}],
    }
    for seed in range(40):
        rng = random.Random(seed)
        changed = edit(QOS, odd, rng)
        assert not same_json(odd, changed)


@PROPERTY_SETTINGS
@given(documents_and_edits(QOS, max_depth=1))
def test_an_edit_always_differs_even_for_a_small_document(
    case: tuple[Json, Json],
) -> None:
    doc, changed = case
    assert not same_json(doc, changed)


@PROPERTY_SETTINGS
@given(st.just(QOS_DOC).flatmap(lambda doc: edited(QOS, doc)))
def test_edited_edits_a_given_document(changed: Json) -> None:
    assert conforms(QOS, changed)
    assert not same_json(QOS_DOC, changed)


def test_generated_device_settings_have_keyed_lists_of_several_items() -> None:
    def segments(seed: int) -> int:
        doc = cast("dict[str, Json]", drawn(DEVICE, random.Random(seed)))
        return len(cast("list[Json]", doc.get("segments", [])))

    assert any(segments(seed) >= 2 for seed in range(100))


def test_a_failing_document_shrinks_to_a_small_one() -> None:
    def has_segment(doc: Json) -> bool:
        return bool(cast("dict[str, Json]", doc).get("segments"))

    found = find(documents(DEVICE), has_segment, settings=PROPERTY_SETTINGS)
    assert len(json.dumps(found)) < 1000


def test_every_kind_of_edit_applies_to_some_document() -> None:
    applied: set[str] = set()
    for root in (DEVICE, QOS):
        for seed in range(100):
            rng = random.Random(seed)
            doc = generate(root, rng, extras=True)
            applied.update(
                mutation.__name__
                for mutation in MUTATIONS
                if mutation(root, doc, rng) is not ABSENT
            )
    assert applied == {mutation.__name__ for mutation in MUTATIONS}


def repeated_item_ids(node: Node, value: Json) -> int:
    found = 0
    if isinstance(node, List) and is_list(value):
        ids: list[str] = []
        for item in value:
            variant = (
                pick_variant(node.item, item)
                if isinstance(node.item, Union)
                else node.item
            )
            id_field = (
                new_item_id_field(variant) if isinstance(variant, Object) else None
            )
            if id_field is not None and is_dict(item) and id_field.wire in item:
                ids.append(json.dumps(item[id_field.wire]))
        found += len(ids) - len(set(ids))
    return found + sum(
        repeated_item_ids(child, item) for child, item in children(node, value)
    )


def repeated_plain_values(node: Node, value: Json) -> int:
    found = 0
    if isinstance(node, List) and isinstance(node.item, Scalar) and is_list(value):
        found += sum(
            any(same_json(item, other) for other in value[:i])
            for i, item in enumerate(value)
        )
    return found + sum(
        repeated_plain_values(child, item) for child, item in children(node, value)
    )


_ALLOW: Json = {"services": {"ssh": {"allowSelectedIp": ["", "a"]}}}


@settings(PROPERTY_SETTINGS, max_examples=200)
@given(st.randoms(use_true_random=False))
def test_plain_value_lists_of_the_law_modules_hold_no_repeats(
    rng: random.Random,
) -> None:
    for root in LAW_SCHEMAS:
        doc = generate(root, rng, extras=True)
        assert repeated_plain_values(root, doc) == 0
        assert repeated_plain_values(root, edit(root, doc, rng)) == 0
    assert repeated_plain_values(FIREWALL, edit(FIREWALL, _ALLOW, rng)) == 0


@pytest.mark.parametrize(("family", "dropped"), [("IPv4", "sipV6"), ("IPv6", "sip")])
def test_a_completed_rule_moved_to_one_family_holds_no_address_of_the_other(
    family: str, dropped: str
) -> None:
    s = qos(rule("a", match={"sip": "10.0.0.1", "sipV6": "fd00::1"}))
    t = copy_json(s)
    cast("Any", t)["segments"][0]["rules"][0]["match"]["ipVersion"] = family
    match = cast("Any", completed(QOS, t, EDGE_QOS, s))["segments"][0]["rules"][0][
        "match"
    ]
    assert dropped not in match
    assert match["ipVersion"] == family


V6_FULL_MASK = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"


def _firewall(match: dict[str, Json]) -> Json:
    item: Json = {"name": "a", "match": match, "action": {"allow_or_deny": "allow"}}
    return {
        "segments": [
            {"segment": {"segmentId": 0, "name": "Global Segment"}, "outbound": [item]}
        ]
    }


def _match_of(value: Json) -> dict[str, Json]:
    (item,) = outbound_of(value)
    return cast("dict[str, Json]", cast("Any", item)["match"])


@pytest.mark.parametrize(
    ("held", "changed", "key", "expected"),
    [
        (
            {"ipVersion": "IPv4", "dsm": ""},
            {"ipVersion": "IPv6", "dsm": ""},
            "dsm",
            V6_FULL_MASK,
        ),
        (
            {"ipVersion": "IPv4", "dsm": "any"},
            {"ipVersion": "IPv6", "dsm": "any"},
            "dsm",
            V6_FULL_MASK,
        ),
        ({"ipVersion": "IPv6", "dipV6": ""}, {"dipV6": ""}, "dipV6", ABSENT),
        (
            {"ipVersion": "IPv6", "dipV6": "fd00::1"},
            {"dipV6": "fd00::1"},
            "dipV6",
            ABSENT,
        ),
    ],
)
def test_a_completed_family_change_resets_what_the_edit_left_as_held(
    held: dict[str, Json], changed: dict[str, Json], key: str, expected: Value
) -> None:
    s = _firewall(held)
    t = completed(FIREWALL, _firewall(changed), EDGE_FW, s)
    assert _match_of(t).get(key, ABSENT) == expected
    doc = document(FIREWALL, diff(FIREWALL, s, t, EDGE_FW), s, EDGE_FW)
    read = target(FIREWALL, doc, s, ctx=Context(EDGE_FW))
    assert diff(FIREWALL, t, read, EDGE_FW) == ()


def test_completing_a_hand_back_of_one_group_member_hands_back_every_member() -> None:
    s: Json = {"ntp": {}, "ntpServer": {}}
    t: Json = {"ntpServer": {}}
    done = cast(
        "dict[str, Json]", completed(DEVICE, t, Scope("edge", "deviceSettings"), s)
    )
    assert "ntp" not in done
    assert "ntpServer" not in done


def test_a_completed_family_change_keeps_a_mask_the_edit_states() -> None:
    s = _firewall({"ipVersion": "IPv4", "dsm": "any"})
    changed: dict[str, Json] = {"ipVersion": "IPv6", "dsm": "ffff:ffff:ffff:ffff::"}
    t = completed(FIREWALL, _firewall(changed), EDGE_FW, s)
    assert _match_of(t)["dsm"] == "ffff:ffff:ffff:ffff::"


def test_reaching_an_edit_again_never_repeats_an_item_id() -> None:
    repeated = 0
    for seed in range(200):
        rng = random.Random(seed)
        for module, cls in WRITTEN_ROOTS.items():
            root, scope = schema_of(cls), Scope("profile", module)
            here = generate(root, rng, extras=True)
            for _ in range(3):
                here = reachable(root, here, edit(root, here, rng), scope)
                repeated += repeated_item_ids(root, here)
    assert repeated == 0


class _FirstChoice:
    def choice[T](self, seq: Sequence[T], /) -> T:
        return seq[0]

    def randrange(self, start: int, stop: int | None = None, /) -> int:
        del stop
        return start

    def random(self) -> float:
        return 0.0


def test_a_named_text_is_drawn_from_the_non_empty_words_at_once() -> None:
    assert text(_FirstChoice(), named=True) == "a"
    assert not text(_FirstChoice())


_AUTO_AT = Path(
    (
        FieldStep("segments"),
        AtStep(0),
        FieldStep("rules"),
        AtStep(0),
        FieldStep("action"),
        FieldStep("edge2CloudRouteAction"),
        FieldStep("routeCfg"),
        FieldStep("backhaulEdgesAutoSelection"),
    )
)


def _auto_rules(*names: str) -> Json:
    config: Json = {"backhaulEdgesAutoSelection": True}
    rules: list[Json] = [
        {"name": name, "action": {"edge2CloudRouteAction": {"routeCfg": config}}}
        for name in names
    ]
    return {"segments": [{"rules": rules}]}


def test_a_deprecated_form_a_rule_newly_states_is_outside_the_domain() -> None:
    error = DocumentError(_AUTO_AT, "deprecated")
    assert expected_refusal(QOS, error, _auto_rules(), _auto_rules("A"), Scope())


def test_a_deprecated_refusal_of_a_rule_stored_with_the_form_is_not_expected() -> None:
    error = DocumentError(_AUTO_AT, "deprecated")
    s, t = _auto_rules("B", "A"), _auto_rules("A", "B")
    assert not expected_refusal(QOS, error, s, t, Scope())


def _areas(value: Json) -> Iterator[Json]:
    if is_list(value):
        for item in value:
            yield from _areas(item)
    elif is_dict(value):
        for key, item in value.items():
            if key == "ospf" and is_dict(item) and is_list(item.get("area")):
                yield item["area"]
            yield from _areas(item)


def test_generated_and_edited_ospf_areas_hold_at_most_one_id() -> None:
    drawn = 0
    for seed in range(300):
        rng = random.Random(seed)
        doc = generate(DEVICE, rng, extras=True)
        for _ in range(4):
            areas = list(_areas(doc))
            assert all(len(cast("list[Json]", area)) <= 1 for area in areas)
            drawn += sum(1 for area in areas if area)
            doc = edit(DEVICE, doc, rng)
    assert drawn > 50


def _routed_lists(value: Json) -> list[tuple[list[dict[str, Any]], bool]]:
    if not is_dict(value):
        return []
    models: Any = value.get("models")
    held = [
        (value.get("routedInterfaces"), True),
        *(
            (b.get("routedInterfaces"), False)
            for b in (models if is_dict(models) else {}).values()
            if is_dict(b)
        ),
    ]
    return [
        ([r for r in rows if is_dict(r)], top) for rows, top in held if is_list(rows)
    ]


def _type_of(row: dict[str, Any]) -> object:
    held = row.get("addressing")
    return held.get("type", "DHCP") if is_dict(held) else "DHCP"


def _kind(name: object) -> str:
    return str(name).rstrip("0123456789")


def _members(rows: list[dict[str, Any]]) -> list[object]:
    return [
        m.get("name")
        for r in rows
        if _kind(r.get("name")) == "LAG"
        for m in r.get("slaveInterfaces") or []
        if is_dict(m)
    ]


def _ui_shapes_held(value: Json, seed: int) -> int:
    checked = 0
    for rows, top in _routed_lists(value):
        by_name = {r.get("name"): r for r in rows}
        for row in rows:
            name = str(row.get("name"))
            checked += 1
            assert _type_of(row) in allowed_addressing(name), seed
            for sub in row.get("subinterfaces") or []:
                assert _type_of(sub) in allowed_addressing(
                    name, sub.get("subinterfaceType")
                ), seed
            if _kind(name) == "LAG" and row.get("disabled") is True:
                assert not row.get("slaveInterfaces"), seed
        named = _members(rows)
        assert len(named) == len(set(named)), seed
        for member in named:
            row = by_name.get(member)
            assert row is not None, seed
            assert _kind(member) in ("GE", "SFP"), seed
            assert row.get("disabled") is not True, seed
            assert row.get("slave") is True, seed
            assert not top or row.get("override") is True, seed
            assert _type_of(row) == "DHCP", seed
            assert not row.get("subinterfaces"), seed
            checked += 1
        for row in rows:
            assert row.get("slave") is not True or row.get("name") in named, seed
    lan: Any = value.get("lan") if is_dict(value) else None
    wired: Any = (lan.get("interfaces") if is_dict(lan) else None) or []
    for row in wired:
        assert row.get("override") is True, seed
    return checked


def _shaped_draw(source: str, rng: random.Random) -> Json:
    if source == "typical":
        return ds_typical(rng, "edge", rng.choice(sorted(FAMILIES)), 2)
    return ui_shaped(DEVICE, generate(DEVICE, rng, extras=True), "edge")


@pytest.mark.parametrize("source", ["raw", "typical"])
def test_generated_and_edited_interfaces_keep_ui_shapes(source: str) -> None:
    checked = 0
    for seed in range(300):
        rng = random.Random(seed)
        doc = _shaped_draw(source, rng)
        for _ in range(4):
            checked += _ui_shapes_held(doc, seed)
            doc = edit(DEVICE, doc, rng)
        checked += _ui_shapes_held(doc, seed)
    assert checked > 1000


def _lag_members(value: Json) -> dict[tuple[int, object], tuple[bool, set[object]]]:
    return {
        (n, r.get("name")): (r.get("disabled") is True, set(_members([r])))
        for n, (rows, _) in enumerate(_routed_lists(value))
        for r in rows
        if _kind(r.get("name")) == "LAG"
    }


def _membership_changes(before: Json, after: Json) -> set[str]:
    found: set[str] = set()
    now = _lag_members(after)
    for key, (disabled, members) in _lag_members(before).items():
        if not members or disabled:
            continue
        if key not in now:
            found.add("deleted")
            continue
        off, held = now[key]
        if off:
            found.add("disabled")
        elif members - held:
            found.add("dropped")
    for key, (_, held) in now.items():
        if held - _lag_members(before).get(key, (False, set[object]()))[1]:
            found.add("added")
    return found


def test_edits_add_drop_disable_and_delete_lag_members() -> None:
    changes: Counter[str] = Counter()
    for seed in range(300):
        rng = random.Random(seed)
        doc = _shaped_draw("typical", rng)
        for _ in range(4):
            after = edit(DEVICE, doc, rng)
            changes.update(_membership_changes(doc, after))
            _ = _ui_shapes_held(after, seed)
            doc = after
    assert set(changes) == {"added", "dropped", "disabled", "deleted"}, changes


def test_disabling_a_populated_lag_empties_it_and_frees_its_members() -> None:
    disabled = 0
    for seed in range(300):
        rng = random.Random(seed)
        doc: Json = _shaped_draw("typical", rng)
        for _ in range(4):
            before = _lag_members(doc)
            after = disable_lag(DEVICE, doc, rng)
            if isinstance(after, Absent):
                break
            members = {m for (_, held) in before.values() for m in held}
            _ = _ui_shapes_held(after, seed)
            changed = _lag_members(after)
            assert any(
                before[k][1] and changed[k][0] and not changed[k][1]
                for k in before
                if k in changed
            ), seed
            freed = members - {m for _, held in changed.values() for m in held}
            rows = {r.get("name"): r for rows, _ in _routed_lists(after) for r in rows}
            for name in freed:
                assert rows[name].get("slave") is not True, seed
            disabled += 1
            doc = after
    assert disabled > 20


def _nulls_at(value: Json, key: str) -> Iterator[bool]:
    if is_dict(value):
        for k, v in value.items():
            if k == key:
                yield v is None
            yield from _nulls_at(v, key)
    elif is_list(value):
        for v in value:
            yield from _nulls_at(v, key)


def test_generated_never_null_fields_are_never_null() -> None:
    seen = {"rule": 0, "network": 0, "cidr": 0, "ipsec": 0}
    for seed in range(300):
        rng = random.Random(seed)
        fw = generate(FIREWALL, rng)
        dev = generate(DEVICE, rng)
        for _ in range(3):
            services = fw.get("services") if is_dict(fw) else None
            for service in services.values() if is_dict(services) else []:
                if is_dict(service) and "ruleLogicalId" in service:
                    seen["rule"] += 1
                    assert service["ruleLogicalId"] is not None, seed
            lan = dev.get("lan") if is_dict(dev) else None
            nets = lan.get("networks") if is_dict(lan) else None
            for net in nets if is_list(nets) else []:
                if is_dict(net) and "description" in net:
                    seen["network"] += 1
                    assert net["description"] is not None, seed
            mgmt = lan.get("management") if is_dict(lan) else None
            if is_dict(mgmt) and "cidrIp" in mgmt:
                seen["cidr"] += 1
                assert mgmt["cidrIp"] is not None, seed
            held = list(_nulls_at(dev, "ipsecDetail"))
            assert not any(held), seed
            seen["ipsec"] += len(held)
            fw = edit(FIREWALL, fw, rng)
            dev = edit(DEVICE, dev, rng)
    assert min(seen["rule"], seen["network"], seen["cidr"]) > 50, seen
    assert seen["ipsec"] > 0, seen


_DNS_SLOTS = ("primaryProvider", "backupProvider", "privateProviders")


@pytest.mark.parametrize("layer", ["edge", "profile"])
def test_drawn_dns_providers_are_the_ui_stubs(layer: Layer) -> None:
    checked = 0
    for seed in range(200):
        value = drawn(DEVICE, random.Random(seed), layer=layer)
        held = value.get("segments") if is_dict(value) else None
        for entry in held if is_list(held) else []:
            dns = entry.get("dns") if is_dict(entry) else None
            if not is_dict(dns):
                continue
            for slot in _DNS_SLOTS:
                assert dns.get(slot) == {"ref": f"deviceSettings:dns:{slot}"}, seed
            checked += 1
    assert checked > 50


def _sfp1(**fields: Json) -> Json:
    interface: dict[str, Json] = {"name": "SFP1", "segmentId": 1, "l2": {}, **fields}
    return {"models": {"edge710": {"routedInterfaces": [interface]}}}


def test_a_reachable_edit_rebuilding_an_item_keeps_a_dead_field_unchanged() -> None:
    root, scope = schema_of(DeviceSettingsData), Scope("profile", "deviceSettings")
    s = _sfp1(
        multicast={"pimHelloTimerSeconds": 18},
        sfpType="dsl",
        dslSettings={"mode": "vdsl2", "properties": {"profile": "17a"}},
    )
    drawn = _sfp1(
        sfpType="gpon",
        gponSettings={"subscriberLocationId": "x", "subscriberLocationMode": "HEX"},
    )
    t = reachable(root, s, drawn, scope)
    doc = document(root, diff(root, s, t, scope), s, scope)
    _ = target(root, doc, s, ctx=Context(scope))


@pytest.mark.parametrize(
    ("stored", "kept"),
    [
        ({}, {}),
        ({"routedInterfaces": [{"name": "GE3", "segmentId": 0}]}, {}),
        ({"routedInterfaces": []}, {"routedInterfaces": []}),
    ],
)
def test_a_reachable_edit_emptying_an_edge_routed_list_leaves_the_key_absent(
    stored: Json, kept: Json
) -> None:
    root, scope = schema_of(DeviceSettingsData), Scope("edge", "deviceSettings")
    assert reachable(root, stored, {"routedInterfaces": []}, scope) == kept


def _vlan_lan(networks: list[str], **vlans: list[int]) -> Json:
    interfaces: list[Json] = [
        {"name": name, "portMode": "access", "vlanIds": list(ids), "disabled": False}
        for name, ids in vlans.items()
    ]
    network: Json = {"name": "Corp", "vlanId": 1, "interfaces": list(networks)}
    return {"lan": {"interfaces": interfaces, "networks": [network]}}


def test_a_reachable_edit_lists_a_vlans_ports_as_the_ports_name_it() -> None:
    root, scope = schema_of(DeviceSettingsData), Scope("edge", "deviceSettings")
    s = _vlan_lan(["GE1", "GE2"], GE1=[1], GE2=[1], GE3=[])
    drawn = _vlan_lan(["GE1", "GE2", "GE3"], GE1=[1], GE2=[], GE3=[])
    t = reachable(root, s, drawn, scope)
    assert cast("Any", t)["lan"]["networks"][0]["interfaces"] == ["GE1"]
    doc = document(root, diff(root, s, t, scope), s, scope)
    _ = target(root, doc, s, ctx=Context(scope))


def test_a_reachable_edit_drops_a_removed_port_from_a_vlans_ports() -> None:
    root, scope = schema_of(DeviceSettingsData), Scope("edge", "deviceSettings")
    s = _vlan_lan(["GE1", "GE2"], GE1=[1], GE2=[1])
    drawn = _vlan_lan(["GE1", "GE2"], GE1=[1], GE9=[1])
    t = reachable(root, s, drawn, scope)
    assert cast("Any", t)["lan"]["networks"][0]["interfaces"] == ["GE1", "GE9"]


def _route_cfg(config: Json) -> Json:
    action: Json = {"edge2CloudRouteAction": {"routeCfg": config}}
    return {"segments": [{"rules": [{"name": "A", "action": action}]}]}


def test_a_reachable_edit_leaves_a_field_declared_deprecated_as_stored() -> None:
    s = _route_cfg({})
    drawn = _route_cfg({"backhaulEdgesAutoSelection": True})
    assert reachable(QOS, s, drawn, EDGE_QOS) == s


def _segment_ids(value: Json) -> set[object]:
    held = value.get("segments") if is_dict(value) else None
    return {
        cast("object", segment.get("segmentId"))
        for entry in (held if is_list(held) else [])
        if is_dict(entry) and is_dict(segment := entry.get("segment"))
    }


def _routed_names(value: Json) -> set[object]:
    held = value.get("routedInterfaces") if is_dict(value) else None
    return {
        cast("object", r.get("name"))
        for r in (held if is_list(held) else [])
        if is_dict(r)
    }


def test_an_edge_drawn_from_a_profile_holds_its_segments_and_interfaces() -> None:
    checked = 0
    for seed in range(200):
        rng = random.Random(seed)
        family = rng.choice(sorted(FAMILIES))
        profile = ds_typical(rng, "profile", family, rng.randrange(0, 3), ui_share=0.5)
        edge = typical_document(DEVICE, rng, "edge", 0.5, profile)
        if edge is None:
            continue
        assert is_dict(profile)
        assert _segment_ids(edge) <= _segment_ids(profile), seed
        models: Any = profile["models"]
        blocks = [b for key, b in models.items() if key in FAMILIES]
        assert any(_routed_names(edge) <= _routed_names(b) for b in blocks), seed
        checked += 1
    assert checked > 100


def test_an_edge_drawn_from_a_raw_profile_does_not_raise() -> None:
    for seed in range(100):
        rng = random.Random(seed)
        profile = ui_shaped(DEVICE, generate(DEVICE, rng, extras=True), "profile")
        _ = typical_document(DEVICE, rng, "edge", 0.5, profile)
        _ = drawn(DEVICE, rng, layer="edge", profile=profile)


@settings(max_examples=300, deadline=None)
@given(data=st.data())
def test_every_edge_drawn_from_a_paired_profile_holds_its_segments(
    data: st.DataObject,
) -> None:
    profile = data.draw(paired_profiles(DEVICE))
    edge = data.draw(documents(DEVICE, "edge", profile=profile))
    assert _segment_ids(edge) <= _segment_ids(profile)


def test_drawn_edge_ntp_copies_are_a_pair() -> None:
    seen = {"pair": 0, "none": 0}
    for seed in range(300):
        rng = random.Random(seed)
        profile = _paired_profile(DEVICE, rng) if seed % 2 else ABSENT
        edge = drawn(DEVICE, rng, layer="edge", profile=profile)
        for _ in range(5):
            assert is_dict(edge)
            assert ("ntp" in edge) == ("ntpServer" in edge), seed
            seen["pair" if "ntp" in edge else "none"] += 1
            edge = edit(DEVICE, edge, rng)
    assert min(seen.values()) > 50


def test_a_drawn_profile_leaves_its_ntp_source_interface_auto() -> None:
    sourced = 0
    for seed in range(300):
        rng = random.Random(seed)
        profile = drawn(DEVICE, rng, layer="profile")
        for _ in range(3):
            assert is_dict(profile)
            ntp = profile.get("ntp")
            if is_dict(ntp) and "sourceInterface" in ntp:
                assert ntp["sourceInterface"] in ("", None), seed
                sourced += 1
            profile = edit(DEVICE, profile, rng)
    assert sourced > 10


type _Frozen = dict[tuple[str, str], list[Json]]


def _segment_keys(doc: Json) -> set[str]:
    held = doc.get("segments") if is_dict(doc) else None
    return {
        json.dumps(entry.get("segment"), sort_keys=True)
        for entry in (held if is_list(held) else [])
        if is_dict(entry)
    }


def _fixed_parts(root: Object, doc: Json, *, editable: bool) -> _Frozen:
    found: _Frozen = {}
    for where, open_ in fixed_lists(root, doc).items():
        items = find_at(doc, where)
        entry = find_at(doc, where[:2])
        if is_list(items) and is_dict(entry):
            key = (json.dumps(entry.get("segment"), sort_keys=True), str(where[2:]))
            found[key] = [
                {k: v for k, v in item.items() if (k in open_) == editable}
                for item in items
                if is_dict(item)
            ]
    return found


def _frozen_lists(root: Object, doc: Json) -> _Frozen:
    return _fixed_parts(root, doc, editable=False)


def _unchanged(root: Object, before: Json, after: Json) -> bool:
    kept = _segment_keys(after)
    now = _frozen_lists(root, after)
    return all(
        now.get(key) == items
        for key, items in _frozen_lists(root, before).items()
        if key[0] in kept
    )


def _fixed_stored(source: str, seed: int) -> tuple[Object, Scope, Json]:
    rng = random.Random(seed)
    if source == "qos":
        return QOS, EDGE_QOS, generate(QOS, rng, extras=True)
    return DEVICE, Scope("edge", "deviceSettings"), _shaped_draw("typical", rng)


@pytest.mark.parametrize("source", ["qos", "device"])
def test_edits_never_add_move_or_replace_a_fixed_list_item(source: str) -> None:
    checked = 0
    for seed in range(300):
        root, _, stored = _fixed_stored(source, seed)
        checked += len(_frozen_lists(root, stored))
        assert all(fixed_lists(root, stored).values()), seed
        after = edit(root, stored, random.Random(seed))
        assert _unchanged(root, stored, after), seed
    assert checked > 0


_EDITABLE: dict[str, set[str]] = {
    "qos": {"action"},
    "device": {"cost", "preferred", "advertise"},
}


@pytest.mark.parametrize("source", ["qos", "device"])
def test_edits_change_the_editable_fields_of_a_fixed_list_item(source: str) -> None:
    changed: set[str] = set()
    for seed in range(300):
        root, _, stored = _fixed_stored(source, seed)
        after = edit(root, stored, random.Random(seed))
        assert _unchanged(root, stored, after), seed
        now = _fixed_parts(root, after, editable=True)
        for key, items in _fixed_parts(root, stored, editable=True).items():
            if key in now and len(now[key]) == len(items):
                for old, new in zip(items, now[key], strict=True):
                    assert is_dict(old)
                    assert is_dict(new)
                    changed |= {
                        k for k in old.keys() | new.keys() if old.get(k) != new.get(k)
                    }
    assert changed
    assert changed <= _EDITABLE[source]


def test_drops_never_take_the_section_that_holds_a_fixed_list() -> None:
    root, _, stored = _fixed_stored("device", 155)
    assert _frozen_lists(root, stored)
    for seed in range(200):
        dropped = drop_optional(root, stored, random.Random(seed))
        if is_dict(dropped):
            assert _unchanged(root, stored, dropped), seed
            for entry in cast("list[Json]", dropped["segments"]):
                assert is_dict(entry)
                assert "routes" in entry, seed


def test_item_operations_never_replace_an_item_that_holds_a_fixed_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(strategies, "event", lambda _: None)
    root, scope, stored = _fixed_stored("qos", 268)
    found: list[Any] = []
    _sites(root_place(root), stored, scope, (), found)
    site = next(site for site in found if site[0] == ("segments",))
    assert site[2]
    ops: set[str] = set()
    for seed in range(200):
        doc = _item_operation({}, site, scope, random.Random(seed), 0)
        held = doc.get("segments", {}) if is_dict(doc) else {}
        assert is_dict(held)
        ops |= {
            str(body.get("_op", "position" if "_position" in body else "add"))
            for body in held.values()
            if is_dict(body)
        }
    assert ops == {"delete", "add", "position"}


@pytest.mark.parametrize("source", ["qos", "device"])
def test_patches_never_add_move_or_replace_a_fixed_list_item(source: str) -> None:
    @settings(max_examples=300, deadline=None)
    @given(data=st.data(), seed=st.integers(0, 299))
    def run(data: st.DataObject, seed: int) -> None:
        root, scope, stored = _fixed_stored(source, seed)
        patch = data.draw(patches(root, stored, scope, profile=profile_for(scope)))
        try:
            after = target(root, patch, stored, ctx=Context(scope))
        except DocumentError:
            reject()
        assert _unchanged(root, stored, after)

    run()


def _qos_profile(seed: int) -> tuple[Object, Scope, Json]:
    root = schema_of(MODULE_ROOTS["QOS"][Profile])  # pyright: ignore[reportIndexIssue]
    return (
        root,
        Scope("profile", "QOS"),
        generate(root, random.Random(seed), extras=True),
    )


@pytest.mark.parametrize(
    ("source", "wire", "open_"),
    [
        ("qos", "defaults", {"action"}),
        ("device", "nsd", {"cost", "preferred", "advertise"}),
    ],
)
def test_patch_sites_reach_a_fixed_lists_editable_fields_but_not_the_list(
    source: str, wire: str, open_: set[str]
) -> None:
    seen = 0
    reached: set[str] = set()
    listed: set[str] = set()
    for seed in range(300):
        root, scope, stored = (
            _qos_profile(seed) if source == "qos" else _fixed_stored(source, seed)
        )
        seen += len(fixed_lists(root, stored))
        found: list[Any] = []
        _sites(root_place(root), stored, scope, (), found)
        for at, _, _ in found:
            if wire in at:
                reached.add(at[at.index(wire) + 2])
            if at[-1] == wire:
                listed.add(wire)
    assert seen > 0
    assert reached <= open_
    assert not listed


def test_patch_sites_on_an_unfixed_keyed_list_still_offer_item_operations() -> None:
    root, scope, stored = _qos_profile(5)
    found: list[Any] = []
    _sites(root_place(root), stored, scope, (), found)
    assert any(at[-1] == "segments" for at, _, _ in found)
