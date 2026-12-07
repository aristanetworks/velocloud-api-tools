import uuid
from dataclasses import dataclass
from typing import Annotated, cast

import pytest
from hypothesis import event, given
from hypothesis import strategies as st
from pairing_oracles import close_names, selector_of
from pydantic import MISSING, BaseModel
from pydantic import Field as ModelField
from pyvelo.client.models.configuration import (
    DeviceSettingsData,
    FirewallData,
    QosData,
)
from pyvelo.core import NewItemId, VcoModel
from pyvelo.engine import pairing
from pyvelo.engine.diff import place_at
from pyvelo.engine.json import Json, is_dict, is_list, same_json
from pyvelo.engine.pairing import (
    CloseNames,
    ListKeys,
    Matching,
    alt_of,
    holding,
    index_of,
    item_step,
    key_of,
    pair_items,
    read_attr,
    select,
    selection,
)
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import (
    Layer,
    Place,
    Scope,
    entry_place,
    field_place,
    item_place,
    root_place,
    tuple_place,
)
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    ByValue,
    Field,
    Keyed,
    List,
    Map,
    Object,
    Positional,
    Scalar,
    Tuple,
    Union,
    Whole,
    schema_of,
)
from pyvelo.engine.text import KeyScalar, KeyValue, key_text
from segment_helpers import qos_rule

from .document_support import qos_rule_place
from .laws import judged
from .strategies import LAW_MODULES, PROPERTY_SETTINGS, edited, values


class _Minted(VcoModel):
    id: Annotated[uuid.UUID | MISSING, NewItemId()] = MISSING
    name: str | MISSING = MISSING


class _MintedList(VcoModel):
    entries: list[_Minted] = ModelField(default_factory=list)


def _list_place(root: type[BaseModel], *attrs: str) -> Place:
    place = root_place(schema_of(root))
    for attr in attrs:
        if isinstance(place.node, List):
            place = item_place(place, AtStep(0))
        place = field_place(place, cast("Object", place.node).field(attr))
    return place


RULES = _list_place(QosData, "segments", "rules")
SEGMENTS = _list_place(QosData, "segments")
MINTED = _list_place(_MintedList, "entries")
NTP = _list_place(DeviceSettingsData, "ntp", "servers")
FIXED_IP = _list_place(DeviceSettingsData, "lan", "networks", "fixed_ips")
LAN_INTERFACES = _list_place(DeviceSettingsData, "lan", "interfaces")
ROUTED = _list_place(DeviceSettingsData, "routed_interfaces")
SCOPE = Scope(layer="profile", module="QOS")
DEVICE = Scope(layer="edge", module="deviceSettings")
WAN = Scope(layer="edge", module="WAN")
OUTBOUND = _list_place(FirewallData, "segments", "outbound")
FIREWALL = Scope(layer="profile", module="firewall")


def test_a_rename_with_the_same_alt_key_pairs() -> None:
    xs: list[Json] = [{"name": "Web", "ruleLogicalId": "a"}]
    ys: list[Json] = [{"name": "Web2", "ruleLogicalId": "a"}]
    assert pair_items(RULES, xs, ys, SCOPE).pairs == ((0, 0),)


def test_different_alt_keys_never_pair_by_name() -> None:
    xs: list[Json] = [{"name": "Web", "ruleLogicalId": "a"}]
    ys: list[Json] = [{"name": "Web", "ruleLogicalId": "b"}]
    matching = pair_items(RULES, xs, ys, SCOPE)
    assert matching.pairs == ()
    assert (matching.only_a, matching.only_b) == ((0,), (0,))
    assert not matching.whole


def test_repeated_keys_never_pair_the_wrong_items() -> None:
    xs: list[Json] = [
        {"name": "Web", "action": {"x": 1}},
        {"name": "Web", "action": {"x": 2}},
    ]
    ys: list[Json] = [
        {"name": "Web", "action": {"x": 2}},
        {"name": "Web", "action": {"x": 3}},
    ]
    matching = pair_items(RULES, xs, ys, SCOPE)
    assert (1, 0) in matching.pairs
    assert all(pair != (0, 0) for pair in matching.pairs)
    assert matching.whole


def test_a_new_item_id_pairs_a_positional_list() -> None:
    assert isinstance(cast("List", MINTED.node).identity, Positional)
    xs: list[Json] = [{"id": "A", "name": "a"}, {"id": "B", "name": "b"}]
    ys: list[Json] = [{"id": "B", "name": "b"}]
    assert pair_items(MINTED, xs, ys, WAN).pairs == ((1, 0),)


def test_an_item_that_gives_no_id_is_new_where_the_list_has_no_key() -> None:
    stored: list[Json] = [{"id": "A", "name": "a"}, {"id": "B", "name": "b"}]
    written: list[Json] = [{"name": "x"}, {"name": "y"}]
    matching = pair_items(MINTED, stored, written, WAN)
    assert matching == Matching((), (0, 1), (0, 1), whole=False)
    same: list[Json] = [{"name": "a"}]
    assert pair_items(MINTED, [{"id": "A", "name": "a"}], same, WAN).pairs == ()


def test_an_item_that_gives_its_id_pairs_with_the_stored_item() -> None:
    stored: list[Json] = [{"id": "A", "name": "a"}]
    written: list[Json] = [{"id": "A", "name": "renamed"}]
    assert pair_items(MINTED, stored, written, WAN).pairs == ((0, 0),)


def test_items_without_ids_pair_in_order() -> None:
    xs: list[Json] = [{"name": "a"}, {"name": "b"}]
    ys: list[Json] = [{"name": "c"}, {"name": "d"}, {"name": "e"}]
    matching = pair_items(MINTED, xs, ys, WAN)
    assert (matching.pairs, matching.only_b) == (((0, 0), (1, 1)), (2,))


def test_a_positional_list_pairs_the_rest_in_order() -> None:
    xs: list[Json] = [{"name": "a"}, {"id": "X", "name": "b"}, {"name": "c"}]
    ys: list[Json] = [{"name": "z"}, {"id": "Y", "name": "b"}, {"name": "y"}]
    matching = pair_items(MINTED, xs, ys, WAN)
    assert matching.pairs == ((0, 0), (2, 2))
    assert (matching.only_a, matching.only_b, matching.whole) == ((1,), (1,), False)


def test_an_item_without_an_alt_key_pairs_by_its_key() -> None:
    xs: list[Json] = [{"name": "Web", "ruleLogicalId": "a"}, {"name": "Mail"}]
    ys: list[Json] = [{"name": "Mail"}, {"name": "Web"}]
    assert pair_items(RULES, xs, ys, SCOPE) == Matching(
        ((1, 0), (0, 1)), (), (), whole=False
    )


def test_an_item_that_cannot_be_told_apart_replaces_the_list() -> None:
    no_key: list[Json] = [{"action": {}}]
    assert pair_items(RULES, no_key, [], SCOPE).whole
    by_alt_only: list[Json] = [{"ruleLogicalId": "a"}]
    assert not pair_items(RULES, by_alt_only, [], SCOPE).whole
    removed: list[Json] = [{"name": "Web"}]
    assert not pair_items(RULES, removed, [], SCOPE).whole


def test_a_whole_list_pairs_only_when_unchanged() -> None:
    place = Place(RULES.path, List(cast("List", RULES.node).item, Whole()), None)
    xs: list[Json] = [{"name": "a"}, {"name": "b"}]
    assert pair_items(place, xs, list(xs), SCOPE) == Matching(
        ((0, 0), (1, 1)), (), (), whole=False
    )
    changed = pair_items(place, xs, [{"name": "a"}], SCOPE)
    assert changed.whole
    assert changed.pairs == ()


def test_a_by_value_list_pairs_equal_values_in_order() -> None:
    place = Place(RULES.path, List(Scalar((str,)), ByValue()), None)
    xs: list[Json] = ["a", "b", "a", "c"]
    ys: list[Json] = ["a", "a", "b"]
    matching = pair_items(place, xs, ys, SCOPE)
    assert matching.pairs == ((0, 0), (2, 1), (1, 2))
    assert (matching.only_a, matching.only_b) == ((3,), ())


def test_two_spellings_of_one_ipv6_address_are_one_key() -> None:
    a: Json = {"server": "2001:db8::1"}
    b: Json = {"server": "2001:DB8:0:0::1"}
    assert key_of(NTP, a, DEVICE) == key_of(NTP, b, DEVICE)
    assert pair_items(NTP, [a], [b], DEVICE).pairs == ((0, 0),)


def test_a_key_that_folds_case_pairs_either_case() -> None:
    a: Json = {"macAddress": "AA:BB:CC:00:00:01", "lanIp": "10.0.0.2"}
    b: Json = {"macAddress": "aa:bb:cc:00:00:01", "lanIp": "10.0.0.3"}
    assert key_of(FIXED_IP, a, DEVICE) == "aa:bb:cc:00:00:01"
    assert pair_items(FIXED_IP, [a], [b], DEVICE).pairs == ((0, 0),)


def test_a_dotted_key_and_a_dotted_alt_key() -> None:
    item: Json = {"segment": {"name": "Guest", "segmentId": 3}}
    assert key_of(SEGMENTS, item, SCOPE) == "Guest"
    assert alt_of(SEGMENTS, item, SCOPE) == 3


def test_a_key_or_alt_key_that_cannot_be_read_is_none() -> None:
    bad: list[Json] = [
        None,
        "text",
        [1],
        {"name": None},
        {"name": {"a": 1}},
        {"name": ["a"]},
        {"segment": "x"},
    ]
    for item in bad:
        assert key_of(RULES, item, SCOPE) is None
        assert alt_of(RULES, item, SCOPE) is None
        assert key_of(SEGMENTS, item, SCOPE) is None
    no_variant: Json = {"name": 5}
    assert key_of(LAN_INTERFACES, no_variant, DEVICE) is None
    assert key_of(MINTED, {"id": "A"}, WAN) is None
    assert alt_of(MINTED, {"id": {"x": 1}}, WAN) is None


def test_pairing_never_raises_on_stored_junk() -> None:
    junk: list[Json] = [None, 1, "x", [], {}, {"name": {}}, {"type": "nope"}]
    for place, scope in ((RULES, SCOPE), (LAN_INTERFACES, DEVICE), (MINTED, WAN)):
        matching = pair_items(place, junk, list(reversed(junk)), scope)
        assert len(matching.pairs) + len(matching.only_a) == len(junk)


def test_a_selector_prefers_the_key_then_the_alt_key_then_a_position() -> None:
    items: list[Json] = [
        {"name": "Web", "ruleLogicalId": "a"},
        {"name": "Web", "ruleLogicalId": "b"},
        {"name": "Mail"},
        {"name": "Mail"},
    ]
    selectors = [selector_of(RULES, items, i, SCOPE) for i in range(len(items))]
    assert selectors == ["a", "b", "#2", "#3"]
    assert [select(RULES, items, s, SCOPE) for s in selectors] == [0, 1, 2, 3]
    assert select(RULES, items, "Web", SCOPE) is None
    assert select(RULES, items, "Nope", SCOPE) is None
    assert select(RULES, items, "#9", SCOPE) is None


def test_a_selector_falls_back_to_a_label() -> None:
    networks = _list_place(DeviceSettingsData, "lan", "networks")
    items: list[Json] = [
        {"vlanId": 1, "name": "Corp"},
        {"vlanId": 1, "name": "Guest"},
    ]
    assert [selector_of(networks, items, i, DEVICE) for i in (0, 1)] == [
        "Corp",
        "Guest",
    ]
    assert select(networks, items, "Guest", DEVICE) == 1


def test_a_name_another_items_id_spells_is_selected_by_its_own_id() -> None:
    items: list[Json] = [
        {"internalId": "", "name": "a"},
        {"internalId": "a", "name": "b"},
    ]
    value: Json = {"zscaler": {"config": {"subLocations": items}}}
    at = Path((FieldStep("zscaler"), FieldStep("config"), FieldStep("subLocations")))
    sub_locations = place_at(schema_of(DeviceSettingsData), value, at, DEVICE)
    assert sub_locations is not None
    selectors = [selector_of(sub_locations, items, i, DEVICE) for i in (0, 1)]
    assert selectors == ['""', "b"]
    assert [select(sub_locations, items, s, DEVICE) for s in selectors] == [0, 1]
    assert select(sub_locations, items, "a", DEVICE) is None
    assert item_step(sub_locations, items, 0, DEVICE) == ItemStep("a")


def test_an_item_step_names_a_unique_key() -> None:
    items: list[Json] = [{"name": "Web"}, {"name": "Mail"}, {"name": "Mail"}]
    assert item_step(RULES, items, 0, SCOPE) == ItemStep("Web")
    assert item_step(RULES, items, 1, SCOPE) == AtStep(1)
    assert item_step(MINTED, [{"id": "A"}], 0, WAN) == AtStep(0)


@dataclass(frozen=True)
class Site:
    module: str
    parent: Object
    field: Field
    place: Place


def _walk(
    module: str, place: Place, parent: Object | None, seen: set[type], out: list[Site]
) -> None:
    match place.node:
        case Object(cls) as obj if cls not in seen:
            seen.add(cls)
            for field in obj.fields:
                _walk(module, field_place(place, field), obj, seen, out)
        case Union(variants):
            for v in variants:
                _walk(module, Place(place.path, v, place.field), parent, seen, out)
        case List(identity=Keyed() | Positional()) if (
            parent is not None and place.field is not None
        ):
            out.append(Site(module, parent, place.field, place))
            _walk(module, item_place(place, AtStep(0)), None, seen, out)
        case List():
            _walk(module, item_place(place, AtStep(0)), None, seen, out)
        case Map():
            _walk(module, entry_place(place, "k"), None, seen, out)
        case Tuple(items):
            for i in range(len(items)):
                _walk(module, tuple_place(place, i), None, seen, out)
        case _:
            pass


def _sites() -> list[Site]:
    out: list[Site] = []
    for module in LAW_MODULES:
        _walk(module, root_place(schema_of(MODULE_ROOTS[module])), None, set(), out)
    return out


SITES = _sites()
KEYED_SITES = [
    s for s in SITES if isinstance(cast("List", s.place.node).identity, Keyed)
]
LAYERS: list[Layer] = ["edge", "profile"]


def test_every_keyed_list_of_the_law_modules_is_sampled() -> None:
    assert {site.module for site in KEYED_SITES} == set(LAW_MODULES)
    assert len(KEYED_SITES) >= 8


def _as_list(value: Json) -> list[Json]:
    return value if is_list(value) else []


def _same_key(a: KeyValue | None, b: KeyValue | None) -> bool:
    if a is None or b is None:
        return False
    return same_json(
        list(a) if isinstance(a, tuple) else a, list(b) if isinstance(b, tuple) else b
    )


def _same_alt(a: KeyScalar | None, b: KeyScalar | None) -> bool:
    return a is not None and b is not None and same_json(a, b)


def _unique_keys(place: Place, items: list[Json], scope: Scope) -> bool:
    keys = [key_of(place, item, scope) for item in items]
    return all(
        k is not None and index_of(place, items, k, scope) == n
        for n, k in enumerate(keys)
    )


def _distinct(place: Place, items: list[Json], scope: Scope) -> list[Json]:
    kept: list[Json] = []
    for item in items:
        key, alt = key_of(place, item, scope), alt_of(place, item, scope)
        if key is None:
            continue
        if any(
            _same_key(key, key_of(place, other, scope))
            or _same_alt(alt, alt_of(place, other, scope))
            for other in kept
        ):
            continue
        kept.append(item)
    return kept


def _same_item(place: Place, x: Json, y: Json, scope: Scope) -> bool:
    ax, ay = alt_of(place, x, scope), alt_of(place, y, scope)
    if ax is not None and ay is not None:
        return same_json(ax, ay)
    return _same_key(key_of(place, x, scope), key_of(place, y, scope))


def _check_partition(matching: Matching, size_a: int, size_b: int) -> None:
    a_side = [i for i, _ in matching.pairs]
    b_side = [j for _, j in matching.pairs]
    assert b_side == sorted(set(b_side))
    assert len(set(a_side)) == len(a_side)
    assert sorted([*a_side, *matching.only_a]) == list(range(size_a))
    assert sorted([*b_side, *matching.only_b]) == list(range(size_b))
    assert list(matching.only_a) == sorted(matching.only_a)
    assert list(matching.only_b) == sorted(matching.only_b)


@given(st.data())
@PROPERTY_SETTINGS
def test_p1_pairing_is_a_deterministic_partial_bijection(data: st.DataObject) -> None:
    site = data.draw(st.sampled_from(SITES))
    scope = Scope(layer=data.draw(st.sampled_from(LAYERS)), module=site.module)
    base = _as_list(data.draw(values(site.place.node)))
    repeats = data.draw(st.lists(st.sampled_from(base), max_size=2)) if base else []
    xs = [*base, *repeats]
    order = data.draw(st.permutations(range(len(xs))))
    ys = [xs[i] for i in order]
    matching = pair_items(site.place, xs, ys, scope)
    judged()
    assert matching == pair_items(site.place, xs, ys, scope)
    _check_partition(matching, len(xs), len(ys))
    identity = cast("List", site.place.node).identity
    if isinstance(identity, Keyed) and _unique_keys(site.place, xs, scope):
        assert matching.pairs == tuple((i, j) for j, i in enumerate(order))
        assert not matching.whole


@given(st.data())
@PROPERTY_SETTINGS
def test_p2_unique_keys_pair_exactly_equal_identities(data: st.DataObject) -> None:
    site = data.draw(st.sampled_from(KEYED_SITES))
    scope = Scope(layer=data.draw(st.sampled_from(LAYERS)), module=site.module)
    place = site.place
    xs = _distinct(place, _as_list(data.draw(values(place.node))), scope)
    doc = data.draw(edited(site.parent, {site.field.wire: xs}))
    ys = _distinct(
        place, _as_list(doc.get(site.field.wire) if is_dict(doc) else []), scope
    )
    matching = pair_items(place, xs, ys, scope)
    judged()
    _check_partition(matching, len(xs), len(ys))
    assert not matching.whole
    for i, j in matching.pairs:
        assert _same_item(place, xs[i], ys[j], scope)
    for i in matching.only_a:
        for j in matching.only_b:
            assert not _same_item(place, xs[i], ys[j], scope)


def _another_alt_spells(
    place: Place, items: list[Json], index: int, scope: Scope
) -> bool:
    key = key_of(place, items[index], scope)
    alts = (alt_of(place, x, scope) for j, x in enumerate(items) if j != index)
    return key is not None and any(
        alt is not None and key_text(alt) == key_text(key) for alt in alts
    )


@given(st.data())
@PROPERTY_SETTINGS
def test_p3_a_selector_names_its_item(data: st.DataObject) -> None:
    site = data.draw(st.sampled_from(SITES))
    scope = Scope(layer=data.draw(st.sampled_from(LAYERS)), module=site.module)
    xs = _as_list(data.draw(values(site.place.node)))
    repeats = data.draw(st.lists(st.sampled_from(xs), max_size=3)) if xs else []
    items = [*xs, *repeats]
    keyed = isinstance(cast("List", site.place.node).identity, Keyed)
    by_key = keyed and _unique_keys(site.place, items, scope)
    judged()
    for i in range(len(items)):
        selector = selector_of(site.place, items, i, scope)
        assert select(site.place, items, selector, scope) == i
        key = key_of(site.place, items[i], scope)
        if by_key and key is not None:
            assert item_step(site.place, items, i, scope) == ItemStep(key)
            if _another_alt_spells(site.place, items, i, scope):
                event("a key another item's ID spells")
                assert selector != key_text(key)
            else:
                assert selector == key_text(key)


def _agrees(keys: ListKeys, place: Place, items: list[Json], scope: Scope) -> None:
    for i, item in enumerate(items):
        assert keys.step(items, i) == item_step(place, items, i, scope)
        assert keys.selector(items, i) == selector_of(place, items, i, scope)
        key = key_of(place, item, scope)
        texts = [selector_of(place, items, i, scope), f"#{i}"]
        if key is not None:
            assert keys.find(items, key) == index_of(place, items, key, scope)
            assert keys.holding(items, key) == holding(
                place, items, key, scope, by_alt=False
            )
            assert keys.holding(items, key, by_alt=True) == holding(
                place, items, key, scope
            )
            texts.append(key_text(key))
        alt = alt_of(place, item, scope)
        if alt is not None:
            assert keys.holding(items, alt, by_alt=True) == holding(
                place, items, alt, scope
            )
            texts.append(key_text(alt))
        for text in texts:
            assert keys.selection(items, text) == selection(place, items, text, scope)


@given(st.data())
@PROPERTY_SETTINGS
def test_list_keys_agree_with_item_step_as_the_list_changes(
    data: st.DataObject,
) -> None:
    site = data.draw(st.sampled_from(SITES))
    scope = Scope(layer=data.draw(st.sampled_from(LAYERS)), module=site.module)
    xs = _as_list(data.draw(values(site.place.node)))
    repeats = data.draw(st.lists(st.sampled_from(xs), max_size=3)) if xs else []
    items = [*xs, *repeats]
    keys = ListKeys(site.place, items, scope)
    _agrees(keys, site.place, items, scope)
    if not items:
        return
    items = [*items[1:], items[0]]
    keys.move(0, len(items) - 1)
    _agrees(keys, site.place, items, scope)
    first = items.pop(0)
    keys.pop(0)
    _agrees(keys, site.place, items, scope)
    items.insert(0, first)
    keys.insert(items, 0)
    _agrees(keys, site.place, items, scope)


@given(st.data())
@PROPERTY_SETTINGS
def test_list_keys_agree_with_a_scan_as_items_are_added_at_the_end(
    data: st.DataObject,
) -> None:
    site = data.draw(st.sampled_from(SITES))
    scope = Scope(layer=data.draw(st.sampled_from(LAYERS)), module=site.module)
    xs = _as_list(data.draw(values(site.place.node)))
    added = _as_list(data.draw(values(site.place.node)))
    repeats = data.draw(st.lists(st.sampled_from(xs), max_size=3)) if xs else []
    items = list(xs)
    keys = ListKeys(site.place, items, scope)
    _agrees(keys, site.place, items, scope)
    for item in (*added, *repeats):
        items.append(item)
        keys.insert(items, len(items) - 1)
        _agrees(keys, site.place, items, scope)


def test_equal_items_that_share_an_id_pair_in_order() -> None:
    xs: list[Json] = [
        {"id": "A", "name": "z"},
        {"name": "x"},
        {"id": "A", "name": "z"},
    ]
    assert pair_items(MINTED, xs, xs, WAN) == Matching(
        ((0, 0), (1, 1), (2, 2)), (), (), whole=False
    )
    rules: list[Json] = [
        {"name": "Web", "ruleLogicalId": "a"},
        {"name": "Web", "ruleLogicalId": "a"},
    ]
    assert pair_items(RULES, rules, rules, SCOPE).pairs == ((0, 0), (1, 1))


@pytest.mark.parametrize("ids", [("A", "B"), ("B", "A")])
def test_repeated_keys_told_apart_only_by_an_id_make_the_list_whole(
    ids: tuple[str, str],
) -> None:
    xs: list[Json] = [{"name": "Web", "ruleLogicalId": i} for i in ids]
    ys: list[Json] = [{"name": "Web"}]
    assert pair_items(RULES, xs, ys, SCOPE) == Matching((), (0, 1), (0,), whole=True)


@pytest.mark.parametrize("bare", [0, 1])
def test_an_item_without_an_id_pairs_with_its_equal_whatever_the_order(
    bare: int,
) -> None:
    xs: list[Json] = [{"name": "Web", "ruleLogicalId": "A"}]
    xs.insert(bare, {"name": "Web"})
    ys: list[Json] = [{"name": "Web"}]
    assert pair_items(RULES, xs, ys, SCOPE) == Matching(
        ((bare, 0),), (1 - bare,), (), whole=False
    )


def _counted_normalize(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    calls = [0]
    normalize = pairing.normalize  # pyright: ignore[reportPrivateImportUsage]

    def counted(root: Object, value: Json, scope: Scope) -> Json:
        calls[0] += 1
        return normalize(root, value, scope)

    monkeypatch.setattr(pairing, "normalize", counted)
    pairing._NORMALS.clear()  # pyright: ignore[reportPrivateUsage]
    return calls


def test_pairing_the_same_lists_again_normalises_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _counted_normalize(monkeypatch)
    xs: list[Json] = [{"name": f"r{i}"} for i in range(50)]
    ys: list[Json] = [{"name": f"s{i}"} for i in range(50)]
    first = pair_items(RULES, xs, ys, SCOPE)
    assert calls[0] == 100
    assert pair_items(RULES, xs, ys, SCOPE) == first
    assert calls[0] == 100


def test_an_equal_item_at_another_place_is_normalised_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _counted_normalize(monkeypatch)
    item: Json = {"name": "Web"}
    other: Json = {"name": "Mail"}
    pair_items(RULES, [item], [other], SCOPE)
    pair_items(OUTBOUND, [item], [other], FIREWALL)
    assert calls[0] == 4


def test_pairing_with_nothing_left_on_one_side_normalises_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _counted_normalize(monkeypatch)
    xs: list[Json] = [{"name": f"r{i}"} for i in range(50)]
    ys: list[Json] = [{"name": f"s{i}"} for i in range(50)]
    added = pair_items(RULES, xs, [*xs, *ys], SCOPE)
    deleted = pair_items(RULES, [*xs, *ys], xs, SCOPE)
    assert calls[0] == 0
    assert added.only_b == tuple(range(50, 100))
    assert deleted.only_a == tuple(range(50, 100))


def test_a_key_in_numeric_text_selects_what_a_scan_selects() -> None:
    items: list[Json] = [{"name": "5"}, {"name": 5}, {"name": "6"}]
    keys = ListKeys(RULES, items, SCOPE)
    for text in (key_text("5"), "5", key_text("6")):
        assert keys.selection(items, text) == selection(RULES, items, text, SCOPE)
    assert keys.holding(items, "5") == holding(RULES, items, "5", SCOPE, by_alt=False)
    assert keys.find(items, "5") == index_of(RULES, items, "5", SCOPE)
    assert keys.step(items, 0) == item_step(RULES, items, 0, SCOPE)


_NAME_PARTS = st.sampled_from(["a", "b", "A", "B", "ab", "1", "-", " ", "_", "x"])
_NEAR_NAMES = st.lists(_NAME_PARTS, max_size=12).map("".join)


@pytest.mark.parametrize(
    ("limit", "scan"), [(10**9, 0), (-1, 0), (10**9, 10**9)], ids=str
)
@given(names=st.lists(_NEAR_NAMES, max_size=12), name=_NEAR_NAMES)
@PROPERTY_SETTINGS
def test_close_names_prepared_once_name_what_a_scan_names(
    limit: int, scan: int, names: list[str], name: str
) -> None:
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(pairing, "_CLOSE_INDEX_LIMIT", limit)
        patch.setattr(pairing, "_CLOSE_SCAN_PER_DELETION", scan)
        view = CloseNames(names)
        for wanted in (name, *names, ""):
            assert view.near(wanted) == close_names(wanted, names)


_OPS = st.lists(
    st.tuples(
        st.sampled_from(["set", "insert", "pop", "move"]),
        st.integers(0, 6),
        st.integers(0, 6),
        st.sampled_from(["Web", "Mail", "a", "b", "c"]),
    ),
    max_size=12,
)


@given(_OPS)
def test_a_list_index_kept_through_writes_selects_as_a_fresh_scan(
    ops: list[tuple[str, int, int, str]],
) -> None:
    items: list[Json] = [
        {"name": "Web", "ruleLogicalId": "a"},
        {"name": "Mail", "ruleLogicalId": "b"},
        {"name": "b", "ruleLogicalId": "c"},
    ]
    keys = ListKeys(RULES, items, SCOPE)
    for op, at, to, text in ops:
        _ = keys.selection(items, text)
        if op == "insert":
            index = at % (len(items) + 1)
            items.insert(index, {"name": text, "ruleLogicalId": text})
            keys.insert(items, index)
        elif not items:
            continue
        elif op == "set":
            index = at % len(items)
            items[index] = {"name": text, "ruleLogicalId": text}
            keys.refresh(items, index)
        elif op == "pop":
            index = at % len(items)
            del items[index]
            keys.pop(index)
        else:
            source, target = at % len(items), to % len(items)
            items.insert(target, items.pop(source))
            keys.move(source, target)
        for wanted in ("Web", "Mail", "a", "b", "c"):
            assert keys.selection(items, wanted) == selection(
                RULES, items, wanted, SCOPE
            )


def test_a_list_with_no_one_key_field_steps_every_item_in_linear_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert pairing.key_fields(ROUTED) is None
    size = 400
    items: list[Json] = [{"name": f"GE{i}", "segmentId": -1} for i in range(size)]
    keys = ListKeys(ROUTED, items, DEVICE)
    calls: list[int] = []
    original = pairing.key_of

    def counted(*args: object, **kwargs: object) -> object:
        calls.append(1)
        return original(*args, **kwargs)  # pyright: ignore[reportArgumentType] (forwards the counted call)

    monkeypatch.setattr(pairing, "key_of", counted)
    steps = [keys.step(items, i) for i in range(size)]
    assert steps == [ItemStep(f"GE{i}") for i in range(size)]
    assert len(calls) <= 2 * size


def test_reading_a_key_part_resolves_no_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = [0]
    original = pairing.value_at

    def counted(*args: object, **kwargs: object) -> object:
        calls[0] += 1
        return original(*args, **kwargs)  # pyright: ignore[reportArgumentType] (forwards the counted call)

    monkeypatch.setattr(pairing, "value_at", counted)
    found = read_attr(qos_rule_place(), qos_rule(1), "name")
    assert found is not None
    assert found[1] == "rule-1"
    assert calls[0] == 0


def test_reading_a_key_part_through_an_alternate_key() -> None:
    found = read_attr(qos_rule_place(), {"rule_logical_id": "abc"}, "rule_logical_id")
    assert found is not None
    assert found[1] == "abc"
