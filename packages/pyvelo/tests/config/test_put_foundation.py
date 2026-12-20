import dataclasses
from typing import Any, Final

import pytest
from lab_stages import profile_at, readable, snapshot
from put_context import desired_at
from pyvelo.config.bindings import PROFILE
from pyvelo.config.bindings.base import KeyedBinding, Names, PerKey, Unrepresentable
from pyvelo.config.bindings.business_policy_get import BUSINESS_POLICY
from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.helpers import segment_ids
from pyvelo.config.bindings.interfaces_get import INTERFACES
from pyvelo.config.bindings.put_helpers import (
    put_keyed,
    put_refs,
    rebuilt,
    ref_row,
    segment_entry,
    segment_id,
    stamped,
    with_module,
)
from pyvelo.config.bindings.puts import (
    BUSINESS_POLICY_PUT,
    KeyedPut,
    Put,
    checked_puts,
)
from pyvelo.config.bindings.vlans_get import VLANS
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.core.json import Absent, Json, is_dict, is_list
from pyvelo.wire import template
from templates_at import captured, root

ROUTES: Final = (
    "edge2CloudRouteAction",
    "edge2DataCenterRouteAction",
    "edge2EdgeRouteAction",
)
RULE: Final = "Business Collaboration"


def _segment(stage: str) -> dict[str, Json]:
    data = root(stage, "ut1-spoke", "QOS")
    assert is_dict(data)
    return segment_entry(data, GLOBAL_SEGMENT, "QOS")


def _rows(stage: str, rows: str) -> dict[str, dict[str, Json]]:
    found = _segment(stage)[rows]
    assert is_list(found)
    return {str(row["name"]): row for row in found if is_dict(row)}


def _action(stage: str, rows: str, name: str) -> Json:
    return _rows(stage, rows)[name]["action"]


def _differences(a: Json, b: Json, path: str = "") -> set[str]:
    if is_dict(a) and is_dict(b):
        return {
            found
            for key in a.keys() | b.keys()
            for found in _differences(a.get(key), b.get(key), f"{path}{key}.")
        }
    return set() if a == b else {path.rstrip(".")}


def _keyed(
    rows: list[dict[str, Json]], desired: list[tuple[str, int]], *, ordered: bool
) -> list[dict[str, Json]]:
    return put_keyed(
        rows,
        desired,
        key=lambda row: row.get("k") if isinstance(row.get("k"), str) else None,
        same=lambda row, value: row["v"] == value,
        patch=lambda row, value: row.update(v=value),
        stamp=lambda key, value: {"k": key, "v": value},
        ordered=ordered,
    )


def test_rebuilt_takes_the_template_key_set() -> None:
    before = _rows("29-seeded-rules-saved", "defaults")
    after = _rows("30-default-rules-saved", "defaults")
    assert len(before) == 4
    for name, row in before.items():
        assert (
            rebuilt(template("default_rule_action"), row["action"])
            == after[name]["action"]
        )


def test_rebuilt_keeps_existing_values() -> None:
    rule = template("business_policy_rule")
    assert is_dict(rule)
    found = rebuilt(rule["action"], _action("30-default-rules-saved", "rules", RULE))
    expected = {
        f"{route}.{key}" for route in ROUTES for key in ("linkPolicy", "serviceGroup")
    }
    assert _differences(
        found, _action("31-network-service", "rules", RULE)
    ) == expected | {
        "sla.jitterMs",
        "sla.lossPct",
    }


def test_with_module_copies_only_the_named_module() -> None:
    wire, _ = profile_at("20-spoke1-css-automation")
    before = dict(wire.modules["QOS"])
    found = with_module(wire, "QOS", lambda module: module.clear())
    assert found.modules["deviceSettings"] is wire.modules["deviceSettings"]
    assert found.modules["firewall"] is wire.modules["firewall"]
    assert wire.modules["QOS"] == before
    assert found.modules["QOS"] == {}


def test_with_module_refuses_a_module_the_wire_lacks() -> None:
    wire, _ = profile_at("20-spoke1-css-automation")
    lacking = dataclasses.replace(
        wire, modules={k: v for k, v in wire.modules.items() if k != "QOS"}
    )
    with pytest.raises(PutError, match="module QOS is not read"):
        with_module(lacking, "QOS", lambda _: None)


def test_put_keyed_keeps_unchanged_rows_as_the_same_object() -> None:
    rows: list[dict[str, Json]] = [{"k": "a", "v": 1}, {"k": "b", "v": 2}]
    found = _keyed(rows, [("a", 1), ("b", 3)], ordered=False)
    assert found[0] is rows[0]
    assert found[1] == {"k": "b", "v": 3}
    assert rows[1] == {"k": "b", "v": 2}


def test_put_keyed_orders_by_desired_when_ordered() -> None:
    rows: list[dict[str, Json]] = [{"k": "a", "v": 1}, {"k": "b", "v": 2}]
    found = _keyed(rows, [("b", 2), ("c", 3), ("a", 1)], ordered=True)
    assert [row["k"] for row in found] == ["b", "c", "a"]
    assert found[0] is rows[1]
    assert found[2] is rows[0]


def test_put_keyed_appends_new_rows_when_not_ordered() -> None:
    rows: list[dict[str, Json]] = [{"k": "a", "v": 1}, {"k": "b", "v": 2}]
    found = _keyed(rows, [("c", 3), ("b", 2)], ordered=False)
    assert [row["k"] for row in found] == ["b", "c"]


def test_put_keyed_unordered_drops_a_removed_row_in_place() -> None:
    outside: dict[str, Json] = {"k": None, "v": 0}
    rows: list[dict[str, Json]] = [{"k": "a", "v": 1}, {"k": "x", "v": 9}, outside]
    found = _keyed(rows, [("a", 1), ("c", 3)], ordered=False)
    assert [row["k"] for row in found] == ["a", None, "c"]
    assert found[1] is outside


def test_put_keyed_unordered_keeps_rows_after_a_removal_in_place() -> None:
    outside: dict[str, Json] = {"k": None, "v": 0}
    rows: list[dict[str, Json]] = [{"k": "a", "v": 1}, outside, {"k": "b", "v": 2}]
    found = _keyed(rows, [("b", 2)], ordered=False)
    assert found == [outside, rows[2]]
    assert found[1] is rows[2]


def test_put_keyed_unordered_appends_new_rows_at_the_end() -> None:
    outside: dict[str, Json] = {"k": None, "v": 0}
    rows: list[dict[str, Json]] = [{"k": "a", "v": 1}, outside]
    found = _keyed(rows, [("c", 3), ("a", 1)], ordered=False)
    assert [row["k"] for row in found] == ["a", None, "c"]


def test_put_keyed_ordered_fills_a_removed_row_slot() -> None:
    outside: dict[str, Json] = {"k": None, "v": 0}
    rows: list[dict[str, Json]] = [{"k": "a", "v": 1}, outside, {"k": "b", "v": 2}]
    found = _keyed(rows, [("b", 2)], ordered=True)
    assert found == [rows[2], outside]
    assert found[0] is rows[2]


def test_put_keyed_keeps_rows_outside_the_slice_in_place() -> None:
    outside: dict[str, Json] = {"k": None, "v": 0}
    rows: list[dict[str, Json]] = [{"k": "a", "v": 1}, outside, {"k": "b", "v": 2}]
    found = _keyed(rows, [("b", 2), ("a", 1)], ordered=True)
    assert found[1] is outside
    assert [row["k"] for row in found] == ["b", None, "a"]


def test_ref_row_copies_its_target() -> None:
    found = snapshot("20-spoke1-css-automation")
    wire = found.profiles["ut1-spoke"]
    refs = wire.modules["firewall"]["refs"]
    assert is_dict(refs)
    stored = refs["objectGroup:addressGroup"]
    assert is_dict(stored)
    vco_only = {"id", "modified", "version", "status", "parentGroupId"}
    expected = {k: v for k, v in stored.items() if k not in vco_only}
    target = found.address_groups["ut1-dc-servers"]
    module = wire.modules["firewall"]
    assert ref_row(target, "objectGroup:addressGroup", None, module) == expected


def test_ref_row_names_what_the_module_lacks() -> None:
    target: dict[str, Json] = {
        "id": 1,
        "logicalId": "g",
        "name": "n",
        "object": "o",
        "type": "t",
        "data": [],
    }
    with pytest.raises(PutError, match="the module has no configurationId"):
        ref_row(target, "objectGroup:addressGroup", None, {"id": 7})
    lacking = {k: v for k, v in target.items() if k != "logicalId"}
    with pytest.raises(PutError, match="the object row has no logicalId"):
        ref_row(lacking, "r", None, {"id": 7, "configurationId": 3})


def test_put_refs_stores_one_row_as_an_object_and_none_as_null() -> None:
    one: dict[str, Json] = {"logicalId": "x"}
    module: dict[str, Json] = {"data": {}, "refs": {"other": one}}
    put_refs(module, "mine", [one])
    assert module["refs"] == {"other": one, "mine": one}
    put_refs(module, "mine", [one, one])
    assert module["refs"] == {"other": one, "mine": [one, one]}
    put_refs(module, "mine", [])
    put_refs(module, "other", [])
    assert module["refs"] is None


def test_put_refs_with_no_rows_leaves_a_module_without_refs_untouched() -> None:
    module: dict[str, Json] = {"data": {}}
    put_refs(module, "mine", [])
    assert module == {"data": {}}


def test_put_refs_with_unchanged_rows_leaves_refs_as_stored() -> None:
    one: dict[str, Json] = {"logicalId": "x"}
    stored: dict[str, Json] = {"mine": one}
    module: dict[str, Json] = {"data": {}, "refs": stored}
    put_refs(module, "mine", [one])
    assert module["refs"] is stored
    nulled: dict[str, Json] = {"data": {}, "refs": None}
    put_refs(nulled, "mine", [])
    assert nulled["refs"] is None


def test_an_identity_business_policy_put_adds_no_refs_key() -> None:
    stage = "15-css-profile"
    wire, names = profile_at(stage)
    assert "refs" not in wire.modules["QOS"]
    current = readable(BUSINESS_POLICY.get(wire, names))
    put = BUSINESS_POLICY_PUT.put(
        wire,
        {name: readable(rules) for name, rules in current.items()},
        desired_at(stage),
    )
    assert "refs" not in put.modules["QOS"]


def test_desired_names_edges_groups_and_applications() -> None:
    found = snapshot("20-spoke1-css-automation")
    desired = Desired.of(found, "1797200000000", comment_stamp=None)
    hub = found.edges["ut1-hub-1"].record
    assert desired.edge("ut1-hub-1").logical_id == hub["logicalId"]
    assert desired.edge("ut1-hub-1").id == hub["id"]
    assert desired.application("Box") == 767
    group = desired.address_groups["ut1-dc-servers"]
    assert group["logicalId"] == "98be9510-8085-537f-aff0-830bccf0e98d"
    assert desired.cloud_security_service("zscaler-arista-demo")["id"] == 30272


def test_desired_refuses_an_unknown_name() -> None:
    desired = Desired.of(
        snapshot("20-spoke1-css-automation"), "1797200000000", comment_stamp=None
    )
    with pytest.raises(PutError, match="no edge named 'nope'"):
        desired.edge("nope")


def test_desired_refuses_an_ambiguous_application_name() -> None:
    found = snapshot("20-spoke1-css-automation")
    found = dataclasses.replace(
        found, applications={**found.applications, max(found.applications) + 1: "Box"}
    )
    with pytest.raises(PutError, match="'Box' names more than one application"):
        Desired.of(found, "1797200000000", comment_stamp=None).application("Box")


def test_segment_entry_refuses_an_unknown_segment() -> None:
    data = root("20-spoke1-css-automation", "ut1-spoke", "QOS")
    assert is_dict(data)
    with pytest.raises(PutError, match="QOS has no segment 'nope'"):
        segment_entry(data, "nope", "QOS")


def test_put_registries_are_checked() -> None:
    vlans: Put[Any, Any] = Put(VLANS, lambda wire, _value, _desired: wire)
    interfaces: Put[Any, Any] = Put(INTERFACES, lambda wire, _value, _desired: wire)
    assert checked_puts((vlans, interfaces), PROFILE) == (vlans, interfaces)
    with pytest.raises(ValueError, match="twice"):
        checked_puts((vlans, vlans), PROFILE)
    with pytest.raises(ValueError, match="out of registry order"):
        checked_puts((interfaces, vlans), PROFILE)
    with pytest.raises(ValueError, match="not a registered binding"):
        checked_puts((vlans,), ())


def test_segment_id_is_the_inverse_of_segment_ids() -> None:
    wire, _ = profile_at("20-spoke1-css-automation")
    for found, name in segment_ids(wire).items():
        assert segment_id(wire, name) == found
    with pytest.raises(PutError, match="no segment named 'nope'"):
        segment_id(wire, "nope")


def test_stamped_sets_top_level_keys_over_the_template() -> None:
    entry = captured("address_group_entry")
    assert is_dict(entry)
    assert stamped("address_group_entry", ip="10.1.0.0") == entry | {"ip": "10.1.0.0"}


type Rows = dict[str, int | str]


def _rows_by_key(rows: Rows, _names: Names) -> PerKey[int]:
    return {
        k: v if isinstance(v, int) else Unrepresentable(f"row {k}: {v}")
        for k, v in rows.items()
    }


def _row_put(rows: Rows, key: str, value: int | Absent, _desired: Desired) -> Rows:
    written = dict(rows)
    if isinstance(value, Absent):
        del written[key]
    else:
        written[key] = value
    return written


ROWS: Final = KeyedPut(KeyedBinding("rows", _rows_by_key, "object"), dict, _row_put)
STAGE: Final = "20-spoke1-css-automation"


def test_a_keyed_put_writes_every_key_but_the_held_ones() -> None:
    rows: Rows = {"kept": 1, "changed": 2, "removed": 3, "held": "relay"}
    wanted = {"kept": 1, "changed": 20, "added": 4, "held": 9}
    assert ROWS.put(rows, wanted, desired_at(STAGE)) == {
        "kept": 1,
        "changed": 20,
        "added": 4,
        "held": "relay",
    }


def test_a_keyed_put_leaves_a_held_key_absent_from_the_value() -> None:
    rows: Rows = {"held": "relay", "removed": 3}
    assert ROWS.put(rows, {}, desired_at(STAGE)) == {"held": "relay"}


def test_a_keyed_put_refuses_a_field_held_whole() -> None:
    whole = KeyedPut(
        KeyedBinding[Rows, int]("rows", lambda _r, _n: Unrepresentable("x"), "object"),
        dict,
        _row_put,
    )
    with pytest.raises(PutError, match="rows: the read holds it: x"):
        whole.put({}, {"a": 1}, desired_at(STAGE))
