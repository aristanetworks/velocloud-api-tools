"""A payload that changes a fixed part of the QoS ``defaults`` is refused.

It is refused whatever made the change.
"""

import copy
from typing import Any

from pydantic import MISSING
from pyvelo.client.models.configuration.qos.root import QosData
from pyvelo.core.fixed_list import fixed_list_violations
from pyvelo.core.path import Path
from segment_helpers import GLOBAL, GUEST, qos_entry

DEFAULTS = 'segments["Guest"].defaults'
FIRST = f'{DEFAULTS}["Default-Internet-UDP"]'


def data(*entries: dict[str, Any]) -> dict[str, Any]:
    return {"segments": list(entries)}


def guest_defaults(payload: dict[str, Any]) -> list[dict[str, Any]]:
    (entry,) = payload["segments"]
    return entry["defaults"]


def violations(
    baseline: dict[str, Any], payload: dict[str, Any]
) -> list[tuple[Path, str]]:
    return fixed_list_violations(QosData, baseline, payload)


def test_untouched_defaults_pass() -> None:
    baseline = data(qos_entry(GUEST))
    assert violations(baseline, copy.deepcopy(baseline)) == []


def test_an_action_change_passes() -> None:
    baseline = data(qos_entry(GUEST))
    payload = copy.deepcopy(baseline)
    guest_defaults(payload)[0]["action"]["routeType"] = "gateway"
    guest_defaults(payload)[3]["action"] = {"changed": True}
    assert violations(baseline, payload) == []


def test_a_match_change_is_refused_at_the_rule() -> None:
    baseline = data(qos_entry(GUEST))
    payload = copy.deepcopy(baseline)
    guest_defaults(payload)[0]["match"]["proto"] = 99
    [(path, reason)] = violations(baseline, payload)
    assert path == Path.parse(FIRST)
    assert "match" in reason


def test_a_removed_rule_is_refused() -> None:
    baseline = data(qos_entry(GUEST))
    payload = copy.deepcopy(baseline)
    del guest_defaults(payload)[1]
    assert violations(baseline, payload) == [
        (Path.parse(DEFAULTS), "an item added, removed, renamed or moved")
    ]


def test_a_reordered_list_is_refused() -> None:
    baseline = data(qos_entry(GUEST))
    payload = copy.deepcopy(baseline)
    rules = guest_defaults(payload)
    rules[0], rules[1] = rules[1], rules[0]
    assert violations(baseline, payload) == [
        (Path.parse(DEFAULTS), "an item added, removed, renamed or moved")
    ]


def test_a_renamed_rule_is_refused() -> None:
    baseline = data(qos_entry(GUEST))
    payload = copy.deepcopy(baseline)
    guest_defaults(payload)[2]["name"] = "Renamed"
    assert [p for p, _ in violations(baseline, payload)] == [Path.parse(DEFAULTS)]


def test_a_list_gone_is_refused() -> None:
    baseline = data(qos_entry(GUEST))
    payload = data(qos_entry(GUEST, defaults=MISSING))
    assert violations(baseline, payload) == [(Path.parse(DEFAULTS), "the list is gone")]


def test_a_list_built_where_there_was_none_is_refused() -> None:
    baseline = data(qos_entry(GUEST, defaults=MISSING))
    payload = data(qos_entry(GUEST))
    assert violations(baseline, payload) == [
        (Path.parse(DEFAULTS), "a list built where there was none")
    ]


def test_a_new_segment_with_defaults_is_refused() -> None:
    baseline = data(qos_entry(GLOBAL))
    payload = data(qos_entry(GLOBAL), qos_entry(GUEST))
    assert violations(baseline, payload) == [
        (Path.parse(DEFAULTS), "a list built where there was none")
    ]


def test_no_list_on_either_side_passes() -> None:
    for empty in (MISSING, None):
        baseline = data(qos_entry(GUEST, defaults=empty))
        assert violations(baseline, copy.deepcopy(baseline)) == []
    assert (
        violations(
            data(qos_entry(GUEST, defaults=MISSING)),
            data(qos_entry(GUEST, defaults=None)),
        )
        == []
    )


def test_an_edit_to_the_rules_beside_the_defaults_passes() -> None:
    baseline = data(qos_entry(GUEST))
    payload = copy.deepcopy(baseline)
    payload["segments"][0]["rules"].append({"name": "new"})
    assert violations(baseline, payload) == []


def test_items_pair_by_key_so_a_segment_moved_in_its_list_passes() -> None:
    baseline = data(qos_entry(GLOBAL), qos_entry(GUEST))
    payload = data(*reversed(baseline["segments"]))
    assert violations(baseline, copy.deepcopy(payload)) == []


# --- through plan_module ----------------------------------------------------


# --- the edge layer has no `defaults` ------------------------------------------
