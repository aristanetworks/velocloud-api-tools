# ruff: noqa: E402 (skipped before it imports what the switch removed)
import pytest

pytest.skip(reason="ported in the switch", allow_module_level=True)

import copy
from collections.abc import Mapping, Sequence
from typing import Any, Final

import engine_replay_support as support
import engine_save_parity
import pytest
from engine_replay_support import (
    ORDER,
    REASONS,
    Capture,
    Difference,
    differences,
    digest,
    golden_lines,
    header_of,
    lines_of,
    patch_sets,
    touches,
)
from engine_save_support import EDGE_ID, MODULE_IDS, world
from pyvelo.config import PatchError
from pyvelo.config.pipeline import ConfigPipeline
from pyvelo.engine.diff import Edit
from pyvelo.engine.findings import Finding
from pyvelo.engine.paths import Path
from pyvelo.engine.places import Scope, root_place
from pyvelo.engine.roles import RoleEdit
from pyvelo.engine.schedule import Plan, SimState, schedule
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.testing import network_segment_wire
from refs_helpers import CONFIG
from tracked_pointers import states_of, tracked_and_read

NODE = "tests/test_hook.py::test_hook"


def _found(old: Any, new: Any, stored: Any) -> list[Difference]:
    where = root_place(schema_of(MODULE_ROOTS["firewall"]))
    return list(
        differences(old, new, stored, where=where, scope=Scope("edge", "firewall"))
    )


def _data(**segments: Any) -> dict[str, Any]:
    return {"segments": [{"segment": {"name": "G"}, "outbound": segments["rules"]}]}


def test_a_changed_value_is_found_with_the_rule_it_is_in() -> None:
    old: Any = _data(rules=[{"name": "a", "action": "allow"}])
    new = _data(rules=[{"name": "a", "action": "deny"}])
    (found,) = _found(old, new, old)
    assert (found.path, found.kind, found.old, found.new) == (
        "segments[G].outbound[a].action",
        "changed",
        "allow",
        "deny",
    )
    assert found.under_added is None


def test_a_key_left_out_of_an_added_rule_is_found_under_that_rule() -> None:
    stored = _data(rules=[{"name": "a"}])
    old: Any = _data(rules=[{"name": "a"}, {"name": "b", "comments": None}])
    new = _data(rules=[{"name": "a"}, {"name": "b"}])
    (found,) = _found(old, new, stored)
    assert (found.path, found.kind) == ("segments[G].outbound[b].comments", "missing")
    assert found.under_added == "segments[G].outbound[b]"
    assert not found.stored_has


def test_a_rule_the_old_pipeline_left_out_is_a_missing_item() -> None:
    stored = _data(rules=[{"name": "a"}, {"name": "b"}])
    old: Any = _data(rules=[{"name": "a"}])
    new = _data(rules=[{"name": "a"}, {"name": "b"}])
    (found,) = _found(old, new, stored)
    assert (found.path, found.kind) == ("segments[G].outbound[b]", "added")
    assert found.stored_has


def test_a_different_order_is_a_difference() -> None:
    stored = _data(rules=[{"name": "a"}, {"name": "b"}])
    old: Any = _data(rules=[{"name": "a"}, {"name": "b"}])
    new = _data(rules=[{"name": "b"}, {"name": "a"}])
    (found,) = _found(old, new, stored)
    assert (found.kind, found.old, found.new) == (
        "order",
        ["a", "b"],
        ["b", "a"],
    )


def test_a_renamed_rule_is_paired_with_its_stored_rule_and_is_not_added() -> None:
    stored = _data(rules=[{"name": "a", "ruleLogicalId": "x"}])
    old: Any = _data(rules=[{"name": "z", "ruleLogicalId": "x", "comments": None}])
    new = _data(rules=[{"name": "z", "ruleLogicalId": "x"}])
    (found,) = _found(old, new, stored)
    assert (found.path, found.kind) == ("segments[G].outbound[z].comments", "missing")
    assert found.under_added is None


def test_a_digest_tells_two_changes_apart() -> None:
    assert digest("a", 1) != digest("a", 2)
    assert digest("a", 1) == digest("a", 1)


def _difference(*steps: str, kind: str = "changed") -> Difference:
    return Difference(steps, kind, 1, 2, None, stored_has=True)


def test_a_patch_in_python_names_sets_the_wire_keys_of_the_request() -> None:
    old: Any = {"segments": [{"segment": {"name": "Guest"}, "rules": []}]}
    document: Any = {
        "segments": {
            "guest": {
                "rules": {"x": {"_op": "add", "match": {"destination_port_low": 2}}}
            }
        }
    }
    found = patch_sets("QOS", document, old, None)
    assert (
        "_update",
        "data",
        "segments",
        "[Guest]",
        "rules",
        "[x]",
        "match",
        "dport_low",
    ) in found
    assert ("_update", "data", "segments", "[Guest]", "rules", "[x]", "name") in found


def test_a_patch_names_a_stored_rule_by_its_place_and_a_delete_sets_the_rule() -> None:
    old: Any = {
        "segments": [
            {"segment": {"name": "G"}, "outbound": [{"name": "a"}, {"name": "b"}]}
        ]
    }
    document: Any = {
        "segments": {
            "G": {"outbound": {"#1": {"logging_enabled": True}, "a": {"_op": "delete"}}}
        }
    }
    found = patch_sets("firewall", document, old, old)
    base = ("_update", "data", "segments", "[G]", "outbound")
    assert (*base, "[b]", "loggingEnabled") in found
    assert (*base, "[a]") in found


def test_a_position_in_a_patch_sets_the_order_of_its_list_only() -> None:
    old: Any = {
        "segments": [
            {"segment": {"name": "G"}, "outbound": [{"name": "a"}, {"name": "b"}]}
        ]
    }
    document: Any = {"segments": {"G": {"outbound": {"b": {"_position": "first"}}}}}
    (found,) = patch_sets("firewall", document, old, old)
    assert found[-1] == ORDER
    order = _difference(*found, kind="order")
    assert touches([found], order)
    assert not touches([found], _difference(*found[:-1], "[a]", "name"))


def test_a_difference_at_a_key_the_patch_sets_touches_it_and_another_does_not() -> None:
    sets = [("_update", "data", "segments", "[G]", "outbound", "[a]", "action")]
    inside = _difference(
        "_update",
        "data",
        "segments",
        "[G]",
        "outbound",
        "[a]",
        "action",
        "allow_or_deny",
    )
    beside = _difference(
        "_update", "data", "segments", "[G]", "outbound", "[a]", "comments"
    )
    above = _difference("_update", "data", "segments", "[G]", "outbound", "[a]")
    assert touches(sets, inside)
    assert touches(sets, above)
    assert not touches(sets, beside)


def _capture(stored: dict[str, Any], old: dict[str, Any]) -> Capture:
    row = {"id": 1, "name": "firewall", "data": stored, "version": "v"}
    capture = Capture(NODE)
    capture.target = {"layer": "edge"}
    capture.snapshot = {"rows": [[1, row]]}
    capture.first = {
        "method": "configuration/updateConfigurationModule",
        "params": {"id": 1, "version": "v", "_update": {"data": old}},
    }
    return capture


def _request(data: dict[str, Any]) -> list[dict[str, Any]]:
    params = {"id": 1, "version": "v", "_update": {"data": data}}
    return [{"method": "configuration/updateConfigurationModule", "params": params}]


def _outbound(*rules: dict[str, Any]) -> dict[str, Any]:
    return {"segments": [{"segment": {"name": "G"}, "outbound": list(rules)}]}


def _reasons(
    stored: dict[str, Any], old: dict[str, Any], new: dict[str, Any], document: Any
) -> list[tuple[str, str]]:
    lines = lines_of(_capture(stored, old), "firewall", _request(new), [document])
    return [(line.path, line.reason) for line in lines]


def test_a_key_the_patch_sets_that_the_slice_changes_is_a_slice_defect() -> None:
    stored = _outbound({"name": "a", "action": {"allow_or_deny": "allow"}})
    old: Any = _outbound({"name": "a", "action": {"allow_or_deny": "deny"}})
    new = _outbound({"name": "a", "action": {"allow_or_deny": "allow"}})
    document: Any = {
        "segments": {"G": {"outbound": {"a": {"action": {"allow_or_deny": "deny"}}}}}
    }
    assert _reasons(stored, old, new, document) == [
        ("data.segments[G].outbound[a].action.allow_or_deny", "slice_defect")
    ]


def test_a_key_the_patch_sets_that_the_slice_leaves_out_is_a_slice_defect() -> None:
    stored = _outbound({"name": "a"})
    old: Any = _outbound({"name": "a", "comments": "x"})
    new = _outbound({"name": "a"})
    document: Any = {"segments": {"G": {"outbound": {"a": {"comments": "x"}}}}}
    assert _reasons(stored, old, new, document) == [
        ("data.segments[G].outbound[a].comments", "slice_defect")
    ]


def test_a_key_of_an_added_rule_that_the_patch_sets_is_not_a_template_row() -> None:
    stored = _outbound()
    old: Any = _outbound({"name": "a", "match": {"sip": "1.1.1.1"}})
    new = _outbound({"name": "a", "match": {"sip": "any", "ssm": "255.255.255.255"}})
    document: Any = {
        "segments": {
            "G": {"outbound": {"a": {"_op": "add", "match": {"sip": "1.1.1.1"}}}}
        }
    }
    assert sorted(_reasons(stored, old, new, document)) == [
        ("data.segments[G].outbound[a]", "template"),
        ("data.segments[G].outbound[a].match.sip", "slice_defect"),
    ]


def test_a_key_the_slice_adds_to_an_added_rule_beside_the_patch_is_a_template_row() -> (
    None
):
    stored = _outbound()
    old: Any = _outbound({"name": "a"})
    new = _outbound({"name": "a", "loggingEnabled": False})
    document: Any = {"segments": {"G": {"outbound": {"a": {"_op": "add"}}}}}
    assert _reasons(stored, old, new, document) == [
        ("data.segments[G].outbound[a]", "template")
    ]


def test_a_key_of_an_added_rule_that_its_template_does_not_hold_is_a_slice_defect() -> (
    None
):
    stored = _outbound()
    old: Any = _outbound({"name": "a"})
    new = _outbound({"name": "a", "bogus": 1})
    document: Any = {"segments": {"G": {"outbound": {"a": {"_op": "add"}}}}}
    assert _reasons(stored, old, new, document) == [
        ("data.segments[G].outbound[a].bogus", "slice_defect")
    ]


def test_a_rule_in_an_added_segment_is_compared_with_the_template_of_a_rule() -> None:
    stored: Any = {"segments": []}
    old: Any = _outbound({"name": "a", "match": {"ssm": "any"}})
    new = _outbound({"name": "a", "match": {"ssm": "255.255.255.255"}})
    document: Any = {"segments": {"G": {"outbound": {"a": {"_op": "add"}}}}}
    assert _reasons(stored, old, new, document) == [("data.segments[G]", "template")]


def test_a_rule_new_to_a_list_value_sets_only_the_keys_it_states() -> None:
    stored = _outbound()
    old: Any = _outbound(
        {"name": "a", "match": {"sip": "1.1.1.1"}},
        {"name": "b", "match": {"sip": "1.1.1.1", "vlan": 5}},
    )
    new = _outbound(
        {"name": "a", "match": {"sip": "1.1.1.1", "ssm": "255.255.255.255"}},
        {"name": "b", "match": {"sip": "2.2.2.2"}},
    )
    stated: Any = [
        {"name": "a", "match": {"sip": "1.1.1.1"}},
        {"name": "b", "match": {"sip": "1.1.1.1"}},
    ]
    document: Any = {"segments": {"G": {"outbound": stated}}}
    assert sorted(_reasons(stored, old, new, document)) == [
        ("data.segments[G].outbound[a]", "template"),
        ("data.segments[G].outbound[b]", "old_accident"),
        ("data.segments[G].outbound[b].match.sip", "slice_defect"),
    ]


def test_a_value_other_than_the_templates_at_a_template_key_is_a_slice_defect() -> None:
    stored: Any = {"segments": []}
    old: Any = _outbound({"name": "a", "match": {"ssm": "any"}})
    new = _outbound({"name": "a", "match": {"ssm": "10.0.0.1"}})
    document: Any = {"segments": {"G": {"outbound": {"a": {"_op": "add"}}}}}
    assert _reasons(stored, old, new, document) == [
        ("data.segments[G].outbound[a].match.ssm", "slice_defect")
    ]


def test_nothing_under_an_empty_object_of_the_template_is_a_template_row() -> None:
    route = ("_update", "data", "segments", "[G]", "rules", "[x]", "action")
    route = (*route, "edge2EdgeRouteAction", "routeCfg")
    added = "_update.data.segments[G].rules[x]"
    inside = Difference(
        (*route, "bypassGateway"), "added", None, 5, added, stored_has=False
    )
    at = Difference(route, "added", None, {}, added, stored_has=False)
    assert not support.in_template("QOS", inside)
    assert support.in_template("QOS", at)


def test_a_key_the_old_pipeline_fills_that_nothing_holds_is_an_old_accident() -> None:
    stored = _outbound({"name": "a"})
    old: Any = _outbound({"name": "a", "comments": None})
    new = _outbound({"name": "a"})
    document: Any = {"segments": {"G": {"outbound": {"a": {"logging_enabled": True}}}}}
    assert _reasons(stored, old, new, document) == [
        ("data.segments[G].outbound[a]", "old_accident")
    ]


def test_a_save_the_slice_does_not_send_is_a_slice_defect() -> None:
    capture = _capture(_outbound(), _outbound())
    (line,) = lines_of(capture, "firewall", [], [{}])
    assert (line.path, line.reason) == ("requests", "slice_defect")


def test_the_golden_counts_its_lines_sorts_them_and_names_known_reasons() -> None:
    lines = golden_lines()
    held = support.PARITY_GOLDEN.read_text().splitlines()[0]
    assert held == header_of(lines)
    assert lines == sorted(lines)
    assert {line.split("\t")[4] for line in lines} <= set(REASONS) - {"not_replayable"}


def test_a_report_lists_a_line_outside_the_golden_and_a_golden_line_not_produced(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    known = f"{NODE}\tfirewall\tedge\ta\ttemplate\t1"
    gone = f"{NODE}\tfirewall\tedge\tb\ttemplate\t2"
    new = f"{NODE}\tfirewall\tedge\tc\tslice_defect\t3"
    skipped = f"{NODE}\tfirewall\tedge\t-\tnot_replayable\tseveral"
    monkeypatch.setattr(engine_save_parity, "golden_lines", lambda: [known, gone])
    report = engine_save_parity.report_of(
        {NODE: [known, new], "n::t": [skipped], "q::t": []},
        ["x::y\tz"],
        unfiltered=False,
    )
    assert report["unfiltered"] is False
    assert report["unlisted"] == [new]
    assert report["golden_stale"] == [gone, "x::y\tz"]
    assert report["not_replayable"] == [skipped]
    assert report["counts"] == {
        "saves": 3,
        "equal": 1,
        "unlisted": 1,
        "golden_stale": 2,
        "lines:not_replayable": 1,
        "lines:slice_defect": 1,
        "lines:template": 1,
    }


async def _saved(
    monkeypatch: pytest.MonkeyPatch,
    *patches: tuple[str, dict[str, Any]],
    layer: str = "edge",
) -> Capture:
    monkeypatch.setattr(engine_save_parity, "SEEN", {})
    capture = Capture(NODE)
    engine_save_parity.watch(capture, monkeypatch)
    pipeline = ConfigPipeline(world())
    state = await (
        pipeline.load(EDGE_ID) if layer == "edge" else pipeline.load_profile(CONFIG)
    )
    for module, patch in patches:
        _ = await pipeline.apply(state, module=module, patch=patch)
    _ = await pipeline.save(state)
    return capture


CHANGED = {
    "segments": {
        "Global Segment": {"outbound": {"b": {"action": {"allow_or_deny": "deny"}}}}
    }
}
RULE_VALUE = {
    "segments": {"Global Segment": {"rules": {"web": {"match": {"dscp": 5}}}}}
}


async def test_a_save_the_slice_repeats_request_for_request_leaves_no_line(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    capture = await _saved(monkeypatch, ("firewall", CHANGED))
    engine_save_parity.finish(capture)
    assert engine_save_parity.SEEN == {NODE: []}


@pytest.mark.parametrize("module", ["business_policy", "QOS"])
async def test_a_business_policy_save_is_replayed_under_either_module_name(
    module: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    capture = await _saved(monkeypatch, (module, RULE_VALUE), layer="profile")
    engine_save_parity.finish(capture)
    assert engine_save_parity.SEEN == {NODE: []}


def test_a_hub_the_store_holds_no_stack_for_is_read_on_the_profile_under_save() -> None:
    client = world()
    client.store.stacks.clear()
    capture = Capture(NODE, target={"layer": "profile", "profile_config_id": CONFIG})
    support.hubs_on_the_profile(capture, client)
    assert client.store.stacks == {None: (CONFIG, CONFIG)}


def _call(hub: int) -> dict[str, Any]:
    return {"method": "edge/enableEdgeForEdgeHub", "params": {"id": hub}}


@pytest.mark.parametrize("raised", [None, "ConfigConflictError"])
def test_a_request_past_the_old_saves_last_write_is_not_replayable_when_it_raised(
    raised: str | None,
) -> None:
    capture = Capture(NODE, target={"layer": "profile"}, snapshot={"rows": []})
    capture.writes = [_call(31)]
    capture.raised = raised
    lines = support.all_lines(capture, [_call(31), _call(32)], {})
    who = "edge/enableEdgeForEdgeHub(32, None)#1"
    note = (
        f"sent: {who}"
        if raised is None
        else f"the old save raised {raised} before {who}"
    )
    reason = "slice_defect" if raised is None else "not_replayable"
    assert [(line.module, line.path, line.reason, line.note) for line in lines] == [
        ("hub_roles", "requests", reason, note)
    ]


def test_a_first_write_that_is_not_a_firewall_or_qos_update_is_not_replayed() -> None:
    capture = Capture(NODE)
    capture.snapshot = {}
    capture.saving = 1
    capture.first = {"method": "configuration/insertConfigurationModule", "params": {}}
    capture.first_module = "firewall"
    engine_save_parity.SEEN.clear()
    engine_save_parity.finish(capture)
    assert engine_save_parity.SEEN == {}


async def test_two_patches_before_the_first_save_are_not_replayable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    capture = await _saved(
        monkeypatch, ("firewall", CHANGED), ("firewall", {"firewall_enabled": False})
    )
    engine_save_parity.finish(capture)
    (line,) = engine_save_parity.SEEN[NODE]
    assert line.split("\t")[4:] == [
        "not_replayable",
        "several patches were applied before the save",
    ]


async def test_a_state_that_is_not_what_the_store_holds_is_not_replayable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(engine_save_parity, "SEEN", {})
    capture = Capture(NODE)
    engine_save_parity.watch(capture, monkeypatch)
    client = world()
    pipeline = ConfigPipeline(client)
    state = await pipeline.load(EDGE_ID)
    row = client.store.rows[MODULE_IDS[("edge", "firewall")]]
    row["data"] = {**row["data"], "extra": 1}
    _ = await pipeline.apply(state, module="firewall", patch=CHANGED)
    _ = await pipeline.save(state)
    engine_save_parity.finish(capture)
    (line,) = engine_save_parity.SEEN[NODE]
    assert line.split("\t")[4:] == [
        "not_replayable",
        "the saved state is not what the store holds",
    ]


async def test_a_refused_patch_before_the_save_is_left_out_of_the_replay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(engine_save_parity, "SEEN", {})
    capture = Capture(NODE)
    engine_save_parity.watch(capture, monkeypatch)
    pipeline = ConfigPipeline(world())
    state = await pipeline.load(EDGE_ID)
    with pytest.raises(PatchError):
        _ = await pipeline.apply(state, module="firewall", patch={"no_such_key": 1})
    _ = await pipeline.apply(state, module="firewall", patch=CHANGED)
    _ = await pipeline.save(state)
    engine_save_parity.finish(capture)
    assert engine_save_parity.SEEN == {NODE: []}


async def test_a_patch_applied_after_the_first_save_is_not_part_of_the_replay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(engine_save_parity, "SEEN", {})
    capture = Capture(NODE)
    engine_save_parity.watch(capture, monkeypatch)
    pipeline = ConfigPipeline(world())
    state = await pipeline.load(EDGE_ID)
    _ = await pipeline.apply(state, module="firewall", patch=CHANGED)
    _ = await pipeline.save(state)
    _ = await pipeline.apply(
        state, module="firewall", patch={"firewall_enabled": False}
    )
    _ = await pipeline.save(state)
    engine_save_parity.finish(capture)
    assert engine_save_parity.SEEN == {NODE: []}


async def test_a_request_the_slice_changes_is_a_slice_defect_in_the_replay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    capture = await _saved(monkeypatch, ("firewall", CHANGED))
    real = support.writes_of

    def changed(client: Any) -> list[dict[str, Any]]:
        sent: Any = copy.deepcopy(real(client))
        for item in sent[0]["params"]["_update"]["data"]["segments"][0]["outbound"]:
            if item["name"] == "b":
                item["action"]["allow_or_deny"] = "allow"
        return sent

    monkeypatch.setattr(support, "writes_of", changed)
    engine_save_parity.finish(capture)
    (line,) = engine_save_parity.SEEN[NODE]
    fields = line.split("\t")
    assert fields[3:5] == [
        "data.segments[Global Segment].outbound[b].action.allow_or_deny",
        "slice_defect",
    ]


def test_a_record_refusal_for_a_segment_not_served_is_not_replayable_first() -> None:
    capture = Capture("t")
    found = Finding(
        Path(()),
        Path(()),
        "record",
        "refusal",
        {"record": "segment", "segment": "Guest"},
    )
    dump: Any = {"deviceSettings": {"segments": []}}
    assert support.refused_lines(capture, [found], dump, []) == [
        ("not_replayable", "the harness serves no segment Guest")
    ]
    other = Finding(Path(()), Path(()), "server_owned", "refusal", {})
    assert support.refused_lines(capture, [other], dump, []) == [
        ("slice_defect", "wire-dump document: server_owned")
    ]


def test_a_segment_the_old_save_was_served_is_served_to_the_replay() -> None:
    capture = Capture("t", snapshot={"rows": []})
    guest = network_segment_wire("Guest", 2, object_id=502)
    capture.segments = [guest]
    served = support.served_of(capture)
    assert [(s.name, s.data.segment_id, s.id_) for s in served] == [
        ("Global Segment", 0, 1000),
        ("Guest", 2, 502),
    ]


def _version(step: int) -> Any:
    return {"_placeholder": ["version", step]}


def test_a_version_placeholder_binds_only_to_the_version_its_step_answered() -> None:
    def answered(step: int) -> Any:
        return {0: "v2"}.get(step)

    old: Any = {"id": 10, "version": "v2"}
    assert support._bound({"id": 10, "version": _version(0)}, old, {}, answered) == old  # pyright: ignore[reportPrivateUsage] (the binding alone)
    read: Any = {"id": 10, "version": "v1"}
    assert support._bound({"id": 10, "version": _version(0)}, read, {}, answered) == {  # pyright: ignore[reportPrivateUsage] (the binding alone)
        "id": 10,
        "version": _version(0),
    }


def test_a_version_placeholder_naming_several_steps_binds_to_the_last_of_them() -> None:
    def answered(step: int) -> Any:
        return {0: "v2", 2: "v4"}.get(step)

    several: Any = {"_placeholder": ["version", 0, 2]}
    old: Any = {"id": 10, "version": "v4"}
    assert support._bound({"id": 10, "version": several}, old, {}, answered) == old  # pyright: ignore[reportPrivateUsage] (the binding alone)
    early: Any = {"id": 10, "version": "v2"}
    assert support._bound({"id": 10, "version": several}, early, {}, answered) == {  # pyright: ignore[reportPrivateUsage] (the binding alone)
        "id": 10,
        "version": several,
    }


def test_only_a_version_the_old_request_lacks_is_dropped() -> None:
    def answered(_: int) -> Any:
        return None

    made: Any = {"_placeholder": ["answer", 0, "id"]}
    new: Any = {"id": 10, "version": _version(0), "configurationId": made}
    assert support._bound(new, {"id": 10}, {}, answered) == {  # pyright: ignore[reportPrivateUsage] (the binding alone)
        "id": 10,
        "configurationId": made,
    }


def test_a_version_after_a_write_is_its_answer_and_after_a_call_the_one_read() -> None:
    call, write = "edge/enableEdgeForEdgeHub", support.UPDATE
    requests = [
        support._Request("call#1", call, {}),  # pyright: ignore[reportPrivateUsage] (the binding alone)
        support._Request("ds#1", write, {"id": 10}),  # pyright: ignore[reportPrivateUsage] (the binding alone)
    ]
    capture = Capture(
        "t",
        snapshot={"rows": [[10, {"id": 10, "version": "v1"}]]},
        answers=[(0, {}), (None, {}), (1, {10: "v2"})],
    )
    versions = support._Versions(capture, requests, requests)  # pyright: ignore[reportPrivateUsage] (the binding alone)
    assert (versions.after(0, 10), versions.after(1, 10)) == ("v1", "v2")


REPLAYED: Final = (
    ((("firewall", CHANGED),), "edge"),
    ((("business_policy", RULE_VALUE),), "profile"),
    ((("QOS", RULE_VALUE),), "profile"),
    ((("firewall", CHANGED),), "profile"),
)


async def test_the_tracked_pointers_equal_the_pointers_read_on_every_replayed_save(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    compared: list[bool] = []
    planned: list[Plan] = []

    def watched(
        pending: Mapping[str, tuple[Edit, ...]],
        roles: Sequence[RoleEdit],
        state: SimState,
        **given: Any,
    ) -> Plan:
        plan = schedule(pending, roles, state, **given)
        planned.append(plan)
        found = tracked_and_read(pending, roles, states_of(state, plan))
        compared.extend(tracked == read for tracked, read in found)
        return plan

    monkeypatch.setattr("pyvelo.engine.configuration.schedule", watched)
    for patches, layer in REPLAYED:
        engine_save_parity.finish(await _saved(monkeypatch, *patches, layer=layer))
    assert len(planned) == len(REPLAYED)
    assert compared
    assert all(compared)
