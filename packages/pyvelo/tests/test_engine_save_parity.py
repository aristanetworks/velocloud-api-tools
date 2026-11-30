import os
from typing import Any

import pytest
from engine_replay_support import (
    PARITY_GOLDEN,
    REASONS,
    Replay,
    corpus,
    differences,
    digest,
    golden_lines,
    header_of,
    load,
    record,
    replay_lines,
)

CASES = [load(path) for path in corpus()]
NODEIDS = {case.nodeid for case in CASES}


@pytest.mark.parametrize("replay", CASES, ids=lambda replay: replay.nodeid)
async def test_a_replayed_save_differs_as_the_golden_records(
    replay: Replay, monkeypatch: pytest.MonkeyPatch
) -> None:
    lines = await replay_lines(replay, monkeypatch)
    if os.environ.get("PYVELO_RECORD_SAVES") == "1":
        record(replay, lines, NODEIDS)
        return
    held = [line for line in golden_lines() if line.split("\t")[0] == replay.nodeid]
    assert sorted(line.text() for line in lines) == sorted(held)


def test_the_golden_names_only_replayed_saves_and_counts_its_lines() -> None:
    lines = golden_lines()
    assert {line.split("\t")[0] for line in lines} <= NODEIDS
    assert {line.split("\t")[4] for line in lines} <= set(REASONS)
    assert PARITY_GOLDEN.read_text().splitlines()[0] == header_of(lines)
    assert lines == sorted(lines)


def test_every_save_of_the_corpus_is_one_firewall_or_qos_update() -> None:
    for case in CASES:
        assert case.module in {"firewall", "QOS"}
        assert {write["method"] for write in case.writes} == {
            "configuration/updateConfigurationModule"
        }


def _data(**segments: Any) -> dict[str, Any]:
    return {"segments": [{"segment": {"name": "G"}, "outbound": segments["rules"]}]}


def test_a_changed_value_is_found_with_the_rule_it_is_in() -> None:
    old = _data(rules=[{"name": "a", "action": "allow"}])
    new = _data(rules=[{"name": "a", "action": "deny"}])
    (found,) = differences(old, new, old)
    assert (found.path, found.kind, found.old, found.new) == (
        "segments[G].outbound[a].action",
        "changed",
        "allow",
        "deny",
    )
    assert found.under_added is None


def test_a_key_left_out_of_an_added_rule_is_found_under_that_rule() -> None:
    stored = _data(rules=[{"name": "a"}])
    old = _data(rules=[{"name": "a"}, {"name": "b", "comments": None}])
    new = _data(rules=[{"name": "a"}, {"name": "b"}])
    (found,) = differences(old, new, stored)
    assert (found.path, found.kind) == ("segments[G].outbound[b].comments", "missing")
    assert found.under_added == "segments[G].outbound[b]"
    assert not found.stored_has


def test_a_rule_the_old_pipeline_left_out_is_a_missing_item() -> None:
    stored = _data(rules=[{"name": "a"}, {"name": "b"}])
    old = _data(rules=[{"name": "a"}])
    new = _data(rules=[{"name": "a"}, {"name": "b"}])
    (found,) = differences(old, new, stored)
    assert (found.path, found.kind) == ("segments[G].outbound[b]", "added")
    assert found.stored_has


def test_a_different_order_is_a_difference() -> None:
    stored = _data(rules=[{"name": "a"}, {"name": "b"}])
    old = _data(rules=[{"name": "a"}, {"name": "b"}])
    new = _data(rules=[{"name": "b"}, {"name": "a"}])
    (found,) = differences(old, new, stored)
    assert (found.kind, found.old, found.new) == (
        "order",
        ["a", "b"],
        ["b", "a"],
    )


def test_a_digest_tells_two_changes_apart() -> None:
    assert digest("a", 1) != digest("a", 2)
    assert digest("a", 1) == digest("a", 1)
