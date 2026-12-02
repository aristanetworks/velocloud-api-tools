import copy
import json
import os
from collections import Counter
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import httpx
import pytest
from engine_replay_support import (
    MODULES,
    PARITY_GOLDEN,
    UPDATE,
    Applied,
    Capture,
    golden_lines,
    header_of,
    replay,
    rows_text,
    snapshot_of,
)
from pyvelo.config.pipeline import ConfigPipeline
from pyvelo.config.state import ConfigState
from pyvelo.testing import ModuleStore
from write_methods import is_write

if TYPE_CHECKING:
    from pyvelo.engine.annotations import Json

PRISTINE = ModuleStore.__call__
SEEN: dict[str, list[str]] = {}
COLLECTED: set[str] = set()


def updating() -> bool:
    return os.environ.get("PYVELO_UPDATE_GOLDEN") == "1"


def _target_of(state: ConfigState) -> dict[str, Any]:
    context = state.resolver_context
    edge = state.edge_config
    return {
        "layer": state.target_type,
        "edge_config_id": None if edge is None else edge.id_,
        "profile_config_id": state.profile_config.id_,
        "enterprise_id": context.enterprise_id,
        "edge_id": context.edge_id,
    }


def _text(value: object) -> str:
    return json.dumps(value, sort_keys=True, default=str)


def _held(state: ConfigState, store: ModuleStore, module: object) -> bool:
    found = state.find_module(str(module))
    row = None if found is None else store.rows.get(found.id_)
    if found is None or row is None:
        return True
    return _text(found.raw_data) == _text(row.get("data"))


def watch(capture: Capture, monkeypatch: pytest.MonkeyPatch) -> None:
    original_call = ModuleStore.__call__
    original_apply = ConfigPipeline.apply
    original_save = ConfigPipeline.save
    saving: list[int] = []
    stores: list[ModuleStore] = []

    def called(self: ModuleStore, http_request: httpx.Request) -> httpx.Response:
        body = json.loads(http_request.content)
        method = cast("str", body["method"])
        if is_write(method) and capture.first is None and self in stores:
            params = body.get("params") or {}
            row = self.rows.get(cast("int", params.get("id")))
            capture.first = {"method": method, "params": copy.deepcopy(params)}
            capture.first_module = None if row is None else row.get("name")
            capture.stored_changed = capture.rows_before != rows_text(self)
            capture.saving = saving[-1] if saving else None
        return original_call(self, http_request)

    async def applied(
        self: ConfigPipeline, state: ConfigState, **kwargs: Any
    ) -> ConfigState:
        store = getattr(self._client, "store", None)  # pyright: ignore[reportPrivateUsage]
        if isinstance(store, ModuleStore) and not stores:
            stores.append(store)
            capture.snapshot = snapshot_of(store)
            capture.rows_before = rows_text(store)
            capture.target = _target_of(state)
        held = not isinstance(store, ModuleStore) or _held(
            state, store, kwargs.get("module")
        )
        try:
            patch = json.loads(json.dumps(kwargs.get("patch")))
            unserializable = False
        except TypeError:
            patch, unserializable = None, True
        entry = Applied(
            state=id(state),
            module=str(kwargs.get("module")),
            segment=kwargs.get("segment"),
            path=None if kwargs.get("path") is None else str(kwargs["path"]),
            patch=patch,
            unserializable=unserializable,
            after_write=True,
            held=held,
        )
        capture.applies.append(entry)
        try:
            result = await original_apply(self, state, **kwargs)
        except BaseException:
            entry.raised = True
            entry.after_write = capture.first is not None
            raise
        entry.after_write = capture.first is not None
        return result

    async def saved(
        self: ConfigPipeline, state: ConfigState, *args: Any, **kwargs: Any
    ) -> Any:
        saving.append(id(state))
        try:
            return await original_save(self, state, *args, **kwargs)
        finally:
            _ = saving.pop()

    monkeypatch.setattr(ModuleStore, "__call__", called)
    monkeypatch.setattr(ConfigPipeline, "apply", applied)
    monkeypatch.setattr(ConfigPipeline, "save", saved)


def qualifies(capture: Capture) -> bool:
    return (
        capture.first is not None
        and capture.snapshot is not None
        and capture.saving is not None
        and capture.first["method"] == UPDATE
        and capture.first_module in set(MODULES.values())
    )


def finish(capture: Capture) -> None:
    if not qualifies(capture):
        return
    with pytest.MonkeyPatch.context() as plain:
        plain.setattr(ModuleStore, "__call__", PRISTINE)
        lines = replay(capture)
    SEEN[capture.nodeid] = sorted(line.text() for line in lines)


def _golden_by_node() -> dict[str, list[str]]:
    held: dict[str, list[str]] = {}
    for line in golden_lines():
        held.setdefault(line.split("\t")[0], []).append(line)
    return held


def listed(lines: Collection[str]) -> list[str]:
    return [line for line in lines if line.split("\t")[4] != "not_replayable"]


def stale(collected: Collection[str]) -> list[str]:
    return sorted(
        line
        for node, lines in _golden_by_node().items()
        if node not in collected
        for line in lines
    )


def report_of(
    seen: Mapping[str, list[str]], stale_lines: list[str], *, unfiltered: bool
) -> dict[str, object]:
    held = _golden_by_node()
    everything = [line for lines in seen.values() for line in lines]
    reasons = Counter(line.split("\t")[4] for line in everything)
    unlisted = sorted(
        line
        for node, lines in seen.items()
        for line in listed(lines)
        if line not in held.get(node, [])
    )
    gone = sorted(
        line for node in seen for line in held.get(node, []) if line not in seen[node]
    )
    equal = sum(1 for lines in seen.values() if not lines)
    counts: dict[str, int] = {
        "saves": len(seen),
        "equal": equal,
        "unlisted": len(unlisted),
        "golden_stale": len(gone) + len(stale_lines),
    }
    counts.update(sorted((f"lines:{reason}", n) for reason, n in reasons.items()))
    return {
        "unfiltered": unfiltered,
        "counts": counts,
        "unlisted": unlisted,
        "golden_stale": [*gone, *stale_lines],
        "not_replayable": sorted(
            line for line in everything if line.split("\t")[4] == "not_replayable"
        ),
    }


def write_golden(
    seen: Mapping[str, list[str]], collected: Collection[str] | None = None
) -> None:
    kept = {
        node: lines
        for node, lines in _golden_by_node().items()
        if node not in seen and (collected is None or node in collected)
    }
    lines = sorted(
        line
        for group in (
            *(listed(v) for v in kept.values()),
            *(listed(v) for v in seen.values()),
        )
        for line in group
    )
    _ = PARITY_GOLDEN.write_text("\n".join([header_of(lines), *lines]) + "\n")


def write_report(path: Path, report: Mapping[str, object]) -> None:
    if not path.parent.exists():
        path.parent.mkdir(parents=True)
        _ = (path.parent / ".gitignore").write_text("*\n")
    _ = path.write_text(json.dumps(report, indent=1) + "\n")


def dumps(seen: Mapping[str, list[str]], collected: Collection[str]) -> str:
    return json.dumps({"seen": seen, "collected": sorted(collected)})


def loads(text: str) -> tuple[dict[str, list[str]], list[str]]:
    data = cast("dict[str, Json]", json.loads(text))
    return (
        cast("dict[str, list[str]]", data["seen"]),
        cast("list[str]", data["collected"]),
    )
