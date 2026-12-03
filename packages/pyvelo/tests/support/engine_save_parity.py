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
    PARITY_GOLDEN,
    Applied,
    Capture,
    golden_lines,
    header_of,
    module_versions,
    replay,
    rows_text,
    snapshot_of,
)
from pyvelo.config.pipeline import ConfigPipeline
from pyvelo.config.resolver import ResolverContext
from pyvelo.config.resolvers.segment import SegmentResolver
from pyvelo.config.state import ConfigState
from pyvelo.core.identity import SegmentIdentity
from pyvelo.testing import ModuleStore, network_segment_wire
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


def _patch_of(kwargs: Mapping[str, Any]) -> tuple[Any, bool]:
    try:
        return json.loads(json.dumps(kwargs.get("patch"))), False
    except TypeError:
        return None, True


class _Watch:
    def __init__(self, capture: Capture) -> None:
        self.capture: Capture = capture
        self.saving: list[int] = []
        self.calls: list[int] = []
        self.starts: list[int] = []
        self.count: int = 0
        self.stores: list[ModuleStore] = []
        self.written: int | None = None

    def first_write(self, store: ModuleStore, method: str, params: Any) -> None:
        capture = self.capture
        row = store.rows.get(cast("int", params.get("id")))
        capture.first = {"method": method, "params": copy.deepcopy(params)}
        capture.first_module = params.get("name") if row is None else row.get("name")
        capture.stored_changed = capture.rows_before != rows_text(store)
        capture.saving = self.saving[-1] if self.saving else None
        capture.call = self.calls[-1] if self.calls else None
        capture.upto = self.starts[-1] if self.starts else None

    def wrote(self, store: ModuleStore, http_request: httpx.Request) -> None:
        body = json.loads(http_request.content)
        method = cast("str", body["method"])
        capture = self.capture
        self.written = None
        if (
            not is_write(method)
            or store not in self.stores
            or capture.refused is not None
        ):
            return
        params = body.get("params") or {}
        if capture.first is None:
            self.first_write(store, method, params)
        if self.calls and self.calls[-1] == capture.call:
            capture.writes.append({"method": method, "params": copy.deepcopy(params)})
            self.written = len(capture.writes) - 1

    def answered(self, store: ModuleStore, response: httpx.Response) -> None:
        capture = self.capture
        written, self.written = self.written, None
        if (
            store not in self.stores
            or capture.call is None
            or not self.calls
            or self.calls[-1] != capture.call
        ):
            return
        result = cast("Json", response.json().get("result"))
        capture.answers.append((written, module_versions(result)))

    def entry(
        self, state: ConfigState, store: object, kwargs: Mapping[str, Any]
    ) -> Applied:
        capture = self.capture
        if isinstance(store, ModuleStore) and not self.stores:
            self.stores.append(store)
            capture.snapshot = snapshot_of(store)
            capture.rows_before = rows_text(store)
            capture.target = _target_of(state)
        held = not isinstance(store, ModuleStore) or _held(
            state, store, kwargs.get("module")
        )
        patch, unserializable = _patch_of(kwargs)
        path = kwargs.get("path")
        return Applied(
            state=id(state),
            module=str(kwargs.get("module")),
            segment=kwargs.get("segment"),
            path=None if path is None else str(path),
            patch=patch,
            unserializable=unserializable,
            after_write=True,
            held=held,
        )

    def starting(self, state: ConfigState, kwargs: Mapping[str, Any]) -> None:
        self.count += 1
        self.saving.append(id(state))
        self.calls.append(self.count)
        self.starts.append(len(self.capture.applies))
        if self.capture.first is None and self.capture.refused is None:
            self.capture.in_use = str(kwargs.get("on_hub_in_use", "warn"))

    def failed(
        self, state: ConfigState, error: Exception, kwargs: Mapping[str, Any]
    ) -> None:
        capture = self.capture
        if (
            capture.first is not None
            and capture.raised is None
            and self.calls
            and self.calls[-1] == capture.call
        ):
            capture.raised = type(error).__name__
        if (
            capture.first is None
            and capture.refused is None
            and self.stores
            and not kwargs.get("dry_run")
        ):
            capture.refused = type(error).__name__
            capture.saving = id(state)
            capture.upto = self.starts[-1]

    def ended(self) -> None:
        _ = self.saving.pop()
        _ = self.calls.pop()
        _ = self.starts.pop()


def _wire_of(segment: SegmentIdentity) -> dict[str, Any]:
    return network_segment_wire(
        segment.name,
        segment.segment_id,
        object_id=segment.object_id,
        logical_id=segment.logical_id,
        type_=segment.type_.value,
    )


def watch(capture: Capture, monkeypatch: pytest.MonkeyPatch) -> None:
    original_call = ModuleStore.__call__
    original_load = SegmentResolver._load  # pyright: ignore[reportPrivateUsage] (wrapped to record the segments the old save loads)
    original_apply = ConfigPipeline.apply
    original_save = ConfigPipeline.save
    watched = _Watch(capture)

    def called(self: ModuleStore, http_request: httpx.Request) -> httpx.Response:
        watched.wrote(self, http_request)
        response = original_call(self, http_request)
        watched.answered(self, response)
        return response

    async def applied(
        self: ConfigPipeline, state: ConfigState, **kwargs: Any
    ) -> ConfigState:
        store = getattr(self._client, "store", None)  # pyright: ignore[reportPrivateUsage] (the pipeline's client holds the mock store)
        entry = watched.entry(state, store, kwargs)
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
        watched.starting(state, kwargs)
        try:
            return await original_save(self, state, *args, **kwargs)
        except Exception as error:
            watched.failed(state, error, kwargs)
            raise
        finally:
            watched.ended()

    async def loaded(self: SegmentResolver, context: ResolverContext) -> None:
        await original_load(self, context)
        if capture.first is None and capture.refused is None:
            capture.segments = [_wire_of(each) for each in self.identities()]

    monkeypatch.setattr(ModuleStore, "__call__", called)
    monkeypatch.setattr(SegmentResolver, "_load", loaded)
    monkeypatch.setattr(ConfigPipeline, "apply", applied)
    monkeypatch.setattr(ConfigPipeline, "save", saved)


def qualifies(capture: Capture) -> bool:
    return (
        (capture.first is not None or capture.refused is not None)
        and bool(capture.snapshot)
        and capture.saving is not None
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


def unlisted_of(nodeid: str) -> list[str]:
    held = _golden_by_node().get(nodeid, [])
    return [line for line in listed(SEEN.get(nodeid, [])) if line not in held]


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
