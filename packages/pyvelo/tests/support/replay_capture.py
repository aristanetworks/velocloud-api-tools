import copy
import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast

import httpx
import pytest
from pyvelo.config.pipeline import ConfigPipeline
from pyvelo.config.state import ConfigState
from pyvelo.testing import ModuleStore
from write_methods import is_write

REPLAY_ROOT = GOLDEN_ROOT.parent / "engine_save_replay"
STORE_DICTS = (
    "rows",
    "configurations",
    "stacks",
    "composed",
    "security_objects",
    "objects",
    "processor_refs",
    "edges",
)
STORE_FLAGS = (
    "conditional_check",
    "return_data",
    "enterprise_id",
    "issue_rule_ids",
    "vpn_check",
)
WRITTEN = ("firewall", "QOS")
CAPTURE_ENV = "PYVELO_CAPTURE_REPLAY"


def replay_path(nodeid: str) -> Path:
    return REPLAY_ROOT / golden_path(nodeid).relative_to(GOLDEN_ROOT)


def dump_pairs(table: dict[Any, Any]) -> list[list[Any]]:
    return [[key, copy.deepcopy(value)] for key, value in table.items()]


def snapshot(store: ModuleStore) -> dict[str, Any]:
    return {
        **{name: dump_pairs(getattr(store, name)) for name in STORE_DICTS},
        **{name: getattr(store, name) for name in STORE_FLAGS},
    }


def rows_text(store: ModuleStore) -> str:
    return json.dumps(dump_pairs(store.rows), sort_keys=True)


def target_of(state: ConfigState) -> dict[str, Any]:
    context = state.resolver_context
    edge = state.edge_config
    return {
        "layer": state.target_type,
        "edge_config_id": None if edge is None else edge.id_,
        "profile_config_id": state.profile_config.id_,
        "enterprise_id": context.enterprise_id,
        "edge_id": context.edge_id,
    }


@pytest.fixture(autouse=True)
def _capture_replay(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> Iterator[None]:
    if os.environ.get(CAPTURE_ENV) != "1" or request.node.get_closest_marker(
        "integration"
    ):
        yield
        return
    applies: list[dict[str, Any]] = []
    writes: list[dict[str, Any]] = []
    first: list[dict[str, Any]] = []
    held: list[str] = []
    changed: list[bool] = []
    original_call = ModuleStore.__call__
    original_apply = ConfigPipeline.apply

    def recorded(self: ModuleStore, http_request: httpx.Request) -> httpx.Response:
        body = json.loads(http_request.content)
        method = cast("str", body["method"])
        if is_write(method):
            params = body.get("params") or {}
            module_id = params.get("id")
            row = self.rows.get(module_id) if isinstance(module_id, int) else None
            if not first:
                first.append(snapshot(self))
                changed.append(bool(held) and held[0] != rows_text(self))
            writes.append(
                {
                    "method": method,
                    "module": None if row is None else row.get("name"),
                }
            )
        return original_call(self, http_request)

    async def applied(
        self: ConfigPipeline, state: ConfigState, **kwargs: Any
    ) -> ConfigState:
        entry = {
            "module": kwargs.get("module"),
            "segment": kwargs.get("segment"),
            "path": None if kwargs.get("path") is None else str(kwargs["path"]),
            "target": target_of(state),
            "after_write": bool(writes),
            "raised": False,
        }
        try:
            entry["patch"] = json.loads(json.dumps(kwargs.get("patch")))
        except TypeError:
            entry["patch"] = None
            entry["unserializable"] = True
        store = getattr(self._client, "store", None)  # pyright: ignore[reportPrivateUsage]
        if store is not None and not held:
            held.append(rows_text(store))
        applies.append(entry)
        try:
            return await original_apply(self, state, **kwargs)
        except BaseException:
            entry["raised"] = True
            raise

    monkeypatch.setattr(ModuleStore, "__call__", recorded)
    monkeypatch.setattr(ConfigPipeline, "apply", applied)
    yield
    nodeid: str = request.node.nodeid
    if (
        not applies
        or not writes
        or Path(nodeid.partition("::")[0]).stem.startswith("test_engine_save")
        or not golden_path(nodeid).exists()
        or any(
            not write["method"].endswith("updateConfigurationModule")
            or write["module"] not in WRITTEN
            for write in writes
        )
    ):
        return
    path = replay_path(nodeid)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "nodeid": nodeid,
                "writes": writes,
                "applies": applies,
                "stored_changed": changed[0],
                "state": first[0],
            },
            sort_keys=True,
            indent=1,
        )
        + "\n"
    )
