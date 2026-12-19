import itertools
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, cast

import httpx2

DATA_ROOT = Path(__file__).parent / "data"


def recording_names(folder: str = "link_insights") -> list[str]:
    return sorted(path.stem for path in (DATA_ROOT / folder).glob("*.json"))


def recording_document(name: str, folder: str = "link_insights") -> dict[str, Any]:
    text = (DATA_ROOT / folder / f"{name}.json").read_text()
    return cast("dict[str, Any]", json.loads(text))


def recording(name: str, folder: str = "link_insights") -> dict[str, Any]:
    return cast("dict[str, Any]", recording_document(name, folder)["result"])


def recorded_rows(folder: str, *names: str) -> list[dict[str, Any]]:
    return [row for name in names for row in recording(name, folder)["data"]]


def missing_paths(raw: Any, dumped: Any, path: str = "") -> list[str]:
    if isinstance(raw, dict):
        if not isinstance(dumped, dict):
            return [path]
        missing: list[str] = []
        for key, value in cast("dict[str, Any]", raw).items():
            where = f"{path}.{key}"
            if key not in dumped:
                missing.append(where)
            else:
                missing += missing_paths(value, dumped[key], where)
        return missing
    if isinstance(raw, list):
        raw_items = cast("list[Any]", raw)
        dumped_items = cast("list[Any]", dumped) if isinstance(dumped, list) else None
        if dumped_items is None or len(dumped_items) != len(raw_items):
            return [path]
        missing = []
        for index, (item, dumped_item) in enumerate(
            zip(raw_items, dumped_items, strict=True)
        ):
            missing += missing_paths(item, dumped_item, f"{path}[{index}]")
        return missing
    return []


class Replay:
    def __init__(
        self,
        routes: Mapping[str, str | Sequence[str]],
        *,
        folder: str = "link_insights",
    ) -> None:
        self.folder: str = folder
        self.routes: Mapping[str, str | Sequence[str]] = routes
        self.requests: list[dict[str, Any]] = []

    def handler(self, request: httpx2.Request) -> httpx2.Response:
        body = cast("dict[str, Any]", json.loads(request.content))
        self.requests.append(body)
        method = body["method"]
        if method not in self.routes:
            raise AssertionError(f"no recorded route for method {method!r}")
        route = self.routes[method]
        name = route if isinstance(route, str) else self._page(route, body)
        return httpx2.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": body.get("id"),
                "result": recording(name, self.folder),
            },
        )

    def _page(self, names: Sequence[str], body: dict[str, Any]) -> str:
        cursor = (body.get("params") or {}).get("nextPageLink")
        if cursor is None:
            return names[0]
        for previous, name in itertools.pairwise(names):
            if (
                recording(previous, self.folder).get("metaData", {}).get("nextPageLink")
                == cursor
            ):
                return name
        raise AssertionError(f"no recorded page follows cursor {cursor!r}")
