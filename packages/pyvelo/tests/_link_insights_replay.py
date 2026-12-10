import itertools
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, cast

import httpx2

DATA_DIR = Path(__file__).parent / "data" / "link_insights"


def recording(name: str) -> dict[str, Any]:
    document = json.loads((DATA_DIR / f"{name}.json").read_text())
    return cast("dict[str, Any]", document["result"])


class Replay:
    def __init__(self, routes: Mapping[str, str | Sequence[str]]) -> None:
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
            json={"jsonrpc": "2.0", "id": body.get("id"), "result": recording(name)},
        )

    @staticmethod
    def _page(names: Sequence[str], body: dict[str, Any]) -> str:
        cursor = (body.get("params") or {}).get("nextPageLink")
        if cursor is None:
            return names[0]
        for previous, name in itertools.pairwise(names):
            if recording(previous).get("metaData", {}).get("nextPageLink") == cursor:
                return name
        raise AssertionError(f"no recorded page follows cursor {cursor!r}")
