import json
from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, cast, final

import httpx2
from fake_vco_behaviours import NotModelled, install
from fake_vco_seed import seed
from lab_stages import FIXTURES
from lab_vco import ENTERPRISE, catalogue
from pyvelo.client import VcoClient
from pyvelo.config.load import Documents
from pyvelo.config.observe import observe
from pyvelo.config.snapshot import Snapshot
from pyvelo.core.json import Json
from pyvelo.testing import ModuleStore, make_jsonrpc_response, make_transport
from pyvelo.wire.families import family_of

if TYPE_CHECKING:
    from collections.abc import Callable

    from pyvelo.config.ownership import Kind

CALL_CAP: Final = 2000
CREATED: Final = "2026-12-13T00:00:00.000Z"
EDGE_LIST: Final = "enterprise/getEnterpriseEdgeList"
CLONE: Final = "configuration/cloneEnterpriseTemplate"
SECRETS: Final = "edge/setSecureDeviceSecretsOption"
MOVE: Final = "edge/setEdgeEnterpriseConfiguration"
PROVISION: Final = "edge/edgeProvision"
PENDING: Final = {"activationState": "PENDING", "edgeState": "NEVER_ACTIVATED"}


@final
class FakeVco:
    def __init__(self, stage: str | None = None, *, root: Path = FIXTURES) -> None:
        self.store = ModuleStore()
        self.calls: list[tuple[str, dict[str, Json]]] = []
        self._lose: dict[str, set[int]] = {}
        self._fail: dict[str, set[int]] = {}
        self.after: dict[str, Callable[[dict[str, Any], Any], None]] = {}
        seed(self.store, stage, root)
        install(self)

    def count(self, method: str) -> int:
        return Counter(m for m, _ in self.calls)[method]

    def client(self) -> VcoClient:
        return VcoClient(
            "vco.example.invalid",
            "test-token",
            max_retries=0,
            transport=make_transport(self),
            read_only=False,
        )

    def lose_next(self, method: str, *, nth: int = 1) -> None:
        self._lose.setdefault(method, set()).add(self.count(method) + nth)

    def fail_next(self, method: str, *, nth: int = 1) -> None:
        self._fail.setdefault(method, set()).add(self.count(method) + nth)

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        method: str = body["method"]
        params: dict[str, Any] = body.get("params") or {}
        self.calls.append((method, params))
        if len(self.calls) > CALL_CAP:
            raise AssertionError(f"more than {CALL_CAP} calls")
        number = self.count(method)
        if number in self._fail.get(method, ()):
            error = {"code": -32603, "message": "simulated failure"}
            return httpx2.Response(200, json=make_jsonrpc_response(error=error))
        answered = self._serve(request, method, params)
        if number in self._lose.get(method, ()):
            raise httpx2.ReadTimeout("the answer was lost", request=request)
        return answered

    def _serve(
        self, request: httpx2.Request, method: str, params: dict[str, Any]
    ) -> httpx2.Response:
        match method:
            case "enterprise/getEnterprise":
                result: Json = {"id": 1, "created": CREATED, "name": ENTERPRISE}
            case "configuration/getIdentifiableApplications":
                result = catalogue()
            case "edge/setSecureDeviceSecretsOption":
                result = {"rows": 1}
            case "edge/setEdgeEnterpriseConfiguration":
                raise NotModelled(
                    "edge/setEdgeEnterpriseConfiguration: needs an API check that"
                    " assigns an edge between profiles and captures its VLAN rows"
                )
            case "enterprise/getEnterpriseEdgeList":
                result = self._edge_list(params)
            case _:
                answered = self.store(request)
                then = self.after.get(method)
                body = cast("dict[str, Any]", answered.json())
                if then is not None and "result" in body:
                    then(params, body["result"])
                return answered
        return httpx2.Response(200, json=make_jsonrpc_response(result))

    def _edge_list(self, params: dict[str, Any]) -> Json:
        answer = cast("dict[str, Any]", self.store.handle(EDGE_LIST, params))
        for row in answer["data"]:
            held = self.store.edges[row["id"]]
            row.update(deviceFamily=family_of(row["modelNumber"]).upper(), **PENDING)
            if "licenses" in held:
                row["licenses"] = held["licenses"]
        return answer


def held(
    fake: FakeVco, config_id: int, which: str = "deviceSettings"
) -> dict[str, Any]:
    (row,) = (
        r
        for r in fake.store.rows.values()
        if (r["configurationId"], r["name"]) == (config_id, which)
    )
    return row


def rpc(fake: FakeVco, method: str, params: dict[str, Any]) -> dict[str, Any]:
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    request = httpx2.Request("POST", "https://vco.example.invalid/portal/", json=body)
    return cast("dict[str, Any]", fake(request).json())


async def snapshot_of(fake: FakeVco, docs: Documents) -> Snapshot:
    names: dict[Kind, frozenset[str]] = {}
    for key, _ in docs.resources():
        names[key.kind] = names.get(key.kind, frozenset()) | {key.name}
    return await observe(
        fake.client(), enterprise=docs.target.enterprise, names=names, ids={}
    )
