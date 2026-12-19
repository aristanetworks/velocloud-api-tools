import copy
import json
from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, cast, final

import httpx2
from fake_vco_behaviours import assign, install
from fake_vco_groups import DELETE_GROUP, group_delete_refusal
from fake_vco_hubs import install as install_hubs
from fake_vco_renames import RENAME_HANDLERS
from fake_vco_renames import install as install_renames
from fake_vco_seed import seed
from lab_stages import FIXTURES
from lab_vco import ENTERPRISE, catalogue
from pyvelo.client import VcoClient
from pyvelo.config.bindings.helpers import as_object
from pyvelo.config.load import Documents
from pyvelo.config.observe import observe
from pyvelo.config.snapshot import Snapshot
from pyvelo.core.json import Json, copy_json
from pyvelo.testing import (
    ModuleStore,
    make_error_response,
    make_jsonrpc_response,
    make_transport,
)
from pyvelo.testing.answers import READS
from pyvelo.wire.families import family_of

if TYPE_CHECKING:
    from collections.abc import Callable

CALL_CAP: Final = 2000
CREATED: Final = "2026-12-13T00:00:00.000Z"
EDGE_LIST: Final = "enterprise/getEnterpriseEdgeList"
CLONE: Final = "configuration/cloneEnterpriseTemplate"
SECRETS: Final = "edge/setSecureDeviceSecretsOption"
MOVE: Final = "edge/setEdgeEnterpriseConfiguration"
PROVISION: Final = "edge/edgeProvision"
UPDATE: Final = "configuration/updateConfigurationModule"
SERVICES_READ: Final = "enterprise/getEnterpriseServices"
ENABLE_HUB: Final = "edge/enableEdgeForEdgeHub"
ENABLE_BACKHAUL: Final = "edge/enableEdgeForBackHaul"
DISABLE_HUB: Final = "edge/disableEdgeForEdgeHub"
DISABLE_BACKHAUL: Final = "edge/disableEdgeForBackHaul"
PENDING: Final = {"activationState": "PENDING", "edgeState": "NEVER_ACTIVATED"}


@final
class FakeVco:
    def __init__(
        self,
        stage: str | None = None,
        *,
        root: Path = FIXTURES,
        release: str | None = None,
    ) -> None:
        self.store = ModuleStore()
        self.release = release
        self.calls: list[tuple[str, dict[str, Json]]] = []
        self._lose: dict[str, set[int]] = {}
        self._fail: dict[str, set[int]] = {}
        self._unchanged: set[str] = set()
        self.after: dict[str, Callable[[dict[str, Json], Json], None]] = {}
        seed(self.store, stage, root)
        install(self)
        install_renames(self)
        install_hubs(self)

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

    def leave_unchanged(self, method: str) -> None:
        self._unchanged.add(method)

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        body = as_object(json.loads(request.content))
        method = str(body["method"])
        params = as_object(body.get("params"))
        self.calls.append((method, params))
        if len(self.calls) > CALL_CAP:
            raise AssertionError(f"more than {CALL_CAP} calls")
        number = self.count(method)
        if number in self._fail.get(method, ()):
            error = {"code": -32603, "message": "simulated failure"}
            return httpx2.Response(200, json=make_jsonrpc_response(error=error))
        if (refused := self._refused(method, params)) is not None:
            return refused
        if method in self._unchanged:
            answered = self._serve_unchanged(request, method, params)
        else:
            answered = self._serve(request, method, params)
        if number in self._lose.get(method, ()):
            raise httpx2.ReadTimeout("the answer was lost", request=request)
        return answered

    def _refused(self, method: str, params: dict[str, Json]) -> httpx2.Response | None:
        refusal = (
            group_delete_refusal(self.store, params) if method == DELETE_GROUP else None
        )
        if refusal is None:
            return None
        return httpx2.Response(200, json=make_error_response(refusal))

    def _serve(
        self, request: httpx2.Request, method: str, params: dict[str, Json]
    ) -> httpx2.Response:
        match method:
            case "enterprise/getEnterprise":
                result: Json = {"id": 1, "created": CREATED, "name": ENTERPRISE}
            case "configuration/getIdentifiableApplications":
                result = catalogue()
            case "edge/setSecureDeviceSecretsOption":
                result = {"rows": 1}
            case "edge/setEdgeEnterpriseConfiguration":
                result = assign(self.store, params)
            case renamed if renamed in RENAME_HANDLERS:
                result = RENAME_HANDLERS[renamed](self.store, params)
            case "enterprise/getEnterpriseEdgeList":
                result = self._edge_list(params)
            case "system/getVersionInfo" if self.release is not None:
                answer = as_object(READS[method].answer)
                result = answer | {"apiVersion": self.release, "version": self.release}
            case read if read in READS:
                result = copy_json(READS[read].answer)
            case _:
                answered = self.store(request)
                then = self.after.get(method)
                body = as_object(answered.json())
                if then is not None and "result" in body:
                    then(params, body["result"])
                return answered
        return httpx2.Response(200, json=make_jsonrpc_response(result))

    def _serve_unchanged(
        self, request: httpx2.Request, method: str, params: dict[str, Json]
    ) -> httpx2.Response:
        store = self.store
        kept = copy.deepcopy(
            (
                store.rows,
                store.configurations,
                store.stacks,
                store.composed,
                store.security_objects,
                store.objects,
                store.processor_refs,
                store.edges,
            )
        )
        answered = self._serve(request, method, params)
        (
            store.rows,
            store.configurations,
            store.stacks,
            store.composed,
            store.security_objects,
            store.objects,
            store.processor_refs,
            store.edges,
        ) = kept
        return answered

    def _edge_list(self, params: dict[str, Json]) -> Json:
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
    return fake.store.module_row(config_id, which)


def rpc(fake: FakeVco, method: str, params: dict[str, Any]) -> dict[str, Any]:
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    request = httpx2.Request("POST", "https://vco.example.invalid/portal/", json=body)
    return cast("dict[str, Any]", fake(request).json())


async def snapshot_of(fake: FakeVco, docs: Documents) -> Snapshot:
    return await observe(
        fake.client(),
        enterprise=docs.target.enterprise,
        names=docs.resource_names(),
        ids={},
    )
