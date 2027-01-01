import copy
import json
import re
import uuid
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final, cast, final

import httpx2
from api_tokens import TOKEN, refused, token_answer
from fake_vco_behaviours import assign, install
from fake_vco_ha import with_high_availability
from fake_vco_hubs import install as install_hubs
from fake_vco_renames import RENAME_HANDLERS
from fake_vco_renames import install as install_renames
from fake_vco_seed import Row, seed
from lab_stages import FIXTURES
from lab_vco import ENTERPRISE, LOGICAL_ID, catalogue, enterprise_row
from manage_testing import (
    ModuleStore,
    make_jsonrpc_response,
    make_transport,
)
from manage_testing.answers import READS
from pyvelo.client import VcoClient
from pyvelo.core.json import Json, copy_json, is_dict
from pyvelo.manage.bindings.helpers import as_list, as_object, rows_at
from pyvelo.manage.load import Documents
from pyvelo.manage.observe import observe
from pyvelo.manage.snapshot import Snapshot
from pyvelo.wire.families import family_of

CALL_CAP: Final = 2000
EDGES: Final = "enterprise/getEnterpriseEdges"
PROFILES: Final = "enterprise/getEnterpriseConfigurations"
EDGE_LIST: Final = "enterprise/getEnterpriseEdgeList"
STACK: Final = "edge/getEdgeConfigurationStack"
CLONE: Final = "configuration/cloneEnterpriseTemplate"
SECRETS: Final = "edge/setSecureDeviceSecretsOption"
MOVE: Final = "edge/setEdgeEnterpriseConfiguration"
LICENCES: Final = "license/getEnterpriseEdgeLicenses"
PROVISION: Final = "edge/edgeProvision"
DELETE_EDGE: Final = "edge/deleteEdge"
REQUEST_REACTIVATION: Final = "edge/edgeRequestReactivation"
CANCEL_REACTIVATION: Final = "edge/edgeCancelReactivation"
RENEW_KEY: Final = "edge/updateEdgeActivationKeyExpires"
UPDATE: Final = "configuration/updateConfigurationModule"
SERVICES_READ: Final = "enterprise/getEnterpriseServices"
ENABLE_HUB: Final = "edge/enableEdgeForEdgeHub"
ENABLE_BACKHAUL: Final = "edge/enableEdgeForBackHaul"
DISABLE_HUB: Final = "edge/disableEdgeForEdgeHub"
DISABLE_BACKHAUL: Final = "edge/disableEdgeForBackHaul"
SECRET: Final = re.compile(r'("(?:md5Password|passphrase)": ?")(?=[^"])')
ENCRYPTED: Final = re.compile(r"\{ENCRYPTED\}\d+:")
PENDING: Final = {"activationState": "PENDING", "edgeState": "NEVER_ACTIVATED"}


def client_of(
    answers: Callable[[httpx2.Request], httpx2.Response],
    token: str,
    *,
    read_only: bool = False,
) -> VcoClient:
    return VcoClient(
        "vco.example.invalid",
        token,
        max_retries=0,
        transport=make_transport(answers),
        read_only=read_only,
    )


@final
class FakeVco:
    def __init__(
        self,
        stage: str | None = None,
        *,
        root: Path = FIXTURES,
        release: str | None = None,
        enterprise: uuid.UUID | None = LOGICAL_ID,
        enterprise_id: int = 1,
    ) -> None:
        self.store = ModuleStore()
        self.release = release
        self.enterprise = enterprise
        self.enterprise_id = enterprise_id
        self.name = ENTERPRISE
        self.calls: list[tuple[str, dict[str, Json]]] = []
        self._lose: dict[str, set[int]] = {}
        self._fail: dict[str, set[int]] = {}
        self._unchanged: set[str] = set()
        self._unchanged_once: dict[str, set[int]] = {}
        self._answers: dict[str, dict[int, Json]] = {}
        self._statuses: dict[str, dict[int, int]] = {}
        self.encrypts_secrets = False
        self._before: dict[str, Callable[[], None]] = {}
        self._edits: dict[str, tuple[str, Callable[[Row], None]]] = {}
        self.after: dict[str, Callable[[dict[str, Json], Json], None]] = {}
        seed(self.store, stage, root)
        install(self)
        install_renames(self)
        install_hubs(self)

    def count(self, method: str) -> int:
        return Counter(m for m, _ in self.calls)[method]

    @property
    def enterprise_row(self) -> Json:
        return enterprise_row(self.name, self.enterprise, self.enterprise_id)

    def client(self, *, read_only: bool = False) -> VcoClient:
        return client_of(self, TOKEN, read_only=read_only)

    def lose_next(self, method: str, *, nth: int = 1) -> None:
        self._lose.setdefault(method, set()).add(self.count(method) + nth)

    def fail_next(self, method: str, *, nth: int = 1) -> None:
        self._fail.setdefault(method, set()).add(self.count(method) + nth)

    def edit_before_next(self, method: str, edit: Callable[[], None]) -> None:
        self._before[method] = edit

    def edit_in_next_answer(
        self, method: str, name: str, edit: Callable[[Row], None]
    ) -> None:
        self._edits[method] = (name, edit)

    def answer_next(self, method: str, result: Json, *, nth: int = 1) -> None:
        self._answers.setdefault(method, {})[self.count(method) + nth] = result

    def answer_next_with_status(
        self, method: str, status: int, *, nth: int = 1
    ) -> None:
        self._statuses.setdefault(method, {})[self.count(method) + nth] = status

    def leave_unchanged(self, method: str, *, nth: int | None = None) -> None:
        if nth is None:
            self._unchanged.add(method)
        else:
            self._unchanged_once.setdefault(method, set()).add(self.count(method) + nth)

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        answer = self._answered(request)
        return self._encrypted(answer) if self.encrypts_secrets else answer

    def _encrypted(self, answer: httpx2.Response) -> httpx2.Response:
        mark = f"{{ENCRYPTED}}{len(self.calls)}:"
        text = SECRET.sub(lambda key: key[0] + mark, answer.text)
        return httpx2.Response(answer.status_code, text=text)

    def _answered(self, request: httpx2.Request) -> httpx2.Response:
        body = as_object(json.loads(request.content))
        method = str(body["method"])
        params = as_object(body.get("params"))
        self.calls.append((method, params))
        if self.encrypts_secrets:
            request = _decrypted(request)
            params = as_object(as_object(json.loads(request.content)).get("params"))
        if len(self.calls) > CALL_CAP:
            raise AssertionError(f"more than {CALL_CAP} calls")
        if (edit := self._before.pop(method, None)) is not None:
            edit()
        number = self.count(method)
        if number in self._fail.get(method, ()):
            return refused("simulated failure")
        if (answer := token_answer(method)) is not None:
            return answer
        once = self._unchanged_once.get(method)
        if method in self._unchanged or (once is not None and number in once):
            answered = self._serve_unchanged(request, method, params)
            if once is not None:
                once.discard(number)
        else:
            answered = self._serve(request, method, params)
        answered = self._overridden(answered, method, number)
        if number in self._lose.get(method, ()):
            raise httpx2.ReadTimeout("the answer was lost", request=request)
        return answered

    def _overridden(
        self, answered: httpx2.Response, method: str, number: int
    ) -> httpx2.Response:
        if (named := self._edits.pop(method, None)) is not None:
            answered = _edited(answered, *named)
        status = self._statuses.get(method, {}).pop(number, None)
        if status is not None:
            return httpx2.Response(status, text="simulated status")
        answers = self._answers.get(method)
        if answers is not None and number in answers:
            return httpx2.Response(200, json=make_jsonrpc_response(answers.pop(number)))
        return answered

    def _serve(
        self, request: httpx2.Request, method: str, params: dict[str, Json]
    ) -> httpx2.Response:
        match method:
            case "enterprise/getEnterprise":
                result: Json = self.enterprise_row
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
        answer = cast("Json", self.store.handle(EDGE_LIST, params))
        rows: list[Row] = rows_at(answer, *(["data"] if is_dict(answer) else []))
        recent = "recentLinks" in as_list(params.get("with"))
        for row in rows:
            held = self.store.edges[row["id"]]
            row.update(PENDING)
            if "modelNumber" in row:
                row["deviceFamily"] = family_of(row["modelNumber"]).upper()
            row.update({key: held[key] for key in PENDING if key in held})
            if "licenses" in held:
                row["licenses"] = held["licenses"]
            stack = self.store.stacks.get(row["id"])
            if stack and "configuration" in as_list(params.get("with")):
                profile = stack.profile
                name = self.store.configurations[profile]["name"]
                row["configuration"] = {"enterprise": {"id": profile, "name": name}}
            asked = "ha" in as_list(params.get("with"))
            row.update(with_high_availability(self.store, row["id"], block=asked))
            if recent:
                row["recentLinks"] = copy_json(held.get("recentLinks", []))
        return answer


def _decrypted(request: httpx2.Request) -> httpx2.Request:
    content = ENCRYPTED.sub("", request.content.decode())
    return httpx2.Request(request.method, request.url, content=content)


def _edited(
    answered: httpx2.Response, name: str, edit: Callable[[Row], None]
) -> httpx2.Response:
    """*answered* with *edit* applied to the row that is named *name*."""
    body = cast("dict[str, Any]", answered.json())
    result = body["result"]
    rows = result if isinstance(result, list) else result["data"]
    (row,) = (row for row in rows if row["name"] == name)
    edit(row)
    return httpx2.Response(200, json=body)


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
