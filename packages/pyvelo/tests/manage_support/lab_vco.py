import json
import uuid
from collections import Counter
from typing import TYPE_CHECKING, Final, cast, final

import httpx2
from lab_stages import application_categories, applications, categories, stage_json
from manage_testing import make_jsonrpc_response, make_transport
from manage_testing.answers import READS
from pyvelo.client import VcoClient
from pyvelo.core.json import Json, copy_json
from pyvelo.manage.bindings.helpers import as_object

if TYPE_CHECKING:
    from collections.abc import Callable

ENTERPRISE: Final = "example"
LOGICAL_ID: Final = uuid.UUID("00000000-0000-4000-8000-000000000001")
OTHER_LOGICAL_ID: Final = uuid.UUID("00000000-0000-4000-8000-000000000002")
CALL_CAP: Final = 80
VERSION_READ: Final = "system/getVersionInfo"
RELEASE: Final = str(as_object(READS[VERSION_READ].answer)["version"])

type Row = dict[str, Json]


@final
class LabVco:
    def __init__(self, stage: str, *, enterprise: str = ENTERPRISE) -> None:
        found = stage_json(stage)
        self.enterprise = enterprise
        self.profiles = cast("dict[str, Row]", found["profiles"])
        self.edges = cast("dict[str, Row]", found["edges"])
        self.groups = cast("list[Row]", found["address_groups"])
        self.services = cast("list[Row]", found["services"])
        self.calls: list[tuple[str, dict[str, Json]]] = []
        self.failing: set[tuple[str, int | None]] = set()

    def count(self, method: str) -> int:
        return Counter(m for m, _ in self.calls)[method]

    def client(self, *, read_only: bool = True) -> VcoClient:
        return VcoClient(
            "vco.example.invalid",
            "test-token",
            max_retries=0,
            transport=make_transport(self.handle),
            read_only=read_only,
        )

    def handle(self, request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        method: str = body["method"]
        params: dict[str, Json] = body.get("params") or {}
        self.calls.append((method, params))
        if len(self.calls) > CALL_CAP:
            raise AssertionError("observe did not stop calling")
        target = params.get("edgeId", params.get("id"))
        if (method, target) in self.failing:
            error = {"code": -32603, "message": "simulated failure"}
            return httpx2.Response(200, json=make_jsonrpc_response(error=error))
        return httpx2.Response(
            200, json=make_jsonrpc_response(self.answer(method, params))
        )

    def _profile(self, name: str) -> Row:
        entry = self.profiles[name]
        return {
            **cast("Row", entry["record"]),
            "modules": list(cast("Row", entry["modules"]).values()),
        }

    def _profile_by_id(self, profile_id: Json) -> Row:
        (name,) = (
            n
            for n, e in self.profiles.items()
            if cast("Row", e["record"])["id"] == profile_id
        )
        return self._profile(name)

    def _stack(self, edge_id: Json) -> list[Row]:
        (entry,) = (
            e for e in self.edges.values() if cast("Row", e["record"])["id"] == edge_id
        )
        own: Row = {
            "name": "Edge Specific Profile",
            "modules": list(cast("Row", entry["modules"]).values()),
        }
        return [own, self._profile(cast("str", entry["profile"]))]

    def _with_configuration(self, entry: Row) -> Json:
        profile = cast("Row", self.profiles[cast("str", entry["profile"])]["record"])
        listed: Row = {"id": profile["id"], "name": profile["name"]}
        configuration: Row = {"enterprise": listed}
        return {**cast("Row", entry["record"]), "configuration": configuration}

    def _enterprise(self) -> Json:
        return enterprise_row(self.enterprise, LOGICAL_ID)

    def _edge_list(self, params: dict[str, Json]) -> Json:
        data: list[Json] = [cast("Row", e["record"]) for e in self.edges.values()]
        if "configuration" in cast("list[Json]", params.get("with", [])):
            data = [self._with_configuration(e) for e in self.edges.values()]
        return {"metaData": {"more": False}, "data": data}

    def answer(self, method: str, params: dict[str, Json]) -> Json:
        answers: dict[str, Callable[[], Json]] = {
            "enterprise/getEnterprise": self._enterprise,
            "enterprise/getEnterpriseConfigurations": lambda: [
                cast("Row", e["record"]) for e in self.profiles.values()
            ],
            "configuration/getConfiguration": lambda: self._profile_by_id(params["id"]),
            "enterprise/getEnterpriseEdgeList": lambda: self._edge_list(params),
            "edge/getEdgeConfigurationStack": lambda: cast(
                "Json", self._stack(params["edgeId"])
            ),
            "enterprise/getObjectGroups": lambda: [
                g for g in self.groups if g["type"] == params.get("type")
            ],
            "enterprise/getEnterpriseServices": lambda: [
                s for s in self.services if s["type"] == params.get("type")
            ],
            "configuration/getIdentifiableApplications": catalogue,
            **{
                method: lambda read=read: copy_json(read.answer)
                for method, read in READS.items()
            },
        }
        if method not in answers:
            raise AssertionError(f"unexpected call {method}")
        return answers[method]()


def enterprise_row(name: str, logical_id: uuid.UUID | None, id_: int = 1) -> Json:
    return {
        "id": id_,
        "created": "2026-12-13T00:00:00.000Z",
        "name": name,
        "logicalId": None if logical_id is None else str(logical_id),
    }


def catalogue_classes() -> list[str]:
    found = categories()
    return [found.get(number, f"class {number}") for number in range(max(found) + 1)]


def catalogue() -> Json:
    classes: list[Json] = [*catalogue_classes()]
    return {
        "applications": [
            {
                "id": number,
                "displayName": name,
                "class": application_categories()[number],
                "description": "",
                "knownIpPortMapping": {},
                "protocolPortMapping": {},
            }
            for number, name in applications().items()
        ],
        "applicationClasses": classes,
        "applicationClassToApplication": {},
        "applicationToApplicationClass": {},
    }
