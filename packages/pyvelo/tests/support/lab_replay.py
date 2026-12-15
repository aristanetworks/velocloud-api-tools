import functools
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, cast

from lab_stages import LAB, application_categories, applications, categories
from pyvelo.config.snapshot import (
    EDGE_RECORD,
    LICENCE,
    OBJECT_ROW,
    PROFILE_MODULES,
    PROFILE_RECORD,
    Snapshot,
    snapshot_from_json,
)
from pyvelo.core.json import Json, is_dict, is_list
from wire_approx import comparable

type Row = dict[str, Any]
type Resources = dict[str, Json]

RUN: Final = LAB / "runs" / "u1-apply"
OURS: Final = "ut1-"
HUB_NAME: Final = re.compile(r"^(.+)_(\d+)_(\d+)_(\d+)$")
VNF_NAME: Final = re.compile(r"^(Edge VNF)-(\d+)-\d+$")
NAMES_WITH_IDS: Final = (HUB_NAME, VNF_NAME)
UUID: Final = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
ID_KEYS: Final = frozenset(
    {
        "id",
        "enterpriseId",
        "configurationId",
        "edgeId",
        "licenseId",
        "edgeLicenseId",
        "moduleId",
        "enterpriseObjectId",
        "segmentObjectId",
        "parentGroupId",
    }
)
CONFIGURATION: Final = "configuration/getConfiguration"
SCRUBBED_ANSWER: Final = frozenset({"activationKey"})
ROWS: Final = {
    "enterprise/getObjectGroups": OBJECT_ROW,
    "enterprise/getEnterpriseServices": OBJECT_ROW,
    "enterprise/getEnterpriseConfigurations": PROFILE_RECORD,
}


@dataclass(frozen=True)
class Exchange:
    method: str
    params: Row
    result: Json


def _modules_put_back(value: Json, root: Path) -> Json:
    if is_dict(value):
        if set(value) == {"$module"}:
            return json.loads(
                (root / "modules" / f"{value['$module']}.json").read_text()
            )
        return {k: _modules_put_back(v, root) for k, v in value.items()}
    if is_list(value):
        return [_modules_put_back(v, root) for v in value]
    return value


@functools.cache
def recording(root: Path = RUN) -> tuple[Exchange, ...]:
    found = _modules_put_back(json.loads((root / "exchanges.json").read_text()), root)
    return tuple(
        Exchange(e["method"], e["request"].get("params") or {}, e["response"]["result"])
        for e in cast("list[Row]", found)
    )


def is_write(method: str) -> bool:
    return not method.split("/")[1].startswith("get")


def _ours(row: Row) -> bool:
    name = str(row.get("name"))
    return name.startswith(OURS) or row.get("type") == "cloudSecurityService"


def _pick(row: Row, keys: frozenset[str]) -> Json:
    return comparable({k: v for k, v in row.items() if k in keys})


def _head(name: str) -> str:
    found = HUB_NAME.match(name)
    return found[1] if found else name


def _edge(row: Row) -> Json:
    licences = [_pick(r, LICENCE) for r in cast("list[Row]", row.get("licenses") or [])]
    return cast("Row", _pick(row, EDGE_RECORD)) | {"licenses": licences}


def _configuration(record: Row, at: str) -> Resources:
    out: Resources = {f"{at} {record['name']}": _pick(record, PROFILE_RECORD)}
    for module in cast("list[Row]", record.get("modules") or []):
        if module["name"] in PROFILE_MODULES:
            out[f"{at} {record['name']} {module['name']}"] = {
                "id": module["id"],
                "configurationId": module["configurationId"],
                "module": comparable(module),
            }
    return out


def resources(method: str, params: Row, result: Json) -> Resources:
    if method in ROWS:
        rows = [r for r in cast("list[Row]", result) if _ours(r)]
        kind = params.get("type", "profile")
        return {f"{kind} {_head(r['name'])}": _pick(r, ROWS[method]) for r in rows}
    match method:
        case "enterprise/getEnterpriseEdgeList":
            rows = cast("list[Row]", cast("Row", result)["data"])
            return {f"edge {r['name']}": _edge(r) for r in rows}
        case "configuration/getConfiguration":
            return _configuration(cast("Row", result), "profile")
        case "edge/getEdgeConfigurationStack":
            out: Resources = {}
            for record in cast("list[Row]", result):
                if _ours(record):
                    out |= _configuration(record, "stack")
            return out
        case _:
            return {}


def answer(method: str, result: Json) -> Json:
    if not is_write(method) or not is_dict(result):
        return None
    if "object" in result:
        return _pick(result, OBJECT_ROW)
    return comparable({k: v for k, v in result.items() if k not in SCRUBBED_ANSWER})


@dataclass
class Ids:
    forward: dict[object, object] = field(default_factory=dict)

    def same(self, lab: object, fake: object) -> bool:
        return self.forward.setdefault(lab, fake) == fake

    def _named(self, lab: str, fake: str) -> bool | None:
        for pattern in NAMES_WITH_IDS:
            a, b = pattern.match(lab), pattern.match(fake)
            if a and b:
                ids = zip(a.groups()[1:], b.groups()[1:], strict=True)
                return a[1] == b[1] and all(self.same(int(x), int(y)) for x, y in ids)
        return None

    def _scalar(self, lab: Json, fake: Json, key: str) -> bool:
        if key in ID_KEYS and type(lab) is int and type(fake) is int:
            return self.same(lab, fake)
        if isinstance(lab, str) and isinstance(fake, str):
            if UUID.match(lab) and UUID.match(fake):
                return self.same(lab, fake)
            named = self._named(lab, fake)
            if named is not None:
                return named
        return lab == fake

    def differences(
        self, lab: Json, fake: Json, at: str = "", key: str = ""
    ) -> list[str]:
        if is_dict(lab) and is_dict(fake):
            out = [f"{at}.{k}" for k in lab.keys() ^ fake.keys()]
            for k in lab.keys() & fake.keys():
                out += self.differences(lab[k], fake[k], f"{at}.{k}", k)
            return out
        if is_list(lab) and is_list(fake):
            if len(lab) != len(fake):
                return [f"{at}[{len(lab)} != {len(fake)}]"]
            return [
                d
                for i, (x, y) in enumerate(zip(lab, fake, strict=True))
                for d in self.differences(x, y, f"{at}[{i}]", key)
            ]
        return [] if self._scalar(lab, fake, key) else [f"{at}: {lab!r} != {fake!r}"]


def recorded(method: str, *, holding: bool = False) -> Exchange:
    return next(
        e for e in recording() if e.method == method and (e.result or not holding)
    )


def lab_clone() -> Snapshot:
    record = cast(
        "Row", next(e.result for e in recording() if e.method == CONFIGURATION)
    )
    modules = {m["name"]: m for m in cast("list[Row]", record["modules"])}
    entry = {"record": _pick(record, PROFILE_RECORD), "modules": modules}
    stage: Row = {
        "profiles": {record["name"]: entry},
        "edges": {},
        "address_groups": [],
        "services": [],
    }
    return snapshot_from_json(
        stage, applications(), categories(), application_categories()
    )
