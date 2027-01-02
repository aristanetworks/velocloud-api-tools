import copy
import functools
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Final, cast

from lab_stages import LAB, application_categories, applications, categories
from lab_vco import VERSION_READ
from pyvelo.core.json import Json, JsonPath, is_dict, is_list, map_nodes
from pyvelo.manage.bindings.helpers import as_list, as_object, rows_at
from pyvelo.manage.snapshot import (
    EDGE_MODULES,
    EDGE_MODULES_IF_PRESENT,
    EDGE_RECORD,
    LICENCE,
    OBJECT_ROW,
    PROFILE_MODULES,
    PROFILE_RECORD,
    Snapshot,
    snapshot_from_json,
)
from wire_approx import comparable

type Row = dict[str, Any]
type Resources = dict[str, Json]

RUN: Final = LAB / "runs" / "u1-apply"
OURS: Final = "ut1-"
EDGE_SPECIFIC: Final = "Edge Specific Profile"
UNRECORDED: Final = frozenset({VERSION_READ})
SERVICE_GROUP_READ: Final = ("enterprise/getObjectGroups", "port_group")
HUB_NAME: Final = re.compile(r"^(.+)_(\d+)_(\d+)_(\d+)$")
VNF_NAME: Final = re.compile(r"^(Edge VNF)-(\d+)-\d+$")
NAMES_WITH_IDS: Final = {
    HUB_NAME: ("configuration", "module", "object"),
    VNF_NAME: ("edge",),
}
COMMENT_DATE: Final = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")
UUID: Final = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
TABLES: Final = {
    "enterpriseId": "enterprise",
    "configurationId": "configuration",
    "edgeId": "edge",
    "licenseId": "license",
    "edgeLicenseId": "license",
    "moduleId": "module",
    "enterpriseObjectId": "object",
    "segmentObjectId": "object",
    "parentGroupId": "object",
}
RECORD_TABLES: Final = {
    "profile": "configuration",
    "stack": "configuration",
    "edge": "edge",
}
SENT_TABLES: Final = {
    "configuration/getConfiguration": "configuration",
    "configuration/deleteConfiguration": "configuration",
    "configuration/updateConfiguration": "configuration",
    "edge/deleteEdge": "edge",
    "configuration/updateConfigurationModule": "module",
    "edge/enableEdgeForEdgeHub": "edge",
    "edge/enableEdgeForBackHaul": "edge",
}
ANSWERED_TABLES: Final = {
    "configuration/cloneEnterpriseTemplate": "configuration",
    "edge/edgeProvision": "edge",
}
CONFIGURATION: Final = "configuration/getConfiguration"
UPDATE: Final = "configuration/updateConfigurationModule"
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
    def put_back(_: JsonPath, node: Json) -> Json:
        if not is_dict(node) or set(node) != {"$module"}:
            return node
        return json.loads((root / "modules" / f"{node['$module']}.json").read_text())

    return map_nodes(value, put_back)


@dataclass(frozen=True)
class LabRun:
    label: str
    limit: int | None
    hand: bool
    files: dict[str, str]
    exchanges: tuple[Exchange, ...]


def _exchanges(path: Path, root: Path) -> tuple[Exchange, ...]:
    found = _modules_put_back(json.loads(path.read_text()), root)
    return tuple(
        Exchange(
            e["method"],
            e["request"].get("params") or {},
            e["response"].get("result", {"error": e["response"].get("error")}),
        )
        for e in _rows(found)
    )


@functools.cache
def recording(root: Path = RUN) -> tuple[Exchange, ...]:
    return _exchanges(root / "exchanges.json", root)


@functools.cache
def chain(name: str) -> tuple[LabRun, ...]:
    root = LAB / "runs" / name
    return tuple(
        LabRun(
            run["label"],
            run["limit"],
            run["hand"],
            run["files"],
            _exchanges(root / "exchanges" / f"{run['label']}.json", root),
        )
        for run in json.loads((root / "runs.json").read_text())
    )


def _rows(value: Json, *path: str) -> list[Row]:
    return rows_at(value, *path)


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
    licences: list[Json] = [_pick(r, LICENCE) for r in _rows(row, "licenses")]
    edge: dict[str, Json] = {
        **as_object(_pick(row, EDGE_RECORD - {"ha"})),
        "licenses": licences,
    }
    return edge


def _without_empty_nsd_routes(module: Row) -> Row:
    # The VCO added these to a profile's edges until December 2026, and no longer does.
    module = copy.deepcopy(module)
    for entry in _rows(as_object(module.get("data")), "segments"):
        routes = as_object(entry.get("routes"))
        for key in ("nsd", "nsdV6"):
            if routes.get(key) == []:
                del routes[key]
    return module


def _configuration(record: Row, at: str) -> Resources:
    out: Resources = {f"{at} {record['name']}": _pick(record, PROFILE_RECORD)}
    edge = record["name"] == EDGE_SPECIFIC
    kept = EDGE_MODULES | EDGE_MODULES_IF_PRESENT if edge else PROFILE_MODULES
    for module in _rows(record, "modules"):
        if module["name"] in kept:
            out[f"{at} {record['name']} {module['name']}"] = {
                "id": module["id"],
                "configurationId": module["configurationId"],
                "module": comparable(_without_empty_nsd_routes(module)),
            }
    return out


def resources(method: str, params: Row, result: Json) -> Resources:
    if method in ROWS:
        rows = [r for r in _rows(result) if _ours(r)]
        kind = params.get("type", "profile")
        return {f"{kind} {_head(r['name'])}": _pick(r, ROWS[method]) for r in rows}
    match method:
        case "enterprise/getEnterpriseEdgeList":
            rows = _rows(result, "data")
            return {f"edge {r['name']}": _edge(r) for r in rows}
        case "configuration/getConfiguration":
            return _configuration(as_object(result), "profile")
        case "edge/getEdgeConfigurationStack":
            out: Resources = {}
            for record in _rows(result):
                if _ours(record) or record["name"] == EDGE_SPECIFIC:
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


def _table(key: str, at: str) -> str:
    if key != "id":
        return TABLES[key]
    record = re.sub(r"\[\d+\]", "", at).rsplit(".", 2)[-2]
    if record == "licenses":
        return "license"
    words = record.split()
    if words[-1] in PROFILE_MODULES | EDGE_MODULES_IF_PRESENT:
        return "module"
    if words[-1] == "sent":
        return SENT_TABLES.get(words[-2], "object")
    if words[-1] == "answered":
        return ANSWERED_TABLES.get(words[-2], "object")
    return RECORD_TABLES.get(words[0], "object")


@dataclass
class Ids:
    forward: dict[tuple[str, object], object] = field(default_factory=dict)
    backward: dict[tuple[str, object], object] = field(default_factory=dict)

    def same(self, table: str, lab: object, fake: object) -> bool:
        return (
            self.forward.setdefault((table, lab), fake) == fake
            and self.backward.setdefault((table, fake), lab) == lab
        )

    def _named(self, lab: str, fake: str) -> bool | None:
        for pattern, tables in NAMES_WITH_IDS.items():
            a, b = pattern.match(lab), pattern.match(fake)
            if a and b:
                ids = zip(tables, a.groups()[1:], b.groups()[1:], strict=True)
                return a[1] == b[1] and all(
                    self.same(t, int(x), int(y)) for t, x, y in ids
                )
        return None

    def _scalar(self, lab: Json, fake: Json, key: str, at: str) -> bool:
        if (key in TABLES or key == "id") and type(lab) is int and type(fake) is int:
            return self.same(_table(key, at), lab, fake)
        if isinstance(lab, str) and isinstance(fake, str):
            if key == "date" and COMMENT_DATE.match(lab) and COMMENT_DATE.match(fake):
                return self.same("commentDate", lab, fake)
            if UUID.match(lab) and UUID.match(fake):
                return self.same("logicalId", lab, fake)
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
        return (
            [] if self._scalar(lab, fake, key, at) else [f"{at}: {lab!r} != {fake!r}"]
        )


def recorded(method: str, *, holding: bool = False) -> Exchange:
    return next(
        e for e in recording() if e.method == method and (e.result or not holding)
    )


def lab_clone() -> Snapshot:
    record = cast(
        "Row", next(e.result for e in recording() if e.method == CONFIGURATION)
    )
    modules = {m["name"]: m for m in _rows(record, "modules")}
    entry = {"record": _pick(record, PROFILE_RECORD), "modules": modules}
    stage: Row = {
        "profiles": {record["name"]: entry},
        "edges": {},
        "address_groups": [],
        "service_groups": [],
        "services": [],
    }
    return snapshot_from_json(
        stage, applications(), categories(), application_categories()
    )


def lab_edge_module(which: str) -> Row:
    stack = _rows(recorded("edge/getEdgeConfigurationStack").result)
    (own,) = (c for c in stack if c["name"] == EDGE_SPECIFIC)
    (module,) = (m for m in own["modules"] if m["name"] == which)
    return module


def _service_group_read(exchange: Exchange) -> bool:
    return (exchange.method, exchange.params.get("type")) == SERVICE_GROUP_READ


def _hub_usage_read(exchange: Exchange) -> bool:
    return "edgeQOSUsage" in as_list(exchange.params.get("with"))


def _other_edges_read(exchange: Exchange) -> bool:
    # Made only beside edges no file states; the lab has some, recordings omit them.
    return exchange.method == "enterprise/getEnterpriseEdgeList" and (
        "configuration" in as_list(exchange.params.get("with"))
    )


ADDED_READS: Final = (_service_group_read, _hub_usage_read)


# Keys that pyvelo writes as the UI does since these runs were recorded.
_WRITTEN_SINCE: Final = re.compile(
    r"\.match\.dPortGroup$"
    r"|\.routedInterfaces\.\w+\.vnfInsertion$"
    r"|\.routedInterfaces\.\w+\.v6Detail\.dhcpServer\.(ip|options|prefixDelegation)$"
    r"|\.routedInterfaces\.\w+\.dhcpServer\.options: \[\] != None$"
)


def unexpected(differences: Iterable[str]) -> list[str]:
    return [d for d in differences if not _WRITTEN_SINCE.search(d)]


def _sent(exchange: Exchange) -> Json:
    # Edge lists are now read by ID and with high availability; the recordings were not.
    if exchange.method != "enterprise/getEnterpriseEdgeList":
        return comparable(exchange.params)
    params = {k: v for k, v in exchange.params.items() if k != "sortBy"}
    if "with" in params:
        params["with"] = [w for w in as_list(params["with"]) if w != "ha"]
    return comparable(params)


def _modules_read(exchange: Exchange) -> dict[int, Row]:
    records = {
        CONFIGURATION: [as_object(exchange.result)],
        "edge/getEdgeConfigurationStack": _rows(exchange.result),
    }.get(exchange.method, [])
    return {m["id"]: m for r in records for m in _rows(r, "modules")}


def _conditional_write_differences(
    want: Exchange, got: Exchange, lab: dict[int, Row], fake: dict[int, Row], at: str
) -> tuple[Exchange, Exchange, list[str]]:
    """Both without the version, which must be the one last read.

    A recording that sends no version has *got* send the refs it leaves out, which
    must be ones the lab run sent just as it had read them.
    """
    if got.method != UPDATE or "version" not in got.params:
        return want, got, []
    found: list[str] = []
    if "version" in want.params:
        if want.params["version"] != lab[want.params["id"]]["version"]:
            found.append(f"{at}: the recorded version is not the one read")
        sent = {k: v for k, v in want.params.items() if k != "version"}
        want = replace(want, params=sent)
        fills_refs = False
    else:
        fills_refs = True
    params = {k: v for k, v in got.params.items() if k != "version"}
    if got.params["version"] != fake[params["id"]]["version"]:
        found.append(f"{at}: the version is not the one read")
    if fills_refs and "refs" not in params["_update"]:
        sent, read = want.params["_update"]["refs"], lab[want.params["id"]].get("refs")
        if comparable(sent or None) != comparable(read or None):
            found.append(f"{at}: changed refs were left out")
        refs = fake[params["id"]].get("refs") or {}
        params["_update"] = {**params["_update"], "refs": refs}
    return want, replace(got, params=params), found


def exchange_differences(
    ids: Ids, lab: tuple[Exchange, ...], fake: list[Exchange], label: str
) -> list[str]:
    unrecorded = [added for added in ADDED_READS if not any(map(added, lab))]

    def compared(exchange: Exchange) -> bool:
        return exchange.method not in UNRECORDED and not any(
            left_out(exchange) for left_out in (_other_edges_read, *unrecorded)
        )

    lab = tuple(e for e in lab if compared(e))
    fake = [e for e in fake if compared(e)]
    methods = [e.method for e in lab], [e.method for e in fake]
    found = [] if methods[0] == methods[1] else [f"{label}: methods {methods}"]
    lab_modules, fake_modules = dict[int, Row](), dict[int, Row]()
    for n, (want, got) in enumerate(zip(lab, fake, strict=False), start=1):
        if want.method != got.method:
            break
        at = f"{label} {n} {want.method}"
        lab_modules |= _modules_read(want)
        fake_modules |= _modules_read(got)
        want, got, unlike = _conditional_write_differences(  # noqa: PLW2901
            want, got, lab_modules, fake_modules, at
        )
        found += unlike
        found += ids.differences(
            resources(want.method, want.params, want.result),
            resources(got.method, got.params, got.result),
            at,
        )
        found += ids.differences(_sent(want), _sent(got), f"{at} sent")
        if is_write(want.method):
            found += ids.differences(
                answer(want.method, want.result),
                answer(got.method, got.result),
                f"{at} answered",
            )
    return unexpected(found)
