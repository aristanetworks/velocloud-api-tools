import functools
import re
from typing import Final

from lab_stages import stage_json
from pyvelo.config.bindings.helpers import as_list
from pyvelo.core.json import Json, is_dict, is_list

type Path = tuple[str, ...]

NO_PATHS: Final[frozenset[Path]] = frozenset()

DROPPED: Final = frozenset({"ruleLogicalId", "angularUpdate"})
REF_ROW: Final = frozenset(
    {
        "ref",
        "enterpriseObjectId",
        "logicalId",
        "name",
        "segmentLogicalId",
        "segmentObjectId",
    }
)
SECRET: Final = re.compile(
    "psk|password|passphrase|secret|credential|token|apikey|privatekey", re.IGNORECASE
)
FIREWALL_RULE_NULLS: Final = ("comments", "securityServiceGroup")
FILTER_IDS: Final = frozenset({"ids", "defaultRouteFilterIds"})
OWNED: Final[tuple[Path, ...]] = (
    ("models",),
    ("segments", "*", "bgp"),
    ("segments", "*", "routeMapsVersion"),
    ("segments", "*", "css"),
    ("segments", "*", "vpn"),
)
FIRST_SAVES: Final = (
    (
        "Profile",
        "ut1-hub",
        "deviceSettings",
        "02-hub-profile-created",
        "03-hub-ge4-routed",
    ),
    (
        "Profile",
        "ut1-spoke",
        "deviceSettings",
        "07-spoke-profile-created",
        "08-hub-designated",
    ),
    ("Profile", "ut1-spoke", "QOS", "15-css-profile", "16-rules"),
    (
        "Edge",
        "ut1-hub-1",
        "deviceSettings",
        "04-hub-edge-provisioned",
        "05-hub-edge-ge4-bgp",
    ),
)
KINDS: Final = {"Profile": "profiles", "Edge": "edges"}


def is_module(value: Json) -> bool:
    return is_dict(value) and is_dict(value.get("data")) and "configurationId" in value


def _is_edge_data(value: dict[str, Json]) -> bool:
    return (
        is_list(value.get("routedInterfaces"))
        and "segments" in value
        and ("models" not in value)
    )


def _is_profile_data(value: dict[str, Json]) -> bool:
    return is_dict(value.get("models")) and "segments" in value


def _by_name(rows: Json) -> Json:
    if not is_list(rows):
        return rows
    return {str(row.get("name")): row for row in rows if is_dict(row)}


def _profile(found: dict[str, Json]) -> None:
    models = found["models"]
    for block in models.values() if is_dict(models) else ():
        if is_dict(block) and "routedInterfaces" in block:
            block["routedInterfaces"] = _by_name(block["routedInterfaces"])
    lan = found.get("lan")
    if is_dict(lan) and is_list(rows := lan.get("networks")):
        lan["networks"] = [
            {"override": False} | row if is_dict(row) else row for row in rows
        ]


def _is_firewall_rule(value: dict[str, Json]) -> bool:
    action = value.get("action")
    return "match" in value and is_dict(action) and "allow_or_deny" in action


def _filter_names(bgp: dict[str, Json]) -> dict[str, str]:
    return {
        str(row["id"]): str(row["name"])
        for row in as_list(bgp.get("filters"))
        if is_dict(row) and "id" in row and "name" in row
    }


def _bgp(value: Json, names: dict[str, str], key: str = "") -> Json:
    if is_list(value):
        if key in FILTER_IDS:
            return [names.get(v, v) if isinstance(v, str) else v for v in value]
        if key in {"neighbors", "filters"}:
            gone = {"id"} if key == "neighbors" else {"id", "version"}
            return [
                {k: _bgp(v, names, k) for k, v in row.items() if k not in gone}
                if is_dict(row)
                else row
                for row in value
            ]
        return [_bgp(item, names) for item in value]
    if is_dict(value):
        return {k: _bgp(v, names, k) for k, v in value.items()}
    return value


def _normal(value: Json, key: str = "") -> Json:
    if SECRET.search(key):
        return "<secret>"
    if is_list(value):
        return [_normal(item) for item in value]
    if not is_dict(value):
        return value
    if "ref" in value and "enterpriseObjectId" in value:
        return {k: v for k, v in value.items() if k in REF_ROW}
    found = {k: _normal(v, k) for k, v in value.items() if k not in DROPPED}
    if _is_firewall_rule(value):
        found = dict.fromkeys(FIREWALL_RULE_NULLS) | found
    if "bgp" in found:
        found.pop("routeMapsVersion", None)
    if is_dict(bgp := found.get("bgp")):
        found["bgp"] = _bgp(bgp, _filter_names(bgp))
    if _is_edge_data(value):
        found["routedInterfaces"] = _by_name(found["routedInterfaces"])
    if _is_profile_data(value):
        _profile(found)
    return found


def comparable(value: Json) -> Json:
    if is_module(value) and is_dict(value):
        return {
            "data": _normal(value["data"]),
            "refs": _normal(value.get("refs") or None),
        }
    return _normal(value)


def _lenient(path: Path, lenient: frozenset[Path]) -> bool:
    return any(path[: len(p)] == p for p in lenient)


def _diff(
    expected: Json, found: Json, at: Path, rel: Path, lenient: frozenset[Path]
) -> list[str]:
    if is_dict(expected) and is_dict(found):
        out: list[str] = []
        for key in [*expected, *(k for k in found if k not in expected)]:
            if key not in expected or key not in found:
                if not _lenient((*rel, key), lenient):
                    out.append(".".join((*at, key)))
                continue
            out += _diff(expected[key], found[key], (*at, key), (*rel, key), lenient)
        return out
    if is_list(expected) and is_list(found):
        segments = rel[-1:] == ("segments",)
        out = []
        for index in range(max(len(expected), len(found))):
            where = (*at, str(index))
            if index >= len(expected) or index >= len(found):
                out.append(".".join(where))
                continue
            inner = (*rel, "*" if segments else str(index))
            out += _diff(expected[index], found[index], where, inner, lenient)
        return out
    return [] if expected == found else [".".join(at)]


def differences(
    expected: Json, found: Json, *, lenient: frozenset[Path] = NO_PATHS
) -> list[str]:
    left, right = comparable(expected), comparable(found)
    if is_module(expected) and is_dict(left) and is_dict(right):
        return _diff(left["data"], right["data"], ("data",), (), lenient) + _diff(
            left["refs"], right["refs"], ("refs",), ("refs",), frozenset()
        )
    return _diff(left, right, (), (), lenient)


def _segment(entry: Json) -> str | None:
    found = entry.get("segment") if is_dict(entry) else None
    return str(found.get("name")) if is_dict(found) else None


def key_changes(before: Json, after: Json, at: Path = ()) -> frozenset[Path]:
    if not (is_dict(before) and is_dict(after)):
        return frozenset()
    out: set[Path] = set()
    for key in before.keys() | after.keys():
        if key not in before or key not in after:
            out.add((*at, key))
        elif key == "segments":
            old = {_segment(e): e for e in as_list(before[key])}
            new = {_segment(e): e for e in as_list(after[key])}
            for name in old.keys() & new.keys():
                out |= key_changes(old[name], new[name], (*at, key, "*"))
        else:
            out |= key_changes(before[key], after[key], (*at, key))
    return frozenset(out)


def module_at(kind: str, name: str, module: str, stage: str) -> dict[str, Json]:
    found = stage_json(stage)[KINDS[kind]]
    entry = found[name] if is_dict(found) else None
    modules = entry.get("modules") if is_dict(entry) else None
    row = modules.get(module) if is_dict(modules) else None
    if not is_dict(row):
        raise LookupError(f"{kind} {name} has no module {module} at {stage}")
    return row


@functools.cache
def first_save_paths(kind: str, module: str) -> frozenset[Path]:
    found: set[Path] = set()
    for k, name, m, before, after in FIRST_SAVES:
        if (k, m) == (kind, module):
            old = module_at(k, name, m, before)["data"]
            new = module_at(k, name, m, after)["data"]
            found |= key_changes(old, new)
    return frozenset(p for p in found if not _lenient(p, frozenset(OWNED)))
