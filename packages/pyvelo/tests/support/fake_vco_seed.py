import copy
import json
from pathlib import Path
from typing import Any, Final, cast

from lab_replay import RUN
from lab_stages import FIXTURES, WRITE_CHECKS, Stage, entries, stage_json
from pyvelo.core.json import Json
from pyvelo.testing import ModuleStore

type Row = dict[str, Any]

TEMPLATE: Final[Stage] = (WRITE_CHECKS, "07-firewall-on-create.0-setup")
UNSAVED_SETTINGS: Final = RUN / "modules" / "e323c7661c7f9a43.json"
LICENCE: Final = "lab-licence"
EDGE_SPECIFIC: Final = "Edge Specific Profile"
SERVICE_TYPES: Final = frozenset({"edgeHub", "cloudSecurityService"})
LICENCE_STAGE: Final = "04-hub-edge-provisioned"
CSS_STAGE: Final = "17-spoke-edges"


def _rows(refs: Json) -> list[Row]:
    held = cast("dict[str, Row | list[Row]]", refs or {})
    return [
        row
        for value in held.values()
        for row in (value if isinstance(value, list) else [value])
    ]


def _modules(entry: Row) -> list[Row]:
    return list(cast("dict[str, Row]", entry["modules"]).values())


def _hold(store: ModuleStore, row: Row, *, replace: bool = False) -> None:
    object_id = cast("int", row.get("enterpriseObjectId", row.get("id")))
    if object_id in store.objects and not replace:
        return
    store.add_object(
        object_id,
        logical_id=row["logicalId"],
        name=row["name"],
        type_=row["type"],
        object_=row["object"],
        data=row["data"],
    )
    held = store.objects[object_id]
    held.update(version=str(row.get("version") or "0"), description=None)
    if row.get("edgeId") is not None:
        held["edgeId"] = row["edgeId"]


def _profile(store: ModuleStore, entry: Row) -> None:
    store.add_configuration({**entry["record"], "modules": _modules(entry)})
    for module in _modules(entry):
        for row in _rows(module.get("refs")):
            _hold(store, row)


def _edge(store: ModuleStore, entry: Row, profiles: dict[str, Row]) -> None:
    record: Row = entry["record"]
    (config_id,) = {m["configurationId"] for m in _modules(entry)}
    store.add_configuration(
        {"id": config_id, "name": EDGE_SPECIFIC, "modules": _modules(entry)}
    )
    store.add_edge(
        record["id"],
        logical_id=record["logicalId"],
        name=record["name"],
        model_number=record["modelNumber"],
    )
    licences = copy.deepcopy(record.get("licenses") or [])
    store.edges[record["id"]]["licenses"] = licences
    if licences:
        store.edges[record["id"]]["edgeLicenseId"] = licences[0]["id"]
    profile = profiles[entry["profile"]]["record"]["id"]
    store.add_stack(config_id, profile, edge_id=record["id"])
    for module in _modules(entry):
        for row in _rows(module.get("refs")):
            _hold(store, row)


def _template(store: ModuleStore) -> None:
    root, stage = TEMPLATE
    (found,) = entries(stage_json(stage, root), "profiles").values()
    entry = cast("Row", found)
    _profile(store, entry)
    config_id = entry["record"]["id"]
    store.configurations[config_id]["name"] = "template"
    (settings,) = (
        r
        for r in store.rows.values()
        if (r["configurationId"], r["name"]) == (config_id, "deviceSettings")
    )
    settings["data"] = json.loads(UNSAVED_SETTINGS.read_text())["data"]
    store.object_store.template = config_id


def _licence() -> Row:
    found = stage_json(LICENCE_STAGE, FIXTURES)
    edge = cast("Row", next(iter(entries(found, "edges").values())))
    return {**edge["record"]["licenses"][0], "name": LICENCE}


def seed(store: ModuleStore, stage: str | None, root: Path = FIXTURES) -> None:
    _template(store)
    store.object_store.licenses = [_licence()]
    found = stage_json(stage, root) if stage is not None else {}
    kept = SERVICE_TYPES if stage is not None else {"cloudSecurityService"}
    css = found if stage is not None else stage_json(CSS_STAGE, FIXTURES)
    for row in cast("list[Row]", found.get("address_groups", [])):
        _hold(store, row, replace=True)
    for row in cast("list[Row]", css.get("services", [])):
        if row["type"] in kept:
            _hold(store, row, replace=True)
    profiles = cast("dict[str, Row]", found.get("profiles", {}))
    for entry in profiles.values():
        _profile(store, entry)
    for entry in cast("dict[str, Row]", found.get("edges", {})).values():
        _edge(store, entry, profiles)
