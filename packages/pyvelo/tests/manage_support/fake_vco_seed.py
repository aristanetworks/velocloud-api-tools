import json
from pathlib import Path
from typing import Any, Final, cast

from lab_replay import EDGE_SPECIFIC, RUN
from lab_stages import (
    FIXTURES,
    SPOKE_EDGES_STAGE,
    WRITE_CHECKS,
    Stage,
    entries,
    stage_json,
)
from manage_testing import ModuleStore
from manage_testing.object_store import generated_logical_id
from pyvelo.core.json import Json, copy_json, is_dict, is_list
from pyvelo.manage.bindings.helpers import as_object, rows_at

type Row = dict[str, Any]

PROFILE_KEPT: Final = ("configurationType", "schemaVersion")
"""What an edge's own configuration has in common with its profile."""

TEMPLATE: Final[Stage] = (WRITE_CHECKS, "07-firewall-on-create.0-setup")
UNSAVED_SETTINGS: Final = RUN / "modules" / "4235bb936188aacf.json"
LICENCE: Final = "lab-licence"
SERVICE_TYPES: Final = frozenset({"edgeHub", "cloudSecurityService"})
LICENCE_STAGE: Final = "04-hub-edge-provisioned"


def _rows(refs: Json) -> list[Row]:
    return [
        row
        for value in as_object(refs).values()
        for row in (value if is_list(value) else [value])
        if is_dict(row)
    ]


def _modules(entry: Row) -> list[Row]:
    return [m for m in as_object(entry["modules"]).values() if is_dict(m)]


def _objects(value: Json) -> dict[str, dict[str, Json]]:
    return {name: row for name, row in as_object(value).items() if is_dict(row)}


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
    profile: Row = profiles[entry["profile"]]["record"]
    (config_id,) = {m["configurationId"] for m in _modules(entry)}
    store.add_configuration(
        {
            **{k: profile[k] for k in PROFILE_KEPT},
            "id": config_id,
            "logicalId": generated_logical_id(config_id),
            "name": EDGE_SPECIFIC,
            "modules": _modules(entry),
        }
    )
    store.add_edge(
        record["id"],
        logical_id=record["logicalId"],
        name=record["name"],
        model_number=record["modelNumber"],
    )
    licences = copy_json(record.get("licenses") or [])
    store.edges[record["id"]]["licenses"] = licences
    if licences:
        store.edges[record["id"]]["edgeLicenseId"] = licences[0]["id"]
    store.add_stack(config_id, profile["id"], edge_id=record["id"])
    for module in _modules(entry):
        for row in _rows(module.get("refs")):
            _hold(store, row)


def _template(store: ModuleStore) -> None:
    root, stage = TEMPLATE
    entry: Row
    (entry,) = entries(stage_json(stage, root), "profiles").values()
    _profile(store, entry)
    config_id = entry["record"]["id"]
    store.configurations[config_id]["name"] = "template"
    settings = store.module_row(config_id, "deviceSettings")
    settings["data"] = json.loads(UNSAVED_SETTINGS.read_text())["data"]
    store.object_store.template = config_id


def _licence() -> Row:
    found = stage_json(LICENCE_STAGE, FIXTURES)
    edge: Row = next(iter(entries(found, "edges").values()))
    return {**edge["record"]["licenses"][0], "name": LICENCE}


def seed(store: ModuleStore, stage: str | None, root: Path = FIXTURES) -> None:
    _template(store)
    store.object_store.licenses = [_licence()]
    found = stage_json(stage, root) if stage is not None else {}
    kept = SERVICE_TYPES if stage is not None else {"cloudSecurityService"}
    css = found if stage is not None else stage_json(SPOKE_EDGES_STAGE, FIXTURES)
    for row in rows_at(found, "address_groups"):
        _hold(store, row, replace=True)
    for row in rows_at(css, "services"):
        if row["type"] in kept:
            _hold(store, row, replace=True)
    profiles: dict[str, Row] = _objects(found.get("profiles"))
    for entry in profiles.values():
        _profile(store, entry)
    for entry in _objects(found.get("edges")).values():
        _edge(store, entry, profiles)
