"""edit = one changed place of a UI save: a path (VLAN rows by ID), value or ABSENT."""

import functools
from collections.abc import Iterable, Sequence
from typing import Any, Final, NamedTuple

from capture_export import EDGE_NAME, PROFILE_NAME, UI_EDIT_STAGES
from fake_vco_behaviours import INSERT, SETTINGS, NotModelled
from json_strings import object_at
from lab_stages import LAB, snapshot, stage_json
from manage_testing import ModuleStore
from pyvelo.core.json import ABSENT, Absent, Json, Value, copy_json, is_dict, is_list
from pyvelo.manage.snapshot import vco_id

UI_EDITS: Final = LAB / "runs" / "ui-edits"
BEFORE, ADDRESS_EDITED, PROFILE_RENAMED = UI_EDIT_STAGES.values()
ANALYTICS: Final = "analyticsSettings"
_VLAN_ID: Final = "vlanId"
_UI_SAVED_AT: Final = "2026-12-15T13:31:00.000Z"
_CAPTURED: Final = snapshot(BEFORE, UI_EDITS)
CAPTURED_EDGE: Final = vco_id(_CAPTURED.edges[EDGE_NAME].record)
CAPTURED_PROFILE: Final = vco_id(_CAPTURED.profiles[PROFILE_NAME].record)


class VlanRow(NamedTuple):
    vlan_id: int


type Key = str | int | VlanRow

_CIDR_IP: Final[tuple[Key, ...]] = ("lan", "networks", VlanRow(10), "cidrIp")


class Edit(NamedTuple):
    path: tuple[Key, ...]
    value: Value


def edge_modules(stage: str) -> dict[str, Json]:
    return object_at(stage_json(stage, UI_EDITS), "edges", EDGE_NAME, "modules")


def device_data(stage: str) -> dict[str, Json]:
    return object_at(edge_modules(stage), SETTINGS, "data")


def _vlan_rows(value: Sequence[Json]) -> dict[Key, Json] | None:
    rows: dict[Key, Json] = {}
    for row in value:
        vlan = row.get(_VLAN_ID) if is_dict(row) else None
        if type(vlan) is not int:
            return None
        rows[VlanRow(vlan)] = row
    return rows


def _keyed(value: Json) -> dict[Key, Json] | None:
    if is_dict(value):
        return dict[Key, Json](value.items())
    if is_list(value):
        rows = _vlan_rows(value)
        return rows if rows is not None else dict[Key, Json](enumerate(value))
    return None


def differences(before: Json, after: Json, at: tuple[Key, ...] = ()) -> list[Edit]:
    old, new = _keyed(before), _keyed(after)
    if old is None or new is None or type(before) is not type(after):
        return [] if before == after else [Edit(at, after)]
    if is_list(before) and old.keys() != new.keys():
        return [Edit(at, after)]
    return [
        edit
        for key in [*old, *(k for k in new if k not in old)]
        for edit in (
            differences(old[key], new[key], (*at, key))
            if key in old and key in new
            else [Edit((*at, key), new.get(key, ABSENT))]
        )
    ]


def _child(value: Json, key: Key) -> Json:
    keyed = _keyed(value)
    if keyed is None or key not in keyed:
        raise NotModelled(f"a UI save at {key!r}, which the row lacks")
    return keyed[key]


def _put(parent: Json, key: Key, value: Value) -> None:
    if is_dict(parent) and isinstance(key, str):
        if isinstance(value, Absent):
            _ = parent.pop(key, None)
        else:
            parent[key] = copy_json(value)
        return
    if is_list(parent) and not isinstance(value, Absent):
        index = parent.index(_child(parent, key)) if isinstance(key, VlanRow) else key
        if isinstance(index, int) and 0 <= index < len(parent):
            parent[index] = copy_json(value)
            return
    raise NotModelled(f"a UI save putting {value!r} at {key!r}")


def applied(data: Json, edits: Iterable[Edit]) -> None:
    for path, value in edits:
        *parents, last = path
        _put(functools.reduce(_child, parents, data), last, value)


@functools.cache
def _captured_save() -> tuple[Edit, ...]:
    return tuple(differences(device_data(BEFORE), device_data(ADDRESS_EDITED)))


def ui_address_save(address: str) -> list[Edit]:
    captured = _captured_save()
    if all(path != _CIDR_IP for path, _ in captured):
        raise NotModelled(f"a captured UI save without an address at {_CIDR_IP!r}")
    return [
        Edit(path, address if path == _CIDR_IP else value) for path, value in captured
    ]


def ui_save_vlan_address(store: ModuleStore, edge_id: int, address: str) -> None:
    config_id = store.stacks[edge_id].edge
    settings = store.module_row(config_id, SETTINGS)
    # A repeated save replays the captured edits; only a first save was captured.
    store.other_writer(
        settings["id"], lambda row: applied(row["data"], ui_address_save(address))
    )
    if not any(
        (r["configurationId"], r["name"]) == (config_id, ANALYTICS)
        for r in store.rows.values()
    ):
        added = object_at(edge_modules(ADDRESS_EDITED), ANALYTICS)
        _ = store.handle(
            INSERT,
            {"configurationId": config_id, "name": ANALYTICS, "data": added["data"]},
        )


def ui_rename_profile(store: ModuleStore, config_id: int, name: str) -> None:
    row = store.configurations.get(config_id)
    if row is None:
        raise NotModelled(
            f"a UI rename of configuration {config_id}, which is not held"
        )
    version = int(row.get("version") or 0) + 1
    row.update(name=name, modified=_UI_SAVED_AT, version=str(version))


def ui_drops_override(routed_rows: Iterable[dict[str, Any]]) -> None:
    for row in routed_rows:
        if row.get("override") is False:
            del row["override"]
