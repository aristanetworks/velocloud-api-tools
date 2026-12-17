"""A UI VLAN address save and a UI profile rename, as the captured UI edits show.

edit = one changed place of a save: path (VLAN rows by VLAN ID), value or ABSENT.
"""

import copy
import functools
from collections.abc import Iterable, Sequence
from typing import Final, NamedTuple

from capture_export import EDGE_NAME, UI_EDIT_STAGES
from fake_vco_behaviours import INSERT, SETTINGS, NotModelled
from json_strings import object_at
from lab_stages import LAB, stage_json
from pyvelo.core.json import ABSENT, Absent, Json, Value, is_dict, is_list
from pyvelo.testing import ModuleStore

UI_EDITS: Final = LAB / "runs" / "ui-edits"
BEFORE, ADDRESS_EDITED, PROFILE_RENAMED = UI_EDIT_STAGES.values()
ANALYTICS: Final = "analyticsSettings"
VLAN_ID: Final = "vlanId"
ADDRESS: Final = "cidrIp"
UI_SAVED_AT: Final = "2026-12-15T13:31:00.000Z"


class VlanRow(NamedTuple):
    vlan_id: int


type Key = str | int | VlanRow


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
        vlan = row.get(VLAN_ID) if is_dict(row) else None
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


def _differences(before: Json, after: Json, at: tuple[Key, ...] = ()) -> list[Edit]:
    old, new = _keyed(before), _keyed(after)
    if old is None or new is None or type(before) is not type(after):
        return [] if before == after else [Edit(at, after)]
    if is_list(before) and old.keys() != new.keys():
        return [Edit(at, after)]
    return [
        edit
        for key in [*old, *(k for k in new if k not in old)]
        for edit in (
            _differences(old[key], new[key], (*at, key))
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
            parent[key] = copy.deepcopy(value)
        return
    if is_list(parent) and not isinstance(value, Absent):
        index = parent.index(_child(parent, key)) if isinstance(key, VlanRow) else key
        if isinstance(index, int):
            parent[index] = copy.deepcopy(value)
            return
    raise NotModelled(f"a UI save putting {value!r} at {key!r}")


def applied(data: Json, edits: Iterable[Edit]) -> None:
    for path, value in edits:
        *parents, last = path
        _put(functools.reduce(_child, parents, data), last, value)


@functools.cache
def _captured_save() -> tuple[Edit, ...]:
    return tuple(_differences(device_data(BEFORE), device_data(ADDRESS_EDITED)))


def ui_address_save(address: str) -> list[Edit]:
    return [
        Edit(path, address) if path[-1] == ADDRESS else Edit(path, value)
        for path, value in _captured_save()
    ]


def ui_save_vlan_address(store: ModuleStore, edge_id: int, address: str) -> None:
    config_id = store.stacks[edge_id][0]
    settings = store.module_row(config_id, SETTINGS)
    store.other_writer(
        settings["id"], lambda row: applied(row["data"], ui_address_save(address))
    )
    modules = {
        r["name"] for r in store.rows.values() if r["configurationId"] == config_id
    }
    if ANALYTICS not in modules:
        added = object_at(edge_modules(ADDRESS_EDITED), ANALYTICS)
        _ = store.handle(
            INSERT,
            {"configurationId": config_id, "name": ANALYTICS, "data": added["data"]},
        )


def ui_rename_profile(store: ModuleStore, config_id: int, name: str) -> None:
    row = store.configurations[config_id]
    version = int(row.get("version") or 0) + 1
    row.update(name=name, modified=UI_SAVED_AT, version=str(version))
