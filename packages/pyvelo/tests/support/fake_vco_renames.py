import functools
from collections.abc import Callable, Mapping, MutableMapping
from typing import Final

from fake_vco_behaviours import RULE_MODULES, Fake, NotModelled
from pyvelo.config.bindings.rules_put import GROUP_REFS
from pyvelo.core.json import Json, copy_json, is_dict, is_list
from pyvelo.testing import ModuleStore

RENAME_PROFILE: Final = "configuration/updateConfiguration"
RENAME_EDGE: Final = "edge/updateEdgeAttributes"
UPDATE_GROUP: Final = "enterprise/updateObjectGroup"


def _record_id(params: Mapping[str, Json]) -> int:
    found = params.get("id")
    if type(found) is not int:
        raise NotModelled(f"a rename without a record ID: {params!r}")
    return found


def _renamed(held: MutableMapping[str, Json], params: Mapping[str, Json]) -> Json:
    update = params.get("_update")
    name = update.get("name") if is_dict(update) else None
    if not isinstance(name, str):
        raise NotModelled(f"a rename without a new name: {params!r}")
    held["name"] = name
    return {"rows": 1}


def _rename_profile(store: ModuleStore, params: Mapping[str, Json]) -> Json:
    return _renamed(store.configurations[_record_id(params)], params)


def _rename_edge(store: ModuleStore, params: Mapping[str, Json]) -> Json:
    return _renamed(store.edges[_record_id(params)], params)


def _on_group_update(
    store: ModuleStore, params: Mapping[str, Json], result: Json
) -> None:
    del result
    group = store.objects[_record_id(params)]
    for module in (m for m in store.rows.values() if m.get("name") in RULE_MODULES):
        refs = module.get("refs")
        for ref in GROUP_REFS:
            held = refs.get(ref) if is_dict(refs) else None
            for row in held if is_list(held) else [held]:
                if is_dict(row) and row.get("enterpriseObjectId") == group["id"]:
                    row |= {"name": group["name"], "data": copy_json(group["data"])}


RENAME_HANDLERS: Final[
    Mapping[str, Callable[[ModuleStore, Mapping[str, Json]], Json]]
] = {
    RENAME_PROFILE: _rename_profile,
    RENAME_EDGE: _rename_edge,
}


def install(fake: Fake) -> None:
    fake.after[UPDATE_GROUP] = functools.partial(_on_group_update, fake.store)
