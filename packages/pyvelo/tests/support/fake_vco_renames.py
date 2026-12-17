import functools
from collections.abc import Callable, Mapping
from typing import Any, Final, cast

from fake_vco_behaviours import GROUP_REF, Fake, Row
from pyvelo.core.json import Json
from pyvelo.testing import ModuleStore

RENAME_PROFILE: Final = "configuration/updateConfiguration"
RENAME_EDGE: Final = "edge/updateEdgeAttributes"
UPDATE_GROUP: Final = "enterprise/updateObjectGroup"


def _renamed(held: Row, params: dict[str, Any]) -> Row:
    held["name"] = cast("str", params["_update"]["name"])
    return {"rows": 1}


def _rename_profile(store: ModuleStore, params: dict[str, Any]) -> Row:
    return _renamed(store.configurations[cast("int", params["id"])], params)


def _rename_edge(store: ModuleStore, params: dict[str, Any]) -> Row:
    return _renamed(store.edges[cast("int", params["id"])], params)


def _on_group_update(store: ModuleStore, params: dict[str, Json], result: Json) -> None:
    del result
    name = params.get("name")
    if not isinstance(name, str):
        return
    for module in (m for m in store.rows.values() if m.get("name") == "firewall"):
        held = (module.get("refs") or {}).get(GROUP_REF) or []
        for row in cast("list[Row]", held if isinstance(held, list) else [held]):
            if row.get("enterpriseObjectId") == params["id"]:
                row["name"] = name


RENAME_HANDLERS: Final[Mapping[str, Callable[[ModuleStore, dict[str, Any]], Row]]] = {
    RENAME_PROFILE: _rename_profile,
    RENAME_EDGE: _rename_edge,
}


def install(fake: Fake) -> None:
    fake.after[UPDATE_GROUP] = functools.partial(_on_group_update, fake.store)
