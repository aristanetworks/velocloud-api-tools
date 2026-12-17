from typing import Any, Final

from fake_vco_behaviours import RULE_MODULES
from pyvelo.testing import ModuleStore, RpcError

DELETE_GROUP: Final = "enterprise/deleteObjectGroup"
RULE_GROUP_KEY: Final = "dAddressGroup"


def _groups_used(value: object) -> set[object]:
    if isinstance(value, dict):
        rows: dict[str, Any] = value
        return {v for k, v in rows.items() if k == RULE_GROUP_KEY}.union(
            *map(_groups_used, rows.values())
        )
    if isinstance(value, list):
        items: list[object] = value
        return set().union(*map(_groups_used, items))
    return set()


def group_delete_refusal(store: ModuleStore, params: dict[str, Any]) -> RpcError | None:
    """The refusal for deleting a group a stored rule still names, else ``None``."""
    object_id = params.get("id")
    group = store.objects.get(object_id) if isinstance(object_id, int) else None
    if group is None:
        return None
    used = set().union(
        *(
            _groups_used(row.get("data"))
            for row in store.rows.values()
            if row.get("name") in RULE_MODULES
        )
    )
    if group["logicalId"] not in used:
        return None
    return RpcError(-32603, f"Object with id:{group['id']} is in use")
