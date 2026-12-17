from collections.abc import Mapping
from typing import Final

from fake_vco_behaviours import RULE_MODULES, group_ids_used
from pyvelo.core.json import Json
from pyvelo.testing import ModuleStore, RpcError

DELETE_GROUP: Final = "enterprise/deleteObjectGroup"


def group_delete_refusal(
    store: ModuleStore, params: Mapping[str, Json]
) -> RpcError | None:
    object_id = params.get("id")
    group = store.objects.get(object_id) if isinstance(object_id, int) else None
    if group is None:
        return None
    used = set().union(
        *(
            group_ids_used(row.get("data"))
            for row in store.rows.values()
            if row.get("name") in RULE_MODULES
        )
    )
    if group["logicalId"] not in used:
        return None
    return RpcError(-32603, f"Object with id:{group['id']} is in use")
