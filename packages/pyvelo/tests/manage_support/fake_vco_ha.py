from manage_testing import ModuleStore
from pyvelo.core.json import Json
from pyvelo.manage.bindings.helpers import as_object, is_enabled

type Row = dict[str, Json]


def _block(store: ModuleStore, edge_id: int) -> Row:
    stack = store.stacks.get(edge_id)
    if stack is None:
        return {}
    settings = store.module_row(stack.edge, "deviceSettings")
    return as_object(as_object(settings.get("data")).get("ha"))


def with_high_availability(store: ModuleStore, edge_id: int, *, block: bool) -> Row:
    paired = is_enabled(_block(store, edge_id))
    state = "PENDING_INIT" if paired else "UNCONFIGURED"
    reported: Row = {"haState": store.edges[edge_id].get("haState", state)}
    if block:
        other = store.edges[edge_id].get("ha", {"type": "NONE"})
        reported["ha"] = {"type": "ACTIVE_STANDBY"} if paired else other
    return reported
