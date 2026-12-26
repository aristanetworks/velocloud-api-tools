from typing import Final

from manage_testing import ModuleStore
from manage_testing.answers import RpcError, validation_error
from pyvelo.core.json import Json
from pyvelo.manage.bindings.helpers import as_object, is_enabled, named_row, rows_at
from pyvelo.wire.families import block_key

type Row = dict[str, Json]

SETTINGS: Final = "deviceSettings"
COMPLETED: Final[Row] = {
    "haGracefulSwitchover": False,
    "preEmptSwitchover": False,
    "haFailoverCount": 7,
}


def _settings(store: ModuleStore, configuration: int) -> Row:
    return as_object(store.module_row(configuration, SETTINGS).get("data"))


def with_high_availability(store: ModuleStore, edge_id: int, *, block: bool) -> Row:
    stack = store.stacks.get(edge_id)
    settings = {} if stack is None else _settings(store, stack.edge)
    paired = is_enabled(as_object(settings.get("ha")))
    edge = store.edges[edge_id]
    state = "PENDING_INIT" if paired else "UNCONFIGURED"
    reported: Row = {"haState": edge.get("haState", state)}
    if block:
        other = edge.get("ha", {"type": "NONE"})
        reported["ha"] = {"type": "ACTIVE_STANDBY"} if paired else other
    return reported


def _profile_block(profile: Row, model: str) -> Row:
    models = as_object(profile.get("models"))
    return as_object(models.get(block_key(model, models)))


def _own(settings: Row, port: str) -> Row | None:
    return named_row(rows_at(settings, "lan", "interfaces"), port)


def _made_routed(settings: Row, port: str) -> Row | None:
    row = named_row(rows_at(settings, "routedInterfaces"), port)
    return row if row is not None and row.get("override") is True else None


def _routed_refusal(row: Row, port: str) -> RpcError | None:
    if row.get("wanOverlay") == "DISABLED":
        return None
    return validation_error(
        "ha.interface",
        f"Invalid interface [{port}] specified for ACTIVE_STANDBY HA",
        code="HA00000001",
    )


def _port_refusal(row: Row | None) -> RpcError | None:
    at = "ha.interface"
    if row is None:
        return validation_error(
            at,
            "HA interface must be converted to Switch type with mode as Access Port",
            code="PFS000024",
        )
    if row.get("disabled") is True:
        return validation_error(
            at, "Cannot configure HA on disabled interface", code="PFS000024"
        )
    if row.get("portMode") != "access":
        return validation_error(
            at,
            "Cannot configure HA on interface with mode as Trunk Port. Mode should"
            ' be "Access Port" to enable HA Active Standby Pair',
            code="PFS000025",
        )
    return None


def on_ha_write(store: ModuleStore, new: Row, old: Row | None) -> None:
    """Refuse and complete a device settings write as the lab did."""
    if old is None or new.get("name") != SETTINGS:
        return
    settings = as_object(new.get("data"))
    for edge_id, stack in store.stacks.items():
        if edge_id not in store.edges:
            continue
        model = str(store.edges[edge_id].get("modelNumber"))
        if stack.edge == new.get("configurationId"):
            was = as_object(as_object(old.get("data")).get("ha"))
            _on_edge(settings, was, _settings(store, stack.profile), model)
        elif stack.profile == new.get("configurationId"):
            _on_profile(settings, _settings(store, stack.edge), store, edge_id)


def _on_edge(settings: Row, was: Row, profile: Row, model: str) -> None:
    block = as_object(settings.get("ha"))
    if not is_enabled(block):
        return
    port = str(block.get("interface"))
    if is_enabled(was) and was.get("interface") != port:
        raise validation_error(
            "ha.interface",
            "Interface cannot be updated when ACTIVE_STANDBY HA is enabled",
            code="HA00000005",
        )
    inherited = rows_at(_profile_block(profile, model), "lan", "interfaces")
    routed = _made_routed(settings, port)
    refusal = None if routed is None else _routed_refusal(routed, port)
    row = _own(settings, port) or named_row(inherited, port)
    if (refusal := refusal or _port_refusal(row)) is not None:
        raise refusal
    settings["ha"] = {**COMPLETED, **block}


def _on_profile(profile: Row, edge: Row, store: ModuleStore, edge_id: int) -> None:
    block = as_object(edge.get("ha"))
    port = str(block.get("interface"))
    if not is_enabled(block) or _own(edge, port) is not None:
        return
    row = store.edges[edge_id]
    model = _profile_block(profile, str(row.get("modelNumber")))
    if named_row(rows_at(model, "lan", "interfaces"), port) is None:
        name = row.get("name")
        raise validation_error(
            f"edge.{name}",
            f"Edge {name}: Interface {port} is required to be type of switched for"
            " the stand by pair HA",
            code="PFSHA0001",
        )
