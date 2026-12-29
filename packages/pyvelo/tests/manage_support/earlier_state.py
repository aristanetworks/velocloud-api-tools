from dataclasses import replace
from pathlib import Path
from typing import Final

from pyvelo.core.json import Json, is_dict
from pyvelo.manage.flatten import FieldPath, Leaves
from pyvelo.manage.state import Building, Sending
from pyvelo.manage.state_files import opened_store

ADDED_SETTINGS: Final = frozenset(
    {
        "advertise",
        "nat_direct",
        "edge_to_edge_encryption",
        "underlay_accounting",
        "ping_response",
        "dns_proxy",
        "trusted",
        "lldp",
        "reverse_path_forwarding",
        "description",
    }
)


def _is_port(path: FieldPath) -> bool:
    match path:
        case ("models", _, "interfaces", _) | ("overrides", "interfaces", _):
            return True
        case _:
            return False


def _earlier(value: Json) -> Json:
    if not is_dict(value):
        return value
    return {name: item for name, item in value.items() if name not in ADDED_SETTINGS}


def _recorded_earlier(leaves: Leaves) -> dict[FieldPath, Json]:
    return {
        path: _earlier(value) if _is_port(path) else value
        for path, value in leaves.items()
        if not (_is_port(path[:-1]) and path[-1] in ADDED_SETTINGS)
    }


def record_without_port_settings(root: Path, target: str = "lab") -> None:
    with opened_store(root, target) as store:
        for key, flat in store.state.previous.items():
            store.record(key, replace(flat, leaves=_recorded_earlier(flat.leaves)))
        for key, (reading, sending) in {
            k: (b.reading, b.sending) for k, b in store.state.building.items()
        }.items():
            sent = sending and Sending(
                sending.fields, _recorded_earlier(sending.leaves)
            )
            store.write_building(key, Building(_recorded_earlier(reading), sent))
