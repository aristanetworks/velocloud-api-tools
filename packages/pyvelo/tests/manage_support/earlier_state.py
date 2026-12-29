from dataclasses import replace
from pathlib import Path
from typing import Final

from pyvelo.core.json import Json, is_dict
from pyvelo.manage.flatten import FieldPath, Leaves
from pyvelo.manage.model.profile import ROUTED_MODES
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
        "lldp",
        "rpf",
        "description",
    }
)


def _is_port(path: FieldPath) -> bool:
    match path:
        case ("models", _, "interfaces", _) | ("overrides", "interfaces", _):
            return True
        case _:
            return False


def _earlier(port: dict[str, Json]) -> dict[str, Json]:
    kept = {name: v for name, v in port.items() if name not in ADDED_SETTINGS}
    if (side := kept.get("mode")) not in ROUTED_MODES:
        return kept
    unstated: dict[str, Json] = {"overlay": "auto_detected", "segment": None}
    return unstated | kept | {"mode": "routed", "role": side}


def _recorded_earlier(leaves: Leaves) -> dict[FieldPath, Json]:
    found: dict[FieldPath, Json] = {
        path: _earlier(value) if _is_port(path) and is_dict(value) else value
        for path, value in leaves.items()
    }
    for port in {path[:-1] for path in leaves if _is_port(path[:-1])}:
        own = {p: found.pop(p) for p in leaves if p[:-1] == port}
        earlier = _earlier({path[-1]: value for path, value in own.items()})
        found |= {(*port, name): v for name, v in earlier.items() if v is not None}
    return found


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
