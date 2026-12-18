import json
from typing import Any, Final

from lab_stages import LAB, SPOKE_EDGES_STAGE, edge_at, edited
from pyvelo.config.bindings.base import Names
from pyvelo.config.snapshot import EdgeWire

CAPTURES: Final = LAB / "wan_links"


def capture(stage: str) -> Any:
    return json.loads((CAPTURES / f"{stage}.json").read_text())


def changed(stage: str, **keys: Any) -> Any:
    data = capture(stage)
    data["links"][0] |= keys
    return data


def with_rows(stage: str, *rows: Any) -> Any:
    data = capture(stage)
    data["links"] += rows
    return data


def spoke_with(data: Any) -> tuple[EdgeWire, Names]:
    wire, names = edge_at(SPOKE_EDGES_STAGE, "ut1-spoke-1")
    if data is None:
        return wire, names
    return edited(wire, lambda modules: modules.update(WAN={"data": data})), names
