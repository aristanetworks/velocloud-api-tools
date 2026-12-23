import copy
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Final, cast

from lab_vco import LabVco, Row
from pyvelo.view import TenantView, open_tenant

STAGE: Final = "19-spoke1-activated"
READ_AT: Final = datetime(2026, 12, 23, 22, 57, 10, tzinfo=UTC)
LONGEST: Final = 5400
STACK: Final = "edge/getEdgeConfigurationStack"


async def opened(vco: LabVco) -> TenantView:
    return await open_tenant(vco.client(), clock=lambda: READ_AT)


def lab(
    *,
    edge: Callable[[Any], None] | None = None,
    profile: Callable[[Any], None] | None = None,
) -> LabVco:
    vco = LabVco(STAGE)
    if edge is not None:
        edge(vco.edges["ut1-spoke-2"]["modules"])
    if profile is not None:
        profile(vco.profiles["ut1-spoke"]["modules"])
    return vco


def with_edges(vco: LabVco, count: int) -> LabVco:
    pattern = vco.edges["ut1-spoke-2"]
    for number in range(count):
        entry = copy.deepcopy(pattern)
        name = f"store-{number:03}"
        cast("Row", entry["record"]).update(
            id=100_000 + number, name=name, logicalId=f"made-up-{number}"
        )
        vco.edges[name] = entry
    return vco


def changed(value: Any) -> Any:
    match value:
        case bool():
            return not value
        case int() | float():
            return value + 1
        case str():
            return f"{value}x"
        case None:
            return "x"
        case dict():
            return {k: changed(v) for k, v in value.items()} or {"enabled": True}
        case list():
            return [*map(changed, value), {"enabled": True, "name": "x"}]
        case _:
            raise TypeError(type(value))
