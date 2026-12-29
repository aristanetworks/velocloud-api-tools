import json
from pathlib import Path
from typing import Final

from edge_port_helpers import WAN, Ports, edge_folder, port_row
from execute_helpers import run, u1_applied
from fake_vco import FakeVco
from fake_vco_seed import Row
from pyvelo.core.json import Json
from pyvelo.manage.load import Documents
from schedule_helpers import load
from vlan_override_helpers import edge_device_settings

MEMBER_ROW: Final[Row] = json.loads(
    (Path(__file__).parents[1] / "fixtures/ui/lag-member-row.json").read_text()
)


def lag(*members: str, **changed: Json) -> dict[str, Json]:
    return {**WAN, **changed, "members": [*members]}


def joined(lags: Ports) -> list[str]:
    found = [one.get("members") for one in lags.values()]
    return [str(port) for names in found if isinstance(names, list) for port in names]


def lag_folder(
    root: Path, lags: Ports, overrides: Ports | None = None, **fields: Json
) -> Path:
    stated: Json = {name: dict(one) for name, one in lags.items()}
    return edge_folder(root, overrides, joined(lags), lags=stated, **fields)


def with_lags(
    root: Path, lags: Ports, overrides: Ports | None = None, **fields: Json
) -> Documents:
    return load(lag_folder(root, lags, overrides, **fields))


async def with_lags_applied(
    root: Path, lags: Ports, overrides: Ports | None = None, **fields: Json
) -> tuple[FakeVco, Path]:
    fake, state = await u1_applied(root)
    assert (await run(fake, with_lags(root, lags, overrides, **fields), state)).ok
    return fake, state


def member_names(fake: FakeVco, state: Path, name: str) -> list[str]:
    return [item["name"] for item in port_row(fake, state, name)["slaveInterfaces"]]


def ui_joins(fake: FakeVco, state: Path, port: str, name: str = "LAG1") -> None:
    row = port_row(fake, state, name)
    row |= {"override": True, "slaveInterfaces": [{"name": port}]}
    port_row(fake, state, port).clear()
    rows = edge_device_settings(fake, state)["routedInterfaces"]
    rows[rows.index({})] = MEMBER_ROW | {"name": port}
