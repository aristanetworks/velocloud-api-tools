from collections.abc import Callable, Mapping
from copy import deepcopy
from typing import Any, Final, NamedTuple

from execute_helpers import (
    configuration_named,
    device_settings_row,
    edge_configuration_named,
)
from fake_vco import UPDATE, FakeVco
from fake_vco_seed import Row
from pyvelo.manage.model import ResourceKey
from schedule_helpers import SPOKE, SPOKE_2

_SHOWN: Final = ("cidrIp", "cidrPrefix", "netmask", "advertise", "dhcp", "fixedIp")


class Carried(NamedTuple):
    vlans: tuple[int, ...]
    untagged: int | str | None = None


class View(NamedTuple):
    carried: Carried | None
    """What the port carries; None when it is disabled."""
    vlans: Mapping[int, Row]

    def has_gateways(self) -> bool:
        carried = () if self.carried is None else self.carried.vlans
        return all(self.vlans[vlan]["cidrIp"] for vlan in carried)


def _settings(row: Row) -> Row:
    dhcp = {key: value for key, value in row["dhcp"].items() if key != "override"}
    return deepcopy({key: row.get(key) for key in _SHOWN} | {"dhcp": dhcp})


def port_row(fake: FakeVco, edge: str, port: str) -> Row:
    own = device_settings_row(fake, edge_configuration_named(fake, edge))["data"]
    spoke = device_settings_row(fake, configuration_named(fake, SPOKE.name))["data"]
    inherited = spoke["models"]["edge6X0"]["lan"]["interfaces"]
    rows = [*(own["lan"].get("interfaces") or []), *inherited]
    return next(row for row in rows if row["name"] == port)


def vlan_rows(fake: FakeVco, edge: str) -> list[Row]:
    settings = device_settings_row(fake, edge_configuration_named(fake, edge))
    return settings["data"]["lan"]["networks"]


def view(fake: FakeVco, edge: ResourceKey = SPOKE_2, port: str = "GE1") -> View:
    row = port_row(fake, edge.name, port)
    carried = Carried(tuple(row["vlanIds"]), row.get("untaggedVlan"))
    return View(
        None if row.get("disabled") else carried,
        {row["vlanId"]: _settings(row) for row in vlan_rows(fake, edge.name)},
    )


def watched[T](fake: FakeVco, look: Callable[[FakeVco], T]) -> list[T]:
    seen = [look(fake)]
    before = fake.after.get(UPDATE)

    def see(params: dict[str, Any], result: Any) -> None:
        if before is not None:
            before(params, result)
        seen.append(look(fake))

    fake.after[UPDATE] = see
    return seen
