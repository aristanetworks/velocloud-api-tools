"""Writes of an address group's prefixes."""

from ipaddress import IPv4Network

from pyvelo.config.bindings.desired import Desired
from pyvelo.config.bindings.put_helpers import stamped
from pyvelo.config.bindings.resources_get import address_group_prefixes
from pyvelo.core.json import Json, copy_json


def put_address_group(
    row: dict[str, Json], value: tuple[IPv4Network, ...], ctx: Desired
) -> dict[str, Json]:
    """A copy of group *row* holding the prefixes *value*, in order."""
    del ctx
    if address_group_prefixes(row) == tuple(sorted(value)):
        return copy_json(row)
    written = copy_json(row)
    written["data"] = [
        stamped(
            "address_group_entry",
            ip=str(prefix.network_address),
            mask=str(prefix.netmask),
            rule_type="prefix",
        )
        for prefix in sorted(value)
    ]
    return written
