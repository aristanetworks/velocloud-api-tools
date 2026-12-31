"""Writes of a VLAN row's `dhcp` table: server, relay or off."""

from collections.abc import Mapping
from typing import Final

from pyvelo.core.json import Json, copy_json
from pyvelo.manage.bindings.vlan_dhcp_get import NO_RELAY, option_row
from pyvelo.manage.model.vlan import Dhcp, DhcpOff, DhcpRelay, DhcpServer

_SERVER_ONLY: Final = ("leaseTimeSeconds", "options")
"""The keys that count only while the DHCP server is on."""


def _changes(dhcp: Dhcp) -> dict[str, Json]:
    match dhcp:
        case DhcpServer():
            return {
                "enabled": True,
                "dhcpRelay": copy_json(dict(NO_RELAY)),
                "leaseTimeSeconds": int(dhcp.lease.total_seconds()),
                "options": [option_row(option) for option in dhcp.options],
            }
        case DhcpRelay():
            relay: dict[str, Json] = {
                "servers": [str(server) for server in dhcp.servers],
                "sourceFromSecondaryIp": dhcp.source_from_secondary,
            }
            return {"enabled": True, "dhcpRelay": relay}
        case DhcpOff():
            return {"enabled": False, "dhcpRelay": copy_json(dict(NO_RELAY))}


def with_idle_settings(
    table: Mapping[str, Json], stored: Mapping[str, Json], dhcp: Dhcp
) -> dict[str, Json]:
    """*table* with what *stored* keeps for a DHCP server, while *dhcp* is not one."""
    if isinstance(dhcp, DhcpServer):
        return dict(table)
    return {**table, **{key: stored[key] for key in _SERVER_ONLY if key in stored}}


def dhcp_table(stored: dict[str, Json], dhcp: Dhcp) -> dict[str, Json]:
    """*stored* made *dhcp*; under relay or off the lease and options stay as stored."""
    return stored | _changes(dhcp)
