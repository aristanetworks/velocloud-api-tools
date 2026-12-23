"""Writes of a VLAN row's `dhcp` table: server, relay or off."""

from pyvelo.manage.bindings.vlan_dhcp_get import NO_RELAY, option_row
from pyvelo.manage.model.vlan import Dhcp, DhcpOff, DhcpRelay, DhcpServer
from pyvelo.core.json import Json, copy_json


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


def dhcp_table(stored: dict[str, Json], dhcp: Dhcp) -> dict[str, Json]:
    """*stored* made *dhcp*; under relay or off the lease and options stay as stored."""
    return stored | _changes(dhcp)
