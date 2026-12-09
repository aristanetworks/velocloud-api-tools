"""The Edge services the firewall allows: SSH, SNMP, the local UI, the console.

The Edge does not use the ICMP service: ``icmp`` is dead, kept as stored.
"""

from typing import TYPE_CHECKING, Annotated, cast

from pydantic import MISSING

from pyvelo.client.models.configuration.profile_segments import module_template_value
from pyvelo.core import Alias, ServerOwned, VcoModel
from pyvelo.engine import annotations as rules

if TYPE_CHECKING:
    from pyvelo.engine.json import Json

_ONCE = rules.Unique(("",), scope="configuration")
_TEMPLATE = cast("dict[str, Json]", module_template_value("firewall", "services"))


class SshService(VcoModel):
    """SSH access to the Edge, limited to the addresses in one allow list.

    The one list, ``allow_selected_ip``, holds IPv4 and IPv6 addresses alike.
    SSH has no separate IPv6 list: the Edge reads none for SSH.
    """

    enabled: bool
    allow_selected_ip: Annotated[list[str] | MISSING, _ONCE] = MISSING
    rule_logical_id: Annotated[str | None | MISSING, ServerOwned()] = MISSING


class FirewallServicesGroup(VcoModel):
    enabled: bool
    allow_selected_ip: Annotated[list[str] | MISSING, _ONCE] = MISSING
    allow_selected_ip_v6: Annotated[list[str] | MISSING, _ONCE] = MISSING
    rule_logical_id: Annotated[str | None | MISSING, ServerOwned()] = MISSING


class LocalUiService(VcoModel):
    enabled: bool
    allow_selected_ip: Annotated[list[str] | MISSING, _ONCE] = MISSING
    allow_selected_ip_v6: Annotated[list[str] | MISSING, _ONCE] = MISSING
    port_number: int | MISSING = MISSING
    rule_logical_id: Annotated[str | None | MISSING, ServerOwned()] = MISSING


class ConsoleService(VcoModel):
    enabled: bool
    rule_logical_id: Annotated[str | None | MISSING, ServerOwned()] = MISSING


class FirewallServices(VcoModel):
    logging_enabled: bool | MISSING = MISSING
    ssh: Annotated[SshService | MISSING, rules.Default(_TEMPLATE["ssh"])] = MISSING
    snmp: Annotated[
        FirewallServicesGroup | MISSING, rules.Default(_TEMPLATE["snmp"])
    ] = MISSING
    local_ui: Annotated[
        LocalUiService | MISSING, rules.Default(_TEMPLATE["localUi"])
    ] = MISSING
    console: Annotated[
        ConsoleService | MISSING, rules.Default(_TEMPLATE["console"])
    ] = MISSING
    post: Annotated[ConsoleService | MISSING, rules.Default(_TEMPLATE["post"])] = (
        MISSING
    )
    icmp: Annotated[FirewallServicesGroup | MISSING, rules.Dead()] = MISSING
    usb_disabled: Annotated[bool | MISSING, Alias("usb.disabled")] = MISSING
