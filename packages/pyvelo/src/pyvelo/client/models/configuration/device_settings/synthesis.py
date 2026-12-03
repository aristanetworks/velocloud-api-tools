"""Helpers for constructing typed device-settings Pydantic objects from static specs."""

from typing import Any

from pyvelo.client.models.configuration.device_settings.families import (
    FAMILIES,
    ports,
)
from pyvelo.client.models.configuration.device_settings.root import ModelInterfaces
from pyvelo.core.fields import ConfigContext


def synthesize_model_interfaces(model_class: str) -> ModelInterfaces | None:
    """A family's ``ModelInterfaces`` from its ports; ``None`` for an unknown one."""
    if model_class not in FAMILIES:
        return None

    routed_interfaces: list[dict[str, Any]] = []
    lan_interfaces: list[dict[str, Any]] = []

    for port in ports(model_class):
        if port.mode == "ROUTED":
            routed_interfaces.append({"name": port.name})
        else:
            lan_iface: dict[str, Any] = {
                "name": port.name,
                "type": port.type,
                "vlanIds": [1],
            }
            if port.ha_default:
                lan_iface["haDefault"] = True
            lan_interfaces.append(lan_iface)

    return ModelInterfaces.model_validate(
        {
            "routedInterfaces": routed_interfaces,
            "lan": {"interfaces": lan_interfaces},
        },
        context={"config_level": ConfigContext.PROFILE},
    )
