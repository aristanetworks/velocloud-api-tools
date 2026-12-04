"""The model classes the configuration modules and the enterprise services hold.

Test modules import this as they import ``hub_state``
(``from schema_models import module_models``).
"""

from typing import get_args

from pyvelo.client.schemas.configuration import (
    ConfigurationModuleBase,
    ControlPlaneConfigurationModule,
    DeviceSettingsConfigurationModule,
    FirewallConfigurationModule,
    GenericConfigurationModule,
    QosConfigurationModule,
    WanConfigurationModule,
)
from pyvelo.client.schemas.enterprise import AnyEnterpriseService
from pyvelo.core import VcoModel
from pyvelo.core.base import field_models
from pyvelo.core.layers import Composed, Edge, Effective, Profile


def models_below(model_cls: type[VcoModel]) -> tuple[type[VcoModel], ...]:
    found: dict[type[VcoModel], None] = {}
    pending = [model_cls]
    while pending:
        current = pending.pop()
        if current not in found:
            found[current] = None
            for field_info in current.model_fields.values():
                pending.extend(field_models(field_info))
    return tuple(found)


def module_models() -> dict[type[VcoModel], None]:
    """Every model class a configuration module of any layer can hold."""
    modules: list[type[ConfigurationModuleBase]] = [
        ControlPlaneConfigurationModule,
        DeviceSettingsConfigurationModule,
        WanConfigurationModule,
        GenericConfigurationModule,
        QosConfigurationModule[Edge],
        QosConfigurationModule[Profile],
        QosConfigurationModule[Effective],
        QosConfigurationModule[Composed],
        FirewallConfigurationModule[Edge],
        FirewallConfigurationModule[Profile],
        FirewallConfigurationModule[Effective],
        FirewallConfigurationModule[Composed],
    ]
    found: dict[type[VcoModel], None] = {}
    for module in modules:
        found.update(dict.fromkeys(models_below(module)))
    return found


def service_models() -> dict[type[VcoModel], None]:
    """Every model class an enterprise service of any type can hold."""
    union = get_args(AnyEnterpriseService.__value__)[0]
    found: dict[type[VcoModel], None] = {}
    for service in get_args(union):
        found.update(dict.fromkeys(models_below(service)))
    return found
