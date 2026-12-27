"""The model classes the configuration modules and the enterprise services hold.

Test modules import this as they import ``refs_helpers``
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
from pyvelo.core.base import VcoModelBase, models_below
from pyvelo.core.field_kind import Composed, Edge, Effective, Profile


def module_models() -> dict[type[VcoModelBase], None]:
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
    found: dict[type[VcoModelBase], None] = {}
    for module in modules:
        found.update(dict.fromkeys(models_below(module)))
    return found


def service_models() -> dict[type[VcoModelBase], None]:
    """Every model class an enterprise service of any type can hold."""
    union = get_args(AnyEnterpriseService.__value__)[0]
    found: dict[type[VcoModelBase], None] = {}
    for service in get_args(union):
        found.update(dict.fromkeys(models_below(service)))
    return found
