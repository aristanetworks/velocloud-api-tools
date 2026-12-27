"""A configuration, and the requests and results of the ``configuration/`` methods.

A configuration's module rows (``deviceSettings``, ``WAN``, ``QOS``, ``firewall``,
``controlPlane`` and more) are the JSON the VCO sent.
"""

from __future__ import annotations

import uuid
from typing import (
    Annotated,
    Any,
    Literal,
)

from pydantic import (
    MISSING,
    Discriminator,
    Field,
)

from pyvelo.client.enums.configuration import (
    ConfigurationBastionState,
    ConfigurationModuleName,
    ConfigurationModuleType,
    ConfigurationScope,
    ConfigurationType,
)
from pyvelo.client.enums.profiles import GetConfigurationWith
from pyvelo.core import (
    Alias,
    NoneIsMissing,
    NoneIsZero,
    Tinyint,
    VcoModel,
    VcoTimestamp,
)
from pyvelo.core.fields import Resolvable
from pyvelo.core.identity import EdgeIdentity, ProfileIdentity


class EnterpriseConfigurationProfile(VcoModel):
    """A profile's own attributes, with its modules as the JSON they came as."""

    name: str
    configuration_type: ConfigurationType = ConfigurationType.SEGMENT_BASED
    bastion_state: ConfigurationBastionState | None | MISSING = MISSING
    created: VcoTimestamp | None | MISSING = MISSING
    description: str | None | MISSING = MISSING
    edge_count: int | None | MISSING = MISSING
    effective: VcoTimestamp | None | MISSING = MISSING
    id_: Annotated[int | None | MISSING, Alias("id")] = MISSING
    logical_id: uuid.UUID | None | MISSING = MISSING
    enterprise_logical_id: uuid.UUID | None | MISSING = MISSING
    modified: VcoTimestamp | None | MISSING = MISSING
    schema_version: str | None | MISSING = MISSING
    version: str | None | MISSING = MISSING
    is_staging: Tinyint | None | MISSING = MISSING
    modules: list[dict[str, Any]] | MISSING = MISSING


class OperatorConfigurationModule(VcoModel):
    is_edge_specific: Tinyint | None | MISSING = MISSING
    name: str | None | MISSING = MISSING
    type_: Annotated[ConfigurationModuleType | None | MISSING, Alias("type")] = MISSING
    version: str | None | MISSING = MISSING


class OperatorConfiguration(VcoModel):
    id_: Annotated[int | None | MISSING, Alias("id")] = MISSING
    modules: list[OperatorConfigurationModule] | None | MISSING = MISSING
    name: str | None | MISSING = MISSING


class EnterpriseConfigurationModule(VcoModel):
    edge_specific_data: dict[str, Any] | None | MISSING = MISSING
    is_edge_specific: Tinyint | None | MISSING = MISSING
    name: str | None | MISSING = MISSING
    type_: Annotated[ConfigurationModuleType | None | MISSING, Alias("type")] = MISSING
    version: str | None | MISSING = MISSING


class EnterpriseConfiguration(VcoModel):
    id_: Annotated[int | None | MISSING, Alias("id")] = MISSING
    modules: list[EnterpriseConfigurationModule] | None | MISSING = MISSING
    name: str | None | MISSING = MISSING


class Configuration(VcoModel):
    operator: OperatorConfiguration | None | MISSING = MISSING
    enterprise: EnterpriseConfiguration | None | MISSING = MISSING


class ConfigurationModuleUpdate(VcoModel):
    """The ``_update`` payload: raw module data, and refs when they are replaced."""

    data: dict[str, Any]
    refs: dict[str, Any] | MISSING = MISSING


class UpdateConfigurationModule(VcoModel):
    configuration_module_id: Annotated[int, Alias("id")]
    enterprise_id: Annotated[int | MISSING, NoneIsMissing] = MISSING
    version: Annotated[str | MISSING, NoneIsMissing] = MISSING
    update: Annotated[ConfigurationModuleUpdate, Alias("_update")]
    return_data: bool | MISSING = MISSING
    """``True`` asks for the module row as stored in place of a row count."""


class InsertConfigurationModuleResult(VcoModel):
    id_: Annotated[int, Alias("id")]
    rows: int | None | MISSING = MISSING
    error: str | None | MISSING = MISSING


class InsertConfigurationModuleBase(VcoModel):
    description: str | None = ""
    configuration_id: Annotated[int, Resolvable(ProfileIdentity, lambda i: i.id)]
    enterprise_id: Annotated[int | MISSING, NoneIsMissing] = MISSING
    type_: Annotated[ConfigurationScope, Alias("type")] = ConfigurationScope.ENTERPRISE
    return_data: bool | MISSING = MISSING
    """``True`` asks for the module row as stored in place of its ID."""


class InsertQosConfigurationModule(InsertConfigurationModuleBase):
    name: Literal["QOS"] = "QOS"
    data: dict[str, Any]
    refs: dict[str, Any] | MISSING = MISSING


class InsertFirewallConfigurationModule(InsertConfigurationModuleBase):
    name: Literal["firewall"] = "firewall"
    data: dict[str, Any]


type InsertConfigurationModule = Annotated[
    InsertQosConfigurationModule | InsertFirewallConfigurationModule,
    Discriminator(discriminator="name"),
]


class GetConfigurationModules(VcoModel):
    enterprise_id: int | MISSING = MISSING
    configuration_id: Annotated[int, Resolvable(ProfileIdentity, lambda i: i.id)]
    no_data: bool | MISSING = MISSING
    modules: list[ConfigurationModuleName] | MISSING = MISSING


class ConfigurationModuleVersion(VcoModel):
    """A module row as ``getConfigurationModules`` answers with ``noData``.

    Its identity and ``version``, with no data and no refs.
    """

    id_: Annotated[int, Alias("id")]
    name: str
    version: str | None


class GetConfiguration(VcoModel):
    id_: Annotated[int, Alias("id"), Resolvable(ProfileIdentity, lambda i: i.id)] = (
        Field(description="Configuration ID")
    )
    enterprise_id: int | MISSING = MISSING
    with_: Annotated[list[GetConfigurationWith] | MISSING, Alias("with")] = MISSING


class DeleteConfigurationModule(VcoModel):
    """Request to delete one module of a configuration, by the module's ID."""

    id_: Annotated[int, Alias("id")]
    enterprise_id: Annotated[int | MISSING, NoneIsMissing] = MISSING


class GetIdentifiableApplications(VcoModel):
    enterprise_id: int | MISSING = MISSING
    edge_id: Annotated[int | MISSING, Resolvable(EdgeIdentity, lambda i: i.id)] = (
        MISSING
    )
    application_ids: list[int] | MISSING = MISSING


class GetRoutableApplications(VcoModel):
    enterprise_id: int | MISSING = MISSING
    edge_id: Annotated[int | MISSING, Resolvable(EdgeIdentity, lambda i: i.id)] = (
        MISSING
    )


class KnownIpPortMapping(VcoModel):
    subnets: list[str] | MISSING = MISSING
    tcp_ports: list[int | tuple[int, int]] | MISSING = MISSING
    udp_ports: list[int | tuple[int, int]] | MISSING = MISSING


class FqdnMapping(VcoModel):
    fqdn_list: Annotated[list[str] | MISSING, Alias("FQDNList")] = MISSING


class ProtocolPortMapping(VcoModel):
    """Port mapping for an application's protocol."""

    tcp_ports: list[int | tuple[int, int]] | MISSING = MISSING
    udp_ports: list[int | tuple[int, int]] | MISSING = MISSING


class ApplicationItem(VcoModel):
    """A VeloCloud application definition used for DPI classification."""

    id_: Annotated[int, Alias("id")]
    name: str | MISSING = MISSING
    display_name: str
    class_: Annotated[int, Alias("class")]
    description: str
    known_ip_port_mapping: KnownIpPortMapping
    fqdn_mapping: Annotated[FqdnMapping | MISSING, Alias("FQDNMapping")] = MISSING
    protocol_port_mapping: ProtocolPortMapping
    do_not_slow_learn: Tinyint | MISSING = MISSING
    must_not_perform_dpi: Annotated[Tinyint | MISSING, NoneIsZero] = MISSING


class GetApplicationsResult(VcoModel):
    applications: list[ApplicationItem]
    application_classes: list[str]
    application_class_to_application: dict[str, list[int]]
    application_to_application_class: dict[str, int]
    custom_app_ids: list[int] | MISSING = MISSING
    metadata: Annotated[dict[str, Any] | MISSING, Alias("metaData")] = MISSING


class GetAllApplicationsResult(VcoModel):
    all: GetApplicationsResult
    routable: GetApplicationsResult


class GetAnalyticsConfiguration(VcoModel):
    enterprise_id: int | MISSING = MISSING


class GetAnalyticsConfigurationResult(VcoModel):
    analytics: dict[str, Any] | None | MISSING = MISSING


class DeleteConfiguration(VcoModel):
    """Request to delete a configuration/profile."""

    id_: Annotated[int, Alias("id"), Resolvable(ProfileIdentity, lambda i: i.id)]
    enterprise_id: int | MISSING = MISSING


class ConfigurationUpdate(VcoModel):
    """The ``_update`` payload of a configuration's own attributes."""

    name: str | MISSING = MISSING
    description: str | None | MISSING = MISSING


class UpdateConfiguration(VcoModel):
    """Request to change a configuration's own attributes, such as its name."""

    id_: Annotated[int, Alias("id"), Resolvable(ProfileIdentity, lambda i: i.id)]
    enterprise_id: int | MISSING = MISSING
    update: Annotated[ConfigurationUpdate, Alias("_update")]


__all__ = [
    "Configuration",
    "ConfigurationModuleUpdate",
    "ConfigurationModuleVersion",
    "ConfigurationUpdate",
    "DeleteConfiguration",
    "DeleteConfigurationModule",
    "EnterpriseConfigurationModule",
    "EnterpriseConfigurationProfile",
    "GetAnalyticsConfiguration",
    "GetAnalyticsConfigurationResult",
    "GetApplicationsResult",
    "GetConfiguration",
    "GetConfigurationModules",
    "GetIdentifiableApplications",
    "GetRoutableApplications",
    "InsertConfigurationModule",
    "InsertConfigurationModuleResult",
    "OperatorConfiguration",
    "OperatorConfigurationModule",
    "UpdateConfiguration",
    "UpdateConfigurationModule",
]
