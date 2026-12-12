"""Enterprise services, object groups and segments as rows under one root."""

from typing import Annotated

from pydantic import MISSING, Field

from pyvelo.client.schemas.edge import Site
from pyvelo.core import Alias, KeyField, NameOf, ServerOwned, VcoModel
from pyvelo.core.enums import ModelNumber, NetworkSegmentType
from pyvelo.core.identity import ProfileIdentity
from pyvelo.engine import annotations as rules

from .network_segment import NetworkSegmentData
from .object_group import (
    AddressGroupEntry,
    IdpsConfiguration,
    MaliciousIpFilteringConfiguration,
    PortGroupEntry,
    SecurityServiceGroupConfiguration,
    UrlCategoryFilteringConfiguration,
    UrlReputationFilteringConfiguration,
)
from .service_data import (
    DnsServiceData,
    NetflowCollectorData,
    NetflowFilterData,
    PrefixTagData,
    RadiusServiceData,
    TacacsServiceData,
)


class _Row(VcoModel):
    id_: Annotated[int | MISSING, Alias("id"), ServerOwned()] = MISSING
    logical_id: Annotated[str | MISSING, ServerOwned()] = MISSING
    version: Annotated[str | MISSING, ServerOwned()] = MISSING
    created: Annotated[str | MISSING, ServerOwned()] = MISSING
    modified: Annotated[str | MISSING, ServerOwned()] = MISSING
    enterprise: Annotated[int | MISSING, Alias("enterpriseId"), ServerOwned()] = MISSING
    name: str
    description: Annotated[str | None | MISSING, rules.Default(None)] = MISSING


class DnsServiceRow(_Row):
    data: DnsServiceData


class RadiusServiceRow(_Row):
    data: RadiusServiceData


class TacacsServiceRow(_Row):
    data: TacacsServiceData


class PrefixTagRow(_Row):
    data: PrefixTagData


class NetflowCollectorRow(_Row):
    data: NetflowCollectorData


class NetflowFilterRow(_Row):
    data: NetflowFilterData


class AddressGroupRow(_Row):
    data: list[AddressGroupEntry]


class PortGroupRow(_Row):
    data: Annotated[list[PortGroupEntry], rules.MostItems(256)]


class SecurityServiceGroupRow(_Row):
    data: SecurityServiceGroupConfiguration


class IdpsRow(_Row):
    data: IdpsConfiguration


class UrlCategoryFilteringRow(_Row):
    data: UrlCategoryFilteringConfiguration


class UrlReputationFilteringRow(_Row):
    data: UrlReputationFilteringConfiguration


class MaliciousIpFilteringRow(_Row):
    data: MaliciousIpFilteringConfiguration


class SegmentRowData(NetworkSegmentData):
    segment_id: Annotated[int | MISSING, ServerOwned()] = MISSING  # pyright: ignore[reportIncompatibleVariableOverride] (the VCO picks it on insert)
    delegate_to_enterprise: Annotated[bool | MISSING, ServerOwned()] = MISSING  # pyright: ignore[reportIncompatibleVariableOverride] (only a higher-privilege user sets it)
    delegate_to_enterprise_proxy: Annotated[bool | MISSING, ServerOwned()] = MISSING  # pyright: ignore[reportIncompatibleVariableOverride] (only a higher-privilege user sets it)


class SegmentRow(_Row):
    type_: Annotated[NetworkSegmentType, Alias("type")]
    data: SegmentRowData = Field(default_factory=SegmentRowData)


def _by_name() -> KeyField:
    return KeyField(
        "name", alt="logical_id", renames=True, lasting=True, alt_form="uuid"
    )


class Services(VcoModel):
    dns: Annotated[list[DnsServiceRow], _by_name(), rules.OwnOrder()] = Field(
        default_factory=list
    )
    prefix_tag: Annotated[list[PrefixTagRow], _by_name(), rules.OwnOrder()] = Field(
        default_factory=list
    )
    netflow_collector: Annotated[
        list[NetflowCollectorRow], _by_name(), rules.OwnOrder()
    ] = Field(default_factory=list)
    netflow_filter: Annotated[list[NetflowFilterRow], _by_name(), rules.OwnOrder()] = (
        Field(default_factory=list)
    )
    radius: Annotated[list[RadiusServiceRow], _by_name(), rules.OwnOrder()] = Field(
        default_factory=list
    )
    tacacs: Annotated[list[TacacsServiceRow], _by_name(), rules.OwnOrder()] = Field(
        default_factory=list
    )


class ObjectGroups(VcoModel):
    address: Annotated[list[AddressGroupRow], _by_name(), rules.OwnOrder()] = Field(
        default_factory=list
    )
    port: Annotated[list[PortGroupRow], _by_name(), rules.OwnOrder()] = Field(
        default_factory=list
    )


class SecurityObjects(VcoModel):
    service_group: Annotated[
        list[SecurityServiceGroupRow],
        Alias("service_group"),
        _by_name(),
        rules.OwnOrder(),
    ] = Field(default_factory=list)
    idps: Annotated[list[IdpsRow], Alias("idps"), _by_name(), rules.OwnOrder()] = Field(
        default_factory=list
    )
    url_category_filtering: Annotated[
        list[UrlCategoryFilteringRow],
        Alias("url_category_filtering"),
        _by_name(),
        rules.OwnOrder(),
    ] = Field(default_factory=list)
    url_reputation_filtering: Annotated[
        list[UrlReputationFilteringRow],
        Alias("url_reputation_filtering"),
        _by_name(),
        rules.OwnOrder(),
    ] = Field(default_factory=list)
    malicious_ip_filtering: Annotated[
        list[MaliciousIpFilteringRow],
        Alias("malicious_ip_filtering"),
        _by_name(),
        rules.OwnOrder(),
    ] = Field(default_factory=list)


class EnterpriseObjects(VcoModel):
    services: Services = Field(default_factory=Services)
    object_groups: Annotated[ObjectGroups, Alias("object_groups")] = Field(
        default_factory=ObjectGroups
    )
    security_objects: Annotated[SecurityObjects, Alias("security_objects")] = Field(
        default_factory=SecurityObjects
    )
    segments: Annotated[list[SegmentRow], _by_name(), rules.OwnOrder()] = Field(
        default_factory=list
    )


class _Record(VcoModel):
    id_: Annotated[int | MISSING, Alias("id"), ServerOwned()] = MISSING
    logical_id: Annotated[str | MISSING, ServerOwned()] = MISSING
    name: str
    description: Annotated[str | None | MISSING, rules.Default(None)] = MISSING


class ProfileRecord(_Record):
    pass


class EdgeRecord(_Record):
    profile: Annotated[str, NameOf(ProfileIdentity)]
    model: ModelNumber
    license: str
    site: Site | MISSING = MISSING


class Creates(VcoModel):
    profiles: Annotated[list[ProfileRecord], KeyField("name"), rules.OwnOrder()] = (
        Field(default_factory=list)
    )
    edges: Annotated[list[EdgeRecord], KeyField("name"), rules.OwnOrder()] = Field(
        default_factory=list
    )
