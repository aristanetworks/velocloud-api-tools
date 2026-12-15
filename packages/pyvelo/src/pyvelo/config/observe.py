"""Reading the objects the files and recorded IDs name from a VCO into a snapshot."""

from collections.abc import Awaitable, Mapping, Sequence
from typing import Final

import httpx2

from pyvelo.client.enums.edge import GetEnterpriseEdgeListWith
from pyvelo.client.enums.enterprise import EnterpriseServiceType, ObjectGroupType
from pyvelo.client.enums.profiles import GetConfigurationWith
from pyvelo.client.exceptions import VcoError
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import (
    GetApplicationsResult,
    GetConfiguration,
    GetIdentifiableApplications,
)
from pyvelo.client.schemas.edge import GetEdgeConfigurationStack
from pyvelo.client.schemas.enterprise import (
    GetEnterprise,
    GetEnterpriseEdgeList,
    GetEnterpriseServices,
    GetObjectGroups,
)
from pyvelo.client.schemas.profiles import GetEnterpriseConfigurations
from pyvelo.config.model import ResourceKey
from pyvelo.config.ownership import Kind
from pyvelo.config.snapshot import (
    EdgeWire,
    ProfileWire,
    Snapshot,
    edge_from_stack,
    modules_by_name,
    names_by_logical_id,
    object_rows,
    profile_wire,
    vco_id,
    vco_name,
)
from pyvelo.core.json import Json
from pyvelo.resolvers.application import category_names

_FAILED: Final = (VcoError, httpx2.HTTPError, ValueError, TypeError)


class ObserveError(Exception):
    """A read the observation needed failed; the message names each one."""


async def _read[T](what: str, read: Awaitable[T]) -> T:
    try:
        return await read
    except _FAILED as error:
        raise ObserveError(f"cannot read {what}: {error}") from error


def _chosen(
    kind: Kind,
    rows: Sequence[dict[str, Json]],
    names: Mapping[Kind, frozenset[str]],
    ids: Mapping[ResourceKey, int],
) -> list[dict[str, Json]]:
    named = names.get(kind, frozenset()) | {k.name for k in ids if k.kind == kind}
    recorded = {number for k, number in ids.items() if k.kind == kind}
    return [r for r in rows if vco_name(r) in named or vco_id(r) in recorded]


async def observe(
    client: VcoClientProtocol,
    *,
    enterprise: str,
    names: Mapping[Kind, frozenset[str]],
    ids: Mapping[ResourceKey, int],
    catalogue: GetApplicationsResult | None = None,
) -> Snapshot:
    """The named and recorded objects, read; ObserveError if any read fails."""
    found = await _read("the enterprise", client.get_enterprise(GetEnterprise()))
    if found.name != enterprise:
        raise ObserveError(
            f"the token's enterprise is {found.name!r}, not {enterprise!r}"
        )
    own = found.id_
    listed_profiles = await _read(
        "the profile list",
        client.get_enterprise_configuration_rows(
            GetEnterpriseConfigurations(enterprise_id=own)
        ),
    )
    listed_edges = await _read(
        "the edge list",
        client.get_enterprise_edge_list_rows(
            GetEnterpriseEdgeList(
                enterprise_id=own, with_=[GetEnterpriseEdgeListWith.LICENSES]
            )
        ),
    )
    groups = await _read(
        "the address groups",
        client.get_object_group_rows(
            GetObjectGroups(enterprise_id=own, type_=ObjectGroupType.ADDRESS_GROUP)
        ),
    )
    services = [
        row
        for service_type in (
            EnterpriseServiceType.EDGE_HUB,
            EnterpriseServiceType.CLOUD_SECURITY_SERVICE,
        )
        for row in await _read(
            f"the {service_type} services",
            client.get_enterprise_service_rows(
                GetEnterpriseServices(enterprise_id=own, type_=service_type)
            ),
        )
    ]
    if catalogue is None:
        catalogue = await _read(
            "the application catalogue",
            client.get_identifiable_applications(
                GetIdentifiableApplications(enterprise_id=own)
            ),
        )
    failures: list[str] = []
    profiles: dict[str, ProfileWire] = {}
    for row in _chosen("Profile", listed_profiles, names, ids):
        request = GetConfiguration(
            id_=vco_id(row), enterprise_id=own, with_=[GetConfigurationWith.MODULES]
        )
        try:
            modules = await client.get_configuration_rows(request)
            profiles[vco_name(row)] = profile_wire(row, modules_by_name(modules))
        except _FAILED as error:
            failures.append(f"cannot read profile {vco_name(row)!r}: {error}")
    edges: dict[str, EdgeWire] = {}
    for row in _chosen("Edge", listed_edges, names, ids):
        request = GetEdgeConfigurationStack(edge_id=vco_id(row), enterprise_id=own)
        try:
            stack = await client.get_edge_configuration_stack_rows(request)
            edges[vco_name(row)] = edge_from_stack(row, stack, profiles)
        except _FAILED as error:
            failures.append(f"cannot read edge {vco_name(row)!r}: {error}")
    if failures:
        raise ObserveError("\n".join(failures))
    return Snapshot(
        profiles=profiles,
        edges=edges,
        address_groups={
            vco_name(r): r
            for r in object_rows(_chosen("AddressGroup", groups, names, ids))
        },
        services=tuple(object_rows(services)),
        applications={a.id_: a.display_name for a in catalogue.applications},
        categories=category_names(catalogue.application_classes),
        application_categories={a.id_: a.class_ for a in catalogue.applications},
        edge_names=names_by_logical_id(listed_edges),
        address_group_names=names_by_logical_id(groups),
        enterprise_id=own,
    )
