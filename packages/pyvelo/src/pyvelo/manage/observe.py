"""Reading the objects the files and recorded IDs name from a VCO into a snapshot."""

import asyncio
from collections import Counter
from collections.abc import Awaitable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

import httpx2
from pydantic import MISSING

from pyvelo.client.enums.edge import GetEdgesWith, GetEnterpriseEdgeListWith
from pyvelo.client.enums.enterprise import EnterpriseServiceType
from pyvelo.client.enums.profiles import (
    GetConfigurationWith,
    GetEnterpriseConfigurationsWith,
)
from pyvelo.client.groups.enterprise import enterprise_identity
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import (
    GetApplicationsResult,
    GetConfiguration,
    GetIdentifiableApplications,
)
from pyvelo.client.schemas.edge import GetEdgeConfigurationStack
from pyvelo.client.schemas.edge_filter_spec import EVERY_EDGE_STATE
from pyvelo.client.schemas.enterprise import (
    GetEnterpriseEdgeList,
    GetEnterpriseEdges,
    GetEnterpriseServices,
    GetObjectGroups,
)
from pyvelo.client.schemas.profiles import GetEnterpriseConfigurations
from pyvelo.client.schemas.system import GetVersionInfo
from pyvelo.core.errors import VcoError
from pyvelo.core.identity import EnterpriseIdentity
from pyvelo.core.json import Json
from pyvelo.manage.model import KIND_NOUNS, ResourceKey
from pyvelo.manage.ownership import Kind, ObjectGroupKind
from pyvelo.manage.snapshot import (
    OBJECT_GROUP_TYPES,
    EdgeWire,
    ProfileWire,
    Snapshot,
    by_name,
    edge_from_stack,
    families_by_name,
    listed_modules,
    names_by_logical_id,
    object_rows,
    profile_wire,
    vco_id,
    vco_name,
)
from pyvelo.resolvers.application import category_names

CALL_FAILURES: Final = (VcoError, httpx2.HTTPError, ValueError, TypeError)
"""What a call to the VCO raises when it fails or gets no answer that can be read."""
_CONFIGURATIONS_A_PAGE: Final = 100
"""Edges in one answer that holds each one's configuration, often 15 KB or more."""
_SERVICES: Final = (
    (EnterpriseServiceType.EDGE_HUB, "hub"),
    (EnterpriseServiceType.CLOUD_SECURITY_SERVICE, "cloud security"),
)


class ObserveError(Exception):
    """A read the observation needed failed; the message names each one."""


async def checked_read[T](what: str, read: Awaitable[T]) -> T:
    """*read*'s result; ObserveError naming *what* if it fails."""
    try:
        return await read
    except CALL_FAILURES as error:
        raise ObserveError(f"cannot read {what}: {error}") from error


async def read_edge(
    client: VcoClientProtocol,
    record: Mapping[str, Json],
    enterprise_id: int,
    profiles: Mapping[str, ProfileWire],
) -> EdgeWire:
    """The edge *record* names, with its configuration stack."""
    request = GetEdgeConfigurationStack(
        edge_id=vco_id(record), enterprise_id=enterprise_id
    )
    try:
        stack = await client.edge.get_edge_configuration_stack.send(request)
        return edge_from_stack(record, stack, profiles)
    except CALL_FAILURES as error:
        raise ObserveError(f"cannot read edge {vco_name(record)!r}: {error}") from error


def _chosen(
    kind: Kind,
    rows: Sequence[dict[str, Json]],
    names: Mapping[Kind, frozenset[str]],
    ids: Mapping[ResourceKey, int],
) -> list[dict[str, Json]]:
    named = names.get(kind, frozenset()) | {k.name for k in ids if k.kind == kind}
    recorded = {number for k, number in ids.items() if k.kind == kind}
    chosen = [r for r in rows if vco_name(r) in named or vco_id(r) in recorded]
    for name, count in sorted(Counter(vco_name(r) for r in chosen).items()):
        if count > 1:
            one, many = KIND_NOUNS[kind]
            raise ObserveError(
                f"which {one} to change is ambiguous: {count} {many} are named"
                f" {name!r}; nothing is changed until one is renamed"
            )
    return chosen


async def read_own_enterprise(client: VcoClientProtocol) -> EnterpriseIdentity:
    """The enterprise that *client* works in; refused when it has no logical ID."""
    return await checked_read(
        "the enterprise", enterprise_identity(client.enterprise, None)
    )


async def read_enterprise(client: VcoClientProtocol, name: str) -> EnterpriseIdentity:
    """The enterprise that *client* works in; refused when it is not named *name*."""
    found = await read_own_enterprise(client)
    if found.name != name:
        raise ObserveError(f"the token's enterprise is {found.name!r}, not {name!r}")
    return found


async def catalogue_of(
    client: VcoClientProtocol, enterprise_id: int
) -> GetApplicationsResult:
    """The application catalogue of enterprise *enterprise_id*."""
    return await checked_read(
        "the application catalogue",
        client.configuration.get_identifiable_applications.send(
            GetIdentifiableApplications(enterprise_id=enterprise_id)
        ),
    )


async def read_release(client: VcoClientProtocol) -> str:
    """The VCO's release, read once for a run's observes."""
    found = await checked_read(
        "the VCO's release", client.system.get_version_info.send(GetVersionInfo())
    )
    if not isinstance(found.version, str) or not found.version:
        raise ObserveError("cannot read the VCO's release: its answer holds none")
    return found.version


@dataclass(frozen=True)
class Listing:
    """An enterprise's objects as the lists show them, with no configuration read."""

    enterprise_id: int
    release: str
    profiles: Sequence[dict[str, Json]]
    edges: Sequence[dict[str, Json]]
    groups: Mapping[ObjectGroupKind, Sequence[dict[str, Json]]]
    services: Sequence[dict[str, Json]]

    def snapshot(
        self,
        catalogue: GetApplicationsResult,
        profiles: Mapping[str, ProfileWire],
        edges: Mapping[str, EdgeWire],
        groups: Mapping[ObjectGroupKind, Sequence[dict[str, Json]]],
    ) -> Snapshot:
        """The snapshot of the listed objects read: *profiles*, *edges*, *groups*."""
        return Snapshot(
            profiles=profiles,
            edges=edges,
            address_groups=by_name(object_rows(groups["AddressGroup"])),
            service_groups=by_name(object_rows(groups["ServiceGroup"])),
            services=tuple(object_rows(self.services)),
            applications={a.id_: a.display_name for a in catalogue.applications},
            categories=category_names(catalogue.application_classes),
            application_categories={a.id_: a.class_ for a in catalogue.applications},
            edge_names=names_by_logical_id(self.edges),
            address_group_names=names_by_logical_id(self.groups["AddressGroup"]),
            service_group_names=names_by_logical_id(self.groups["ServiceGroup"]),
            edge_families=families_by_name(self.edges),
            enterprise_id=self.enterprise_id,
            release=self.release,
        )


async def list_profiles(
    client: VcoClientProtocol,
    enterprise_id: int,
    with_: Sequence[GetEnterpriseConfigurationsWith] = (),
) -> list[dict[str, Json]]:
    """Every profile's row, with what *with_* adds; ObserveError if it fails."""
    return await checked_read(
        "the profile list",
        client.enterprise.get_enterprise_configuration_rows(
            GetEnterpriseConfigurations(
                enterprise_id=enterprise_id, with_=[*with_] or MISSING
            )
        ),
    )


async def list_edges(
    client: VcoClientProtocol,
    enterprise_id: int,
    with_: Sequence[GetEnterpriseEdgeListWith] = (),
) -> list[dict[str, Json]]:
    """Every edge's row, with what *with_* adds; ObserveError if it fails."""
    return await checked_read(
        "the edge list",
        client.enterprise.get_enterprise_edge_list_rows(
            GetEnterpriseEdgeList(enterprise_id=enterprise_id, with_=[*with_])
        ),
    )


async def list_edge_configurations(
    client: VcoClientProtocol, enterprise_id: int
) -> list[dict[str, Json]]:
    """Every edge's row with its own rules, in few calls; ObserveError if one fails.

    The device settings in it are not complete, and no module has its references.
    """
    return await checked_read(
        "the edges' own rules",
        client.enterprise.get_enterprise_edge_rows(
            GetEnterpriseEdges(
                enterprise_id=enterprise_id,
                with_=[GetEdgesWith.CONFIGURATION],
                limit=_CONFIGURATIONS_A_PAGE,
            ),
            EVERY_EDGE_STATE,
        ),
    )


async def list_object_groups(
    client: VcoClientProtocol, enterprise_id: int, kind: ObjectGroupKind
) -> list[dict[str, Json]]:
    """Every object group of *kind*; ObserveError if it fails."""
    group_type = OBJECT_GROUP_TYPES[kind]
    return await checked_read(
        f"the {KIND_NOUNS[kind][1]}",
        client.enterprise.get_object_group_rows(
            GetObjectGroups(enterprise_id=enterprise_id, type_=group_type)
        ),
    )


async def list_objects(
    client: VcoClientProtocol,
    enterprise_id: int,
    *,
    release: str | None = None,
    edges_with: Sequence[GetEnterpriseEdgeListWith] = (
        GetEnterpriseEdgeListWith.LICENSES,
        GetEnterpriseEdgeListWith.HIGH_AVAILABILITY,
    ),
) -> Listing:
    """What enterprise *enterprise_id* holds; ObserveError if a list fails."""
    if release is None:
        release = await read_release(client)
    profiles = await list_profiles(client, enterprise_id)
    edges = await list_edges(client, enterprise_id, edges_with)
    group_rows = await asyncio.gather(
        *(
            list_object_groups(client, enterprise_id, kind)
            for kind in OBJECT_GROUP_TYPES
        )
    )
    services = [
        row
        for service_type, label in _SERVICES
        for row in await checked_read(
            f"the {label} services",
            client.enterprise.get_enterprise_service_rows(
                GetEnterpriseServices(enterprise_id=enterprise_id, type_=service_type)
            ),
        )
    ]
    return Listing(
        enterprise_id,
        release,
        profiles,
        edges,
        dict(zip(OBJECT_GROUP_TYPES, group_rows, strict=True)),
        services,
    )


async def read_profile(
    client: VcoClientProtocol, record: Mapping[str, Json], enterprise_id: int
) -> ProfileWire:
    """The profile *record* names, with its modules."""
    request = GetConfiguration(
        id_=vco_id(record),
        enterprise_id=enterprise_id,
        with_=[GetConfigurationWith.MODULES],
    )
    try:
        found = await client.configuration.get_configuration.send(request)
        return profile_wire(record, listed_modules(found))
    except CALL_FAILURES as error:
        raise ObserveError(
            f"cannot read profile {vco_name(record)!r}: {error}"
        ) from error


async def observe(  # noqa: PLR0913 (the reads' inputs and the two read once per run)
    client: VcoClientProtocol,
    *,
    enterprise: str,
    names: Mapping[Kind, frozenset[str]],
    ids: Mapping[ResourceKey, int],
    catalogue: GetApplicationsResult | None = None,
    release: str | None = None,
) -> Snapshot:
    """The named and recorded objects, read; ObserveError if any read fails."""
    own = (await read_enterprise(client, enterprise)).enterprise_id
    listing = await list_objects(client, own, release=release)
    chosen_profiles = _chosen("Profile", listing.profiles, names, ids)
    chosen_edges = _chosen("Edge", listing.edges, names, ids)
    chosen_groups: dict[ObjectGroupKind, list[dict[str, Json]]] = {
        kind: _chosen(kind, rows, names, ids) for kind, rows in listing.groups.items()
    }
    if catalogue is None:
        catalogue = await catalogue_of(client, own)
    failures: list[str] = []
    profiles: dict[str, ProfileWire] = {}
    for row in chosen_profiles:
        try:
            profiles[vco_name(row)] = await read_profile(client, row, own)
        except ObserveError as error:
            failures.append(str(error))
    edges: dict[str, EdgeWire] = {}
    for row in chosen_edges:
        try:
            edges[vco_name(row)] = await read_edge(client, row, own, profiles)
        except ObserveError as error:
            failures.append(str(error))
    if failures:
        raise ObserveError("\n".join(failures))
    return listing.snapshot(catalogue, profiles, edges, chosen_groups)
