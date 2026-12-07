"""An enterprise's objects listed as the VCO answers them, and who uses each."""

import uuid
from collections.abc import Collection, Iterable, Mapping
from typing import cast

from pydantic import MISSING

from pyvelo.client.enums.edge import GetEnterpriseEdgeListWith
from pyvelo.client.enums.enterprise import (
    EnterpriseNetworkSegmentsParamsWith,
    EnterpriseServicesParamsWith,
    EnterpriseServiceType,
    ObjectGroupType,
)
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import (
    Configuration,
    EnterpriseConfiguration,
    EnterpriseConfigurationProfile,
)
from pyvelo.client.schemas.edge import Site
from pyvelo.client.schemas.enterprise import (
    GetEnterpriseEdgeList,
    GetEnterpriseEdgeListItem,
    GetEnterpriseNetworkSegments,
    GetEnterpriseServices,
    GetObjectGroups,
)
from pyvelo.client.schemas.profiles import GetEnterpriseConfigurations
from pyvelo.engine.creates import CreateKind
from pyvelo.engine.json import Json
from pyvelo.engine.objects import OBJECT_KINDS, holds, kinds_to_read
from pyvelo.engine.requires import StoredRows
from pyvelo.engine.schema import MODULE_ROOTS


def _enterprise(enterprise_id: int | None) -> int | MISSING:
    return MISSING if enterprise_id is None else enterprise_id


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _record(
    held: int | None | MISSING,
    logical: uuid.UUID | None | MISSING,
    name: str | None | MISSING,
    description: str | None | MISSING,
) -> dict[str, Json]:
    return {
        "id": held if isinstance(held, int) else None,
        "logicalId": str(logical) if isinstance(logical, uuid.UUID) else None,
        "name": _text(name),
        "description": _text(description),
    }


def _profile_record(profile: EnterpriseConfigurationProfile) -> Json:
    return _record(profile.id_, profile.logical_id, profile.name, profile.description)


def _edge_record(edge: GetEnterpriseEdgeListItem) -> Json:
    record = _record(edge.id_, edge.logical_id, edge.name, edge.description)
    configuration = edge.configuration
    profile = (
        configuration.enterprise if isinstance(configuration, Configuration) else None
    )
    licenses = edge.licenses if isinstance(edge.licenses, list) else []
    record["profile"] = (
        _text(profile.name) if isinstance(profile, EnterpriseConfiguration) else None
    )
    record["model"] = _text(edge.model_number)
    record["license"] = _text(licenses[0].sku) if licenses else None
    if isinstance(edge.site, Site):
        record["site"] = cast("Json", edge.site.model_dump(mode="json", by_alias=True))
    return record


async def read_create_records(
    client: VcoClientProtocol, enterprise_id: int | None, kinds: Collection[CreateKind]
) -> dict[str, Json]:
    """Read the fields used in edge and profile creation and deletion plans."""
    rows: dict[str, Json] = {}
    if "profile" in kinds:
        profiles = await client.get_enterprise_configurations(
            GetEnterpriseConfigurations(enterprise_id=_enterprise(enterprise_id))
        )
        rows["profiles"] = [
            _profile_record(p) for p in profiles if isinstance(p.id_, int)
        ]
    if "edge" in kinds:
        edges = await client.get_enterprise_edge_list(
            GetEnterpriseEdgeList(
                with_=[
                    GetEnterpriseEdgeListWith.CONFIGURATION,
                    GetEnterpriseEdgeListWith.LICENSES,
                    GetEnterpriseEdgeListWith.SITE,
                ],
                enterprise_id=_enterprise(enterprise_id),
            )
        )
        rows["edges"] = [
            _edge_record(e)
            for e in edges
            if isinstance(e.id_, int) and isinstance(e.name, str)
        ]
    return rows


async def read_object_category(
    client: VcoClientProtocol, enterprise_id: int | None, kind: str
) -> list[Json]:
    """Read raw rows for the enterprise and VCO category of *kind*."""
    held = OBJECT_KINDS[kind]
    if held.family == "service":
        services = GetEnterpriseServices(
            type_=EnterpriseServiceType(held.type_text),
            enterprise_id=_enterprise(enterprise_id),
        )
        return cast("list[Json]", await client.get_enterprise_service_rows(services))
    if held.family == "object_group":
        groups = GetObjectGroups(
            type_=ObjectGroupType(held.type_text),
            enterprise_id=_enterprise(enterprise_id),
        )
        return cast("list[Json]", await client.get_object_group_rows(groups))
    segments = GetEnterpriseNetworkSegments(enterprise_id=_enterprise(enterprise_id))
    return cast(
        "list[Json]", await client.get_enterprise_network_segment_rows(segments)
    )


async def read_objects(
    client: VcoClientProtocol, enterprise_id: int | None, kinds: Collection[str]
) -> Mapping[str, tuple[Json, ...]]:
    """One listing per kind of *kinds*, each row as the VCO answered it."""
    return {
        kind: tuple(
            row
            for row in await read_object_category(client, enterprise_id, kind)
            if holds(kind, row)
        )
        for kind in OBJECT_KINDS
        if kind in kinds
    }


async def object_usage(
    client: VcoClientProtocol, enterprise_id: int | None, kind: str, object_id: int
) -> tuple[Json, ...]:
    """The users the VCO reports of one object; ``()`` for a kind it reports none of."""
    held = OBJECT_KINDS[kind]
    if held.family == "service":
        request = GetEnterpriseServices(
            type_=EnterpriseServiceType(held.type_text),
            with_=[
                EnterpriseServicesParamsWith.CONFIGURATION,
                EnterpriseServicesParamsWith.EDGE_USAGE,
            ],
            enterprise_id=_enterprise(enterprise_id),
        )
        for row in await client.get_enterprise_service_rows(request):
            if row.get("id") == object_id:
                users = [
                    *(row.get("configuration") or []),
                    *(row.get("edgeUsage") or []),
                ]
                return tuple(cast("list[Json]", users))
        return ()
    if held.family == "segment":
        segments = GetEnterpriseNetworkSegments(
            with_=[EnterpriseNetworkSegmentsParamsWith.PROFILE_COUNT],
            enterprise_id=_enterprise(enterprise_id),
        )
        for row in await client.get_enterprise_network_segment_rows(segments):
            count = row.get("profileCount")
            if row.get("id") == object_id and isinstance(count, int) and count:
                return ({"id": object_id, "profileCount": count},)
    return ()


async def edge_hub_users(
    client: VcoClientProtocol, enterprise_id: int | None, logical_ids: Collection[str]
) -> Mapping[str, tuple[Json, ...]]:
    """The configurations naming each Edge of *logical_ids* in a hub role."""
    wanted = {held.lower() for held in logical_ids}
    if not wanted:
        return {}
    request = GetEnterpriseServices(
        type_=EnterpriseServiceType.EDGE_HUB,
        with_=[
            EnterpriseServicesParamsWith.CONFIGURATION,
            EnterpriseServicesParamsWith.EDGE_USAGE,
        ],
        enterprise_id=_enterprise(enterprise_id),
    )
    found: dict[str, list[Json]] = {}
    for row in await client.get_enterprise_service_rows(request):
        data = row.get("data")
        held = data.get("logicalId") if isinstance(data, dict) else None
        if isinstance(held, str) and held.lower() in wanted:
            users = cast(
                "list[Json]",
                [*(row.get("configuration") or []), *(row.get("edgeUsage") or [])],
            )
            found.setdefault(held.lower(), []).extend(users)
    return {held: tuple(users) for held, users in found.items()}


async def read_referenced(
    client: VcoClientProtocol,
    enterprise_id: int | None,
    modules: Iterable[str],
    held: StoredRows | None = None,
) -> StoredRows | None:
    """*held* with the rows of each further object group kind *modules* can name."""
    kinds = kinds_to_read(
        modules=(m for m in modules if m in MODULE_ROOTS), writable=False
    )
    unread = {
        kind
        for kind in kinds - (held or {}).keys()
        if OBJECT_KINDS[kind].family == "object_group"
    }
    if not unread:
        return held
    return {**(held or {}), **await read_objects(client, enterprise_id, unread)}
