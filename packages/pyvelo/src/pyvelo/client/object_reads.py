"""An enterprise's objects listed as the VCO answers them, and who uses each."""

from collections.abc import Collection, Mapping
from typing import cast

from pydantic import MISSING

from pyvelo.client.enums.enterprise import (
    EnterpriseNetworkSegmentsParamsWith,
    EnterpriseServicesParamsWith,
    EnterpriseServiceType,
    ObjectGroupType,
)
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.enterprise import (
    GetEnterpriseNetworkSegments,
    GetEnterpriseServices,
    GetObjectGroups,
)
from pyvelo.engine.json import Json
from pyvelo.engine.objects import OBJECT_KINDS, holds


def _enterprise(enterprise_id: int | None) -> int | MISSING:
    return MISSING if enterprise_id is None else enterprise_id


async def _rows_of(
    client: VcoClientProtocol, enterprise_id: int | None, kind: str
) -> list[Json]:
    held = OBJECT_KINDS[kind]
    if held.family == "service":
        services = GetEnterpriseServices(
            type_=EnterpriseServiceType(held.type_text),
            enterprise_id=_enterprise(enterprise_id),
        )
        rows = await client.get_enterprise_service_rows(services)
        return [row for row in cast("list[Json]", rows) if holds(kind, row)]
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
        kind: tuple(await _rows_of(client, enterprise_id, kind))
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
