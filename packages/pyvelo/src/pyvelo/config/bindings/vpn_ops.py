"""Operations of a segment's VPN: listing hubs and their backhaul role."""

from collections.abc import Mapping
from typing import Final

from pyvelo.config.model import ResourceKey
from pyvelo.config.model.profile import Vpn
from pyvelo.config.operations import (
    DisableBackhaul,
    DisableHub,
    EnableBackhaul,
    EnableHub,
    Outcomes,
)

type RoleOperation = EnableHub | EnableBackhaul | DisableBackhaul | DisableHub

ROLE_OPERATIONS: Final = (EnableHub, EnableBackhaul, DisableBackhaul, DisableHub)


def role_done(op: RoleOperation, hub_objects: Mapping[tuple[str, str], bool]) -> bool:
    """Whether the hub objects already show *op*'s effect."""
    key = (op.segment, op.hub.name)
    match op:
        case EnableHub():
            return key in hub_objects
        case EnableBackhaul():
            return hub_objects.get(key) is True
        case DisableBackhaul():
            return hub_objects.get(key) is not True
        case DisableHub():
            return key not in hub_objects


def vpn_operations(
    resource: ResourceKey,
    segment: str | None,
    before: object,
    after: object,
) -> Outcomes:
    """Hub and backhaul changes; turning the VPN off is left to the write."""
    if segment is None:
        raise ValueError("a VPN belongs to a segment")
    if not isinstance(after, Vpn):
        return []
    old_hubs = before.hubs if isinstance(before, Vpn) else ()
    old_backhaul = before.backhaul if isinstance(before, Vpn) else ()

    def key(name: str) -> ResourceKey:
        return ResourceKey("Edge", name)

    return [
        *(
            EnableHub(resource, key(h), segment)
            for h in after.hubs
            if h not in old_hubs
        ),
        *(
            EnableBackhaul(resource, key(h), segment)
            for h in after.backhaul
            if h not in old_backhaul
        ),
        *(
            DisableBackhaul(resource, key(h), segment)
            for h in old_backhaul
            if h not in after.backhaul
        ),
        *(
            DisableHub(resource, key(h), segment)
            for h in old_hubs
            if h not in after.hubs
        ),
    ]
