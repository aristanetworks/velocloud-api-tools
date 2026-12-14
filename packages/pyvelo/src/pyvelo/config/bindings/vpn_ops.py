"""Operations of a segment's VPN: listing hubs and their backhaul role."""

from pyvelo.config.model import ResourceKey
from pyvelo.config.model.profile import Vpn
from pyvelo.config.operations import (
    DisableBackhaul,
    DisableHub,
    EnableBackhaul,
    EnableHub,
    Operation,
    Refused,
)


def vpn_operations(
    resource: ResourceKey,
    segment: str | None,
    before: object,
    after: object,
) -> list[Operation | Refused]:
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
