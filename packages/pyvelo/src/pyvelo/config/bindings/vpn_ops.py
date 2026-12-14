"""Operations of a segment's VPN: listing hubs and their backhaul role."""

from pyvelo.config.model import ResourceKey
from pyvelo.config.model.profile import Vpn
from pyvelo.config.operations import (
    DisableBackhaul,
    DisableHub,
    EnableBackhaul,
    EnableHub,
    Operation,
)


def vpn_operations(
    resource: ResourceKey,
    segment: str,
    before: Vpn | None,
    after: Vpn | None,
) -> list[Operation]:
    """Hub and backhaul changes; turning the VPN off is left to the write."""
    if after is None:
        return []
    old_hubs = before.hubs if before else ()
    old_backhaul = before.backhaul if before else ()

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
