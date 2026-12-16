"""Operations of a segment's VPN: listing hubs and their backhaul role."""

from pyvelo.config.bindings.vpn_get import hub_key
from pyvelo.config.model import ResourceKey
from pyvelo.config.model.profile import Vpn
from pyvelo.config.operations import Outcomes
from pyvelo.config.operations.roles import DisableBackhaul, EnableBackhaul, EnableHub


def vpn_operations(
    resource: ResourceKey,
    segment: str | None,
    before: object,
    after: object,
) -> Outcomes:
    """Hub and backhaul role calls; the write unlists a hub or turns the VPN off."""
    if segment is None:
        raise ValueError("a VPN belongs to a segment")
    if not isinstance(after, Vpn):
        return []
    old_hubs = before.hubs if isinstance(before, Vpn) else ()
    old_backhaul = before.backhaul if isinstance(before, Vpn) else ()

    return [
        *(
            EnableHub(resource, hub_key(h), segment)
            for h in after.hubs
            if h not in old_hubs
        ),
        *(
            EnableBackhaul(resource, hub_key(h), segment)
            for h in after.backhaul
            if h not in old_backhaul
        ),
        *(
            DisableBackhaul(resource, hub_key(h), segment)
            for h in old_backhaul
            if h not in after.backhaul and h in after.hubs
        ),
    ]
