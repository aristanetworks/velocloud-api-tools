"""Operations of a segment's VPN: listing hubs and their backhaul role."""

from collections.abc import Mapping

from pyvelo.config.bindings.vpn_get import shown_roles
from pyvelo.config.model import ResourceKey
from pyvelo.config.model.profile import Vpn
from pyvelo.config.operations import Outcomes
from pyvelo.config.operations_roles import DisableBackhaul, EnableBackhaul, EnableHub

type RoleOperation = EnableHub | EnableBackhaul | DisableBackhaul


def role_done(op: RoleOperation, hub_objects: Mapping[tuple[str, str], bool]) -> bool:
    """Whether the hub objects already show *op*'s effect."""
    return op.done(shown_roles(op.resource, hub_objects))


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
            if h not in after.backhaul and h in after.hubs
        ),
    ]
