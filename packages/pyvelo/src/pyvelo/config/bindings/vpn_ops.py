"""Operations of a segment's VPN: listing hubs and their backhaul role."""

from typing import Final, TypeIs

from pyvelo.config.bindings.resources_ops import SegmentFieldOperations
from pyvelo.config.bindings.vpn_get import hub_key
from pyvelo.config.model import ResourceKey
from pyvelo.config.model.profile import Vpn
from pyvelo.config.operations import Outcomes
from pyvelo.config.operations.roles import DisableBackhaul, EnableBackhaul, EnableHub


def _is_vpn(value: object) -> TypeIs[Vpn]:
    return isinstance(value, Vpn)


def _vpn(
    resource: ResourceKey, segment: str, before: Vpn | None, after: Vpn | None
) -> Outcomes:
    if after is None:
        return []
    old_hubs = before.hubs if before is not None else ()
    old_backhaul = before.backhaul if before is not None else ()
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


vpn_operations: Final = SegmentFieldOperations(_is_vpn, _vpn)
"""Hub and backhaul role calls; the write unlists a hub or turns the VPN off."""
