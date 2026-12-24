"""Operations of a segment's VPN: listing hubs and their backhaul role."""

from typing import Final, TypeIs

from pyvelo.manage.bindings.field_ops import SegmentFieldOperations
from pyvelo.manage.bindings.vpn_get import hub_key
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.profile import Vpn
from pyvelo.manage.operations import Outcomes
from pyvelo.manage.operations.roles import DisableBackhaul, EnableBackhaul, EnableHub


def _is_vpn(value: object) -> TypeIs[Vpn]:
    return isinstance(value, Vpn)


def _vpn(
    resource: ResourceKey, segment: str, before: Vpn | None, after: Vpn | None
) -> Outcomes:
    """The calls from *before* to *after*, some of which a hub object may show done.

    A hub keeps its backhaul role while the VPN is off, so *before* cannot tell it.
    """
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
            for h in after.hubs
            if h not in after.backhaul
        ),
    ]


vpn_operations: Final = SegmentFieldOperations(_is_vpn, _vpn)
"""Hub and backhaul role calls; the write unlists a hub or turns the VPN off."""
