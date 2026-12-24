"""Operations of a segment's VPN: listing hubs and their backhaul role.

Lists: the hubs and backhaul hubs a VPN names, saved by the profile's write.
Roles: what the VCO's hub objects show, changed only by role calls. A role is enabled
before the write that lists the hub, and disabled after the write that stops listing it.
"""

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
    resource: ResourceKey, segment: str, roles: Vpn | None, lists: Vpn | None
) -> Outcomes:
    """The calls that take the hubs from *roles* to what *lists* names."""
    roles, after = roles or Vpn(), lists or Vpn()
    return [
        *(
            EnableHub(resource, hub_key(h), segment)
            for h in after.hubs
            if h not in roles.hubs
        ),
        *(
            EnableBackhaul(resource, hub_key(h), segment)
            for h in after.backhaul
            if h not in roles.backhaul
        ),
        *(
            DisableBackhaul(resource, hub_key(h), segment)
            for h in roles.backhaul
            if h not in after.backhaul
        ),
    ]


vpn_operations: Final = SegmentFieldOperations(_is_vpn, _vpn)
"""Hub and backhaul role calls; the write unlists a hub or turns the VPN off."""
