"""The calls a resource's changed fields need, by the field operations table."""

from collections.abc import Collection, Iterable, Mapping
from typing import Final, NamedTuple

from pyvelo.manage.bindings.field_ops import FieldOperations, checked_operations
from pyvelo.manage.bindings.resources_ops import (
    SERVICE_GROUP_OPERATIONS,
    assign_operations,
    domain_operations,
    licence_operations,
    prefix_operations,
)
from pyvelo.manage.bindings.vpn_ops import shown_vpn, vpn_operations
from pyvelo.manage.compare import FieldChange
from pyvelo.manage.flatten import FieldPath, under, within
from pyvelo.manage.location import Location
from pyvelo.manage.model import Profile, Resource, ResourceKey, segments_of
from pyvelo.manage.model.profile import Vpn
from pyvelo.manage.operations import Outcomes, Refused
from pyvelo.manage.operations.roles import is_hub_role
from pyvelo.manage.ownership import Kind
from pyvelo.manage.read import Observation, observed_flat
from pyvelo.manage.state import with_changes

FIELD_OPERATIONS: Final = checked_operations(
    {
        ("Edge", "profile"): assign_operations,
        ("Edge", "licence"): licence_operations,
        ("AddressGroup", "prefixes"): prefix_operations,
        ("AddressGroup", "domains"): domain_operations,
        ("Profile", "vpn"): vpn_operations,
        **{("ServiceGroup", f): ops for f, ops in SERVICE_GROUP_OPERATIONS.items()},
    }
)


def _value(resource: Resource | None, at: Location) -> object:
    if resource is None:
        return None
    if at.segment is not None:
        return getattr(segments_of(resource).get(at.segment), at.name, None)
    return getattr(resource, at.name, None)


def _field_operations(kind: Kind, at: Location) -> FieldOperations | None:
    entry = FIELD_OPERATIONS.get((kind, at.name))
    on_segment = at.segment is not None
    return entry if entry is not None and entry.on_segment == on_segment else None


class HubLists(NamedTuple):
    """A segment's VPN as its hub objects' roles show it, and as the run leaves it."""

    roles: Vpn
    lists: Vpn | None


def hub_lists(
    key: ResourceKey,
    desired: Resource | None,
    observed: Observation | None,
    changes: Iterable[FieldChange],
) -> dict[FieldPath, HubLists]:
    """The roles and lists of each segment's VPN, by its field, but one held unread.

    *changes* is what the run writes over *observed*; a new profile gets *desired*.
    """
    if not isinstance(desired, Profile):
        return {}
    shown = observed.shown if observed is not None else frozenset()
    held = observed.held if observed is not None else ()
    left = None if observed is None else with_changes(observed_flat(observed), changes)
    found: dict[FieldPath, HubLists] = {}
    for segment in {*desired.segments, *(r.segment for r in shown if is_hub_role(r))}:
        at: FieldPath = ("segments", segment, "vpn")
        if within(at, held):
            continue
        if left is None:
            lists = desired.segments[segment].vpn
        else:
            own = {p[-1]: v for p, v in under(left.leaves, (at,)).items()}
            lists = Vpn.model_validate(own) if own else None
        found[at] = HubLists(shown_vpn(shown, key, segment), lists)
    return found


def field_outcomes(
    key: ResourceKey,
    desired: Resource | None,
    observed: Observation | None,
    fields: Collection[FieldPath],
    vpns: Mapping[FieldPath, HubLists],
) -> dict[FieldPath, Outcomes]:
    """The calls each of *fields* needs, without those *observed* shows done.

    A field in *vpns* goes from its roles to its lists, not from observed to desired.
    """
    seen = observed.value if observed is not None else None
    shown = observed.shown if observed is not None else frozenset()
    found: dict[FieldPath, Outcomes] = {}
    for field in sorted(fields):
        at = Location.of(field)
        if at is not None and (entry := _field_operations(key.kind, at)) is not None:
            values = _value(seen, at), _value(desired, at)
            before, after = vpns.get(field, values)
            found[field] = [
                r
                for r in entry(key, at.segment, before, after)
                if isinstance(r, Refused) or not r.done(shown)
            ]
    return found
