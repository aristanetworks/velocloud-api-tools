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
from pyvelo.manage.bindings.vpn_get import shown_vpn
from pyvelo.manage.bindings.vpn_ops import vpn_operations
from pyvelo.manage.compare import FieldChange
from pyvelo.manage.flatten import (
    FieldPath,
    Flat,
    flatten,
    starts_with,
    under,
    within,
)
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


def _vpn_of(flat: Flat, at: FieldPath) -> Vpn | None:
    own = {path[-1]: value for path, value in under(flat.leaves, (at,)).items()}
    return Vpn.model_validate(own) if own else None


def _hub_lists(
    shown: Vpn, left: Vpn | None, wanted: Vpn, *, rewritten: bool
) -> HubLists:
    """The roles to change to reach *left*, leaving out a role the write takes away.

    A write of the settings with the VPN on deletes the hub object of every hub that
    it does not list, and the object's roles with it.
    """
    after = left or Vpn()
    deletes = rewritten and left is not None
    kept = {*after.hubs} if deletes else {*shown.hubs, *shown.backhaul}
    disputed = ({*after.hubs} ^ {*wanted.hubs}) | (
        {*after.backhaul} ^ {*wanted.backhaul}
    )

    def settled(roles: Iterable[str], listed: Iterable[str]) -> tuple[str, ...]:
        return tuple(sorted(({*roles} - disputed) | ({*listed} & disputed)))

    roles = Vpn(
        hubs=settled(shown.hubs, after.hubs),
        backhaul=settled({*shown.backhaul} & kept, after.backhaul),
    )
    return HubLists(roles, left)


def hub_lists(
    key: ResourceKey,
    desired: Resource | None,
    observed: Observation | None,
    changes: Collection[FieldChange],
    *,
    rewritten: bool,
) -> dict[FieldPath, HubLists]:
    """The roles and lists of each segment's VPN, by its field, but one left unread.

    *changes* is what the run writes over *observed*, *rewritten* whether that writes
    the device settings. A hub that the files and the VCO still list differently
    after the run keeps its role: that is drift to settle.
    """
    if not isinstance(desired, Profile):
        return {}
    shown = observed.shown if observed is not None else frozenset()
    held = observed.held if observed is not None else ()
    before = observed_flat(observed)
    after = flatten(desired) if observed is None else with_changes(before, changes)
    found: dict[FieldPath, HubLists] = {}
    for segment in {*desired.segments, *(r.segment for r in shown if is_hub_role(r))}:
        at: FieldPath = ("segments", segment, "vpn")
        if within(at, held) and not any(starts_with(c.path, at) for c in changes):
            continue
        stated = desired.segments.get(segment)
        found[at] = _hub_lists(
            shown_vpn(shown, key, segment),
            _vpn_of(after, at),
            (stated.vpn if stated is not None else None) or Vpn(),
            rewritten=rewritten,
        )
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
    A field that was not read, or is being created, is not refused as a change.
    """
    seen = observed.value if observed is not None else None
    shown = observed.shown if observed is not None else frozenset()
    found: dict[FieldPath, Outcomes] = {}
    for field in sorted(fields):
        at = Location.of(field)
        if at is not None and (entry := _field_operations(key.kind, at)) is not None:
            values = _value(seen, at), _value(desired, at)
            before, after = vpns.get(field, values)
            unread = observed is None or within(field, observed.held)
            refusable = before is not None or not unread
            found[field] = [
                r
                for r in entry(key, at.segment, before, after)
                if (refusable if isinstance(r, Refused) else not r.done(shown))
            ]
    return found
