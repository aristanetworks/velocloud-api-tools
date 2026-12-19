"""The calls a resource's changed fields need, by the field operations table."""

from collections.abc import Collection
from typing import Final

from pyvelo.config.bindings.field_ops import FieldOperations, checked_operations
from pyvelo.config.bindings.resources_ops import (
    SERVICE_GROUP_OPERATIONS,
    assign_operations,
    domain_operations,
    licence_operations,
    prefix_operations,
)
from pyvelo.config.bindings.vpn_ops import vpn_operations
from pyvelo.config.flatten import FieldPath
from pyvelo.config.location import Location
from pyvelo.config.model import Resource, ResourceKey, segments_of
from pyvelo.config.operations import Outcomes, Refused
from pyvelo.config.ownership import Kind
from pyvelo.config.read import Observation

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


def field_outcomes(
    key: ResourceKey,
    desired: Resource | None,
    observed: Observation | None,
    fields: Collection[FieldPath],
) -> dict[FieldPath, Outcomes]:
    """The calls each of *fields* needs, without those *observed* shows done."""
    seen = observed.value if observed is not None else None
    shown = observed.shown if observed is not None else frozenset()
    found: dict[FieldPath, Outcomes] = {}
    for field in sorted(fields):
        at = Location.of(field)
        if at is not None and (entry := _field_operations(key.kind, at)) is not None:
            before, after = _value(seen, at), _value(desired, at)
            found[field] = [
                r
                for r in entry(key, at.segment, before, after)
                if isinstance(r, Refused) or not r.done(shown)
            ]
    return found
