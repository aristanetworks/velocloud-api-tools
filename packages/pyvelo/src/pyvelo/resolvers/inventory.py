"""Match already resolved inventory identities without loading another client."""

from typing import Literal

from pyvelo.core.identity import (
    AddressGroupIdentity,
    EdgeIdentity,
    ProfileIdentity,
    SegmentIdentity,
    ServiceGroupIdentity,
)

type Identity = (
    AddressGroupIdentity
    | EdgeIdentity
    | ProfileIdentity
    | SegmentIdentity
    | ServiceGroupIdentity
)


def continuity(
    old: Identity, current: Identity
) -> Literal["same", "replaced", "other"]:
    """Require agreement of all available native keys within one namespace."""
    if isinstance(old, SegmentIdentity) and isinstance(current, SegmentIdentity):
        if old.object_id != current.object_id and old.logical_id != current.logical_id:
            return "other"
        return (
            "same"
            if (old.object_id, old.logical_id, old.segment_id)
            == (current.object_id, current.logical_id, current.segment_id)
            else "replaced"
        )
    if (
        type(old) is not type(current)
        or isinstance(old, SegmentIdentity)
        or isinstance(current, SegmentIdentity)
    ):
        return "other"
    if isinstance(old, ProfileIdentity) or isinstance(current, ProfileIdentity):
        return "same" if old.id == current.id else "other"
    if old.id != current.id and old.logical_id != current.logical_id:
        return "other"
    return (
        "same"
        if (old.id, old.logical_id) == (current.id, current.logical_id)
        else "replaced"
    )


def name_matches(identity: Identity, name: str, *, exact: bool) -> bool:
    """Distinguish exact selection from case-insensitive collision checks."""
    return identity.name == name if exact else identity.name.lower() == name.lower()
