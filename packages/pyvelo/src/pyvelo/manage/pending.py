"""Creates whose answer was lost: claimed by name alone, or dropped."""

from collections.abc import Collection, Mapping
from dataclasses import dataclass

from pyvelo.manage.model import ResourceKey


@dataclass(frozen=True)
class Claims:
    """The pending creates found by name, with their IDs, and those not found."""

    claimed: Mapping[ResourceKey, int]
    dropped: frozenset[ResourceKey]


def claims(
    pending: Collection[ResourceKey],
    found: Mapping[ResourceKey, int],
    taken: Mapping[ResourceKey, int],
) -> Claims:
    """Claim each pending key *found* holds with an ID *taken* lacks in its kind."""
    held = {(key.kind, number) for key, number in taken.items()}
    free = {key: n for key, n in found.items() if (key.kind, n) not in held}
    return Claims(
        {key: free[key] for key in pending if key in free},
        frozenset(key for key in pending if key not in free),
    )
