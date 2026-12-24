"""What a change of a profile's VPN does to the edges on it.

Own rules: the business policy rules an edge has besides its profile's. The VCO sets
whether they use conditional backhaul when the profile's setting changes, and leaves
them naming a hub that the profile drops.
"""

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import NamedTuple

from pyvelo.core.json import Json, is_dict
from pyvelo.manage.bindings.base import Read, Unrepresentable
from pyvelo.manage.bindings.business_policy_get import conditional_backhaul
from pyvelo.manage.bindings.helpers import (
    as_list,
    as_object,
    device_segments,
    per_segment,
)
from pyvelo.manage.bindings.hub_use import hub_uses
from pyvelo.manage.draft.fields import DraftError
from pyvelo.manage.model import Profile
from pyvelo.manage.snapshot import EdgeWire, ProfileWire, vco_name


@dataclass(frozen=True)
class VpnChange:
    """What an edit of a profile's VPN changes for its edges, by segment."""

    conditional: Mapping[str, bool]
    """Conditional backhaul's new value, where it changes."""
    dropped: Mapping[str, frozenset[str]]
    """The name of each hub no longer listed."""

    def __bool__(self) -> bool:
        """Whether an edge can be affected at all."""
        return bool(self.conditional or self.dropped)


class OwnRule(NamedTuple):
    """An edge's own rule, by name, and the hub it uses that the profile drops."""

    edge: str
    rule: str
    hub: str


def vpn_change(before: Profile, after: Profile, wire: ProfileWire) -> VpnChange:
    """What going from *before*, stored as *wire*, to *after* changes for edges."""
    conditional = dict[str, bool]()
    dropped = dict[str, frozenset[str]]()
    entries = device_segments(wire)
    for name, segment in after.segments.items():
        old = before.segments.get(name)
        was, now = (None if old is None else old.vpn), segment.vpn
        if was == now or (entry := entries.get(name)) is None:
            continue
        falls_back = now is not None and now.conditional_backhaul
        if conditional_backhaul(entry) != falls_back:
            conditional[name] = falls_back
        kept = () if now is None else now.hubs
        if gone := frozenset(() if was is None else was.hubs) - {*kept}:
            dropped[name] = gone
    return VpnChange(conditional, dropped)


def _known[T](edge: EdgeWire, found: Read[T]) -> T:
    if isinstance(found, Unrepresentable):
        raise DraftError(
            f"the business policy of edge {vco_name(edge.record)} cannot be read:"
            f" {found.reason}"
        )
    return found


def _own_rules(edge: EdgeWire) -> Iterator[tuple[str, dict[str, Json]]]:
    """Each rule *edge* has of its own, with its segment's name."""
    if "QOS" not in edge.modules:
        return
    found = per_segment(edge, "QOS", lambda _, entry: as_list(entry.get("rules")))
    for name, rules in _known(edge, found).items():
        yield from ((name, rule) for rule in _known(edge, rules) if is_dict(rule))


def _rewritten(edge: EdgeWire, conditional: Mapping[str, bool]) -> bool:
    for segment, rule in _own_rules(edge):
        if (value := conditional.get(segment)) is None:
            continue
        action = as_object(rule.get("action"))
        value = value and action.get("userDisableConditionalBh") is not True
        if action.get("allowConditionalBh") is not value:
            return True
    return False


def rewritten_edges(change: VpnChange, edges: Iterable[EdgeWire]) -> tuple[str, ...]:
    """The names of the *edges* whose own rules the VCO changes with *change*."""
    return tuple(
        sorted(vco_name(e.record) for e in edges if _rewritten(e, change.conditional))
    )


def stranded_rules(
    change: VpnChange, edges: Iterable[EdgeWire], edge_names: Mapping[str, str]
) -> tuple[OwnRule, ...]:
    """Each own rule of *edges* that backhauls through a hub *change* drops."""
    return tuple(
        OwnRule(vco_name(edge.record), use.rule, use.hub)
        for edge in edges
        for use in _known(edge, hub_uses(edge, edge_names))
        if use.hub in change.dropped.get(use.segment, ())
    )
