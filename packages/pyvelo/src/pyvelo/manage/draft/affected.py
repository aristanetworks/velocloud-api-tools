"""What a change of a profile's conditional backhaul does to the edges on it.

The VCO sets whether an edge's own business policy rules use conditional backhaul when
the profile's setting changes.
"""

from collections.abc import Iterable, Mapping

from pyvelo.manage.bindings.business_policy_get import conditional_backhaul
from pyvelo.manage.bindings.helpers import as_object, device_segments
from pyvelo.manage.model import Profile
from pyvelo.manage.own_rules import own_policy_rules
from pyvelo.manage.snapshot import EdgeWire, ProfileWire, vco_name


def conditional_changes(
    before: Profile, after: Profile, wire: ProfileWire
) -> dict[str, bool]:
    """Conditional backhaul's new value in each segment where it changes.

    From *before*, stored as *wire*, to *after*.
    """
    changed = dict[str, bool]()
    entries = device_segments(wire)
    for name, segment in after.segments.items():
        old = before.segments.get(name)
        was, now = (None if old is None else old.vpn), segment.vpn
        if was == now or (entry := entries.get(name)) is None:
            continue
        falls_back = now is not None and now.conditional_backhaul
        if conditional_backhaul(entry) != falls_back:
            changed[name] = falls_back
    return changed


def _rewritten(edge: EdgeWire, conditional: Mapping[str, bool]) -> bool:
    for segment, rule in own_policy_rules(edge):
        if (value := conditional.get(segment)) is None:
            continue
        action = as_object(rule.get("action"))
        value = value and action.get("userDisableConditionalBh") is not True
        if action.get("allowConditionalBh") is not value:
            return True
    return False


def rewritten_edges(
    conditional: Mapping[str, bool], edges: Iterable[EdgeWire]
) -> tuple[str, ...]:
    """The names of the *edges* whose own rules the VCO changes with *conditional*."""
    return tuple(
        sorted(vco_name(edge.record) for edge in edges if _rewritten(edge, conditional))
    )
