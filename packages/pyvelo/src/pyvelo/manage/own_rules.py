"""The business policy rules that an edge has of its own, besides its profile's."""

from collections.abc import Iterator

from pyvelo.core.json import Json, is_dict
from pyvelo.manage.bindings.base import Read, Unrepresentable
from pyvelo.manage.bindings.helpers import as_list, per_segment
from pyvelo.manage.observe import ObserveError
from pyvelo.manage.snapshot import RULE_LISTS, EdgeWire, vco_name


def known_policy[T](edge: EdgeWire, found: Read[T]) -> T:
    """*found*, read from *edge*'s business policy; ObserveError if it was not."""
    if isinstance(found, Unrepresentable):
        raise ObserveError(
            f"the business policy of edge {vco_name(edge.record)} cannot be read:"
            f" {found.reason}"
        )
    return found


def own_policy_rules(edge: EdgeWire) -> Iterator[tuple[str, dict[str, Json]]]:
    """Each business policy rule *edge* has of its own, with its segment's name."""
    if "QOS" not in edge.modules:
        return
    found = per_segment(
        edge, "QOS", lambda _, entry: as_list(entry.get(RULE_LISTS["QOS"]))
    )
    for name, rules in known_policy(edge, found).items():
        yield from ((name, rule) for rule in known_policy(edge, rules) if is_dict(rule))
