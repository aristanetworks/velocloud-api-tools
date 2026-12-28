"""Checks that an edge runs its profile's rules and no rules of its own."""

from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.helpers import UNSUPPORTED, as_list, as_object
from pyvelo.manage.snapshot import RULE_LISTS, EdgeWire, RuleModule


def _holds_rules(data: Json, module: RuleModule) -> bool:
    entries = as_object(data).get("segments")
    return any(
        as_object(entry).get(RULE_LISTS[module]) not in (None, [])
        for entry in as_list(entries)
    )


def own_firewall(wire: EdgeWire) -> Unrepresentable | None:
    """Why the edge cannot be read: its firewall module overrides or holds rules."""
    module = wire.modules["firewall"]
    if as_object(module.get("metadata")).get("override") is True or _holds_rules(
        module.get("data"), "firewall"
    ):
        return Unrepresentable(f"edge overrides firewall; {UNSUPPORTED}")
    return None


def own_business_policy(wire: EdgeWire) -> Unrepresentable | None:
    """Why the edge cannot be read: its own QOS module overrides or holds rules."""
    module = wire.modules.get("QOS")
    if module is not None and (
        as_object(module.get("metadata")).get("override") is True
        or _holds_rules(module.get("data"), "QOS")
    ):
        return Unrepresentable(f"edge overrides business policy; {UNSUPPORTED}")
    return None
