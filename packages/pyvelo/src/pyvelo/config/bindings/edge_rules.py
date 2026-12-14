"""Checks that an edge runs its profile's rules and no rules of its own."""

from typing import Final

from pyvelo.config.bindings.base import Unrepresentable
from pyvelo.config.bindings.helpers import as_object
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import Json, is_list

UNSUPPORTED: Final = "edge overrides are not supported yet"


def _holds_rules(data: Json, key: str) -> bool:
    entries = as_object(data).get("segments")
    return any(
        as_object(entry).get(key) not in (None, [])
        for entry in (entries if is_list(entries) else [])
    )


def own_firewall(wire: EdgeWire) -> Unrepresentable | None:
    """Why the edge cannot be read: its firewall module overrides or holds rules."""
    module = wire.modules["firewall"]
    if as_object(module.get("metadata")).get("override") is True or _holds_rules(
        module.get("data"), "outbound"
    ):
        return Unrepresentable(f"edge overrides firewall; {UNSUPPORTED}")
    return None


def own_business_policy(wire: EdgeWire) -> Unrepresentable | None:
    """Why the edge cannot be read: its own QOS module overrides or holds rules."""
    module = wire.modules.get("QOS")
    if module is not None and (
        as_object(module.get("metadata")).get("override") is True
        or _holds_rules(module.get("data"), "rules")
    ):
        return Unrepresentable(f"edge overrides business policy; {UNSUPPORTED}")
    return None
