"""Writes shared by the firewall and business policy rules."""

from collections.abc import Iterable
from ipaddress import IPv4Network
from typing import Final

from pyvelo.config.bindings.desired import Desired
from pyvelo.config.bindings.helpers import as_list, as_object
from pyvelo.config.bindings.put_helpers import put_refs, ref_row
from pyvelo.config.bindings.rules_get import ANY_HOST, ANY_MASKS, V6_KEYS
from pyvelo.config.model.profile import Destination
from pyvelo.core.json import Json, is_dict

GROUP_REF: Final = "objectGroup:addressGroup"


def _reads_as_any(match: dict[str, Json]) -> bool:
    return (
        match.get("dip") == "any"
        and match.get("dsm") in ANY_MASKS
        and match.get("dAddressGroup") is None
    )


def write_destination(
    match: dict[str, Json], destination: Destination | None, ctx: Desired
) -> None:
    """Sets *match*'s destination keys to *destination*; None is any destination."""
    if destination is None and _reads_as_any(match):
        return
    match.pop("dAddressGroup", None)
    if isinstance(destination, IPv4Network):
        for key in V6_KEYS:
            match.pop(key, None)
        match |= {
            "dip": str(destination.network_address),
            "dsm": str(destination.netmask),
            "ipVersion": "IPv4",
        }
        return
    match |= {"dip": "any", "dsm": ANY_HOST}
    if destination is not None:
        group = ctx.address_group(destination.address_group)
        match["dAddressGroup"] = group["logicalId"]
    if match.get("ipVersion") == "IPv4":
        match["ipVersion"] = "IPv4v6"
        match |= dict.fromkeys(V6_KEYS, "any")


def group_refs(module: dict[str, Json], groups: Iterable[str], ctx: Desired) -> None:
    """Sets *module*'s address group ref rows to one per group in *groups*."""
    wanted = {
        str(row["logicalId"]): row
        for row in (ctx.address_group(name) for name in dict.fromkeys(groups))
    }
    found = as_object(module.get("refs")).get(GROUP_REF)
    kept = [
        row
        for row in (as_list(found) or [found])
        if is_dict(row) and str(row.get("logicalId")) in wanted
    ]
    held = {str(row.get("logicalId")) for row in kept}
    new = [
        ref_row(target, GROUP_REF, None, module)
        for logical_id, target in wanted.items()
        if logical_id not in held
    ]
    put_refs(module, GROUP_REF, [*kept, *new])
