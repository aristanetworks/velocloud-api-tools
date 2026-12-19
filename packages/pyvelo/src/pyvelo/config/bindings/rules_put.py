"""Writes shared by the firewall and business policy rules."""

from collections.abc import Collection, Iterator
from ipaddress import IPv4Network
from typing import Final

from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.helpers import module_refs
from pyvelo.config.bindings.put_helpers import put_refs, ref_row, required
from pyvelo.config.bindings.rules_get import ANY_HOST, ANY_MASKS, V6_KEYS
from pyvelo.config.model.profile import Endpoint, GroupRef
from pyvelo.config.model.rule_match import RuleMatch
from pyvelo.core.json import Json, is_dict

GROUP_REF: Final = "objectGroup:addressGroup"
GROUP_KEYS: Final = frozenset({"sAddressGroup", "dAddressGroup"})


def rule_name(row: dict[str, Json]) -> str | None:
    """The rule row's name, the key its put matches rows by."""
    name = row.get("name")
    return name if isinstance(name, str) else None


def refuse_unwritten(label: str, match: RuleMatch, *, written: Collection[str]) -> None:
    """Refuses *match* if it states a field other than *written*."""
    stated = set(match.model_dump(exclude_defaults=True)) - set(written)
    destination = match.destination
    if isinstance(destination, GroupRef) and destination.service_group is not None:
        stated.add("destination.service_group")
    if stated:
        raise PutError(f"{label}: {', '.join(sorted(stated))} cannot be written yet")


def _reads_as_any(match: dict[str, Json]) -> bool:
    return (
        match.get("dip") == "any"
        and match.get("dsm") in ANY_MASKS
        and match.get("dAddressGroup") is None
    )


def write_destination(
    match: dict[str, Json], destination: Endpoint | None, ctx: Desired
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
    if destination is not None and (name := destination.address_group) is not None:
        group = ctx.address_group(name)
        match["dAddressGroup"] = required(group, "logicalId", f"address group {name}")
    if match.get("ipVersion") == "IPv4":
        match["ipVersion"] = "IPv4v6"
        match |= dict.fromkeys(V6_KEYS, "any")


def _used_groups(node: Json) -> Iterator[str]:
    if is_dict(node):
        for key, value in node.items():
            if key in GROUP_KEYS and value is not None:
                yield str(value)
            else:
                yield from _used_groups(value)
    elif isinstance(node, list):
        for item in node:
            yield from _used_groups(item)


def group_refs(module: dict[str, Json], ctx: Desired) -> None:
    """Sets *module*'s address group ref rows to one per group its rules use."""
    used = dict.fromkeys(_used_groups(module.get("data")))
    groups = {logical_id: ctx.address_group_at(logical_id) for logical_id in used}
    unknown = [logical_id for logical_id, group in groups.items() if group is None]
    if unknown:
        raise PutError(f"no address group has logicalId {unknown[0]!r}")
    kept = [
        row
        for row in module_refs(module, GROUP_REF)
        if str(row.get("logicalId")) in used
    ]
    held = {str(row.get("logicalId")) for row in kept}
    new = [
        ref_row(group, GROUP_REF, None, module)
        for logical_id, group in groups.items()
        if logical_id not in held and group is not None
    ]
    put_refs(module, GROUP_REF, [*kept, *new])
