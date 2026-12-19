"""Writes shared by the firewall and business policy rules."""

from collections.abc import Callable, Collection, Iterator, Mapping
from ipaddress import IPv4Network
from typing import Final, NamedTuple

from pyvelo.config.bindings.desired import Desired, PutError, group_at
from pyvelo.config.bindings.helpers import module_refs
from pyvelo.config.bindings.put_helpers import put_refs, ref_row, required
from pyvelo.config.bindings.rules_get import (
    ANY_HOST,
    ANY_NUMBER,
    PROTOCOL_KEY,
    SIDE_KEYS,
    SideKeys,
    read_endpoint,
)
from pyvelo.config.model.common import number_bounds
from pyvelo.config.model.profile import Endpoint, GroupRef
from pyvelo.config.model.rule_match import PROTOCOL_NUMBERS, RuleMatch, Side
from pyvelo.core.json import Json, is_dict

ADDRESS_GROUP_REF: Final = "objectGroup:addressGroup"
SERVICE_GROUP_REF: Final = "objectGroup:portGroup"
_PREFIX_RULE_TYPE: Final = "prefix"


class _GroupFamily(NamedTuple):
    ref: str
    noun: str
    key: Callable[[SideKeys], str]
    named: Callable[[GroupRef], str | None]
    row: Callable[[Desired, str], dict[str, Json]]
    groups: Callable[[Desired], Mapping[str, dict[str, Json]]]


_FAMILIES: Final[tuple[_GroupFamily, ...]] = (
    _GroupFamily(
        ADDRESS_GROUP_REF,
        "address group",
        lambda keys: keys.address_group,
        lambda end: end.address_group,
        Desired.address_group,
        lambda ctx: ctx.address_groups,
    ),
    _GroupFamily(
        SERVICE_GROUP_REF,
        "service group",
        lambda keys: keys.service_group,
        lambda end: end.service_group,
        Desired.service_group,
        lambda ctx: ctx.service_groups,
    ),
)

GROUP_REFS: Final = frozenset(family.ref for family in _FAMILIES)
"""The ref names of the groups a rule names."""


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


def write_side(
    match: dict[str, Json],
    side: Side,
    end: Endpoint | None,
    ctx: Desired,
    *,
    null_unset_group: bool,
) -> None:
    """Sets *match*'s keys of *side* to *end*; None is any address.

    A group key already null is kept. With *null_unset_group*, a side naming one
    group states the other as null.
    """
    keys = SIDE_KEYS[side]
    for key in (family.key(keys) for family in _FAMILIES):
        if match.get(key) is not None:
            del match[key]
    if isinstance(end, IPv4Network):
        match |= {
            keys.ip: str(end.network_address),
            keys.mask: str(end.netmask),
            keys.rule_type: _PREFIX_RULE_TYPE,
        }
        return
    match |= {keys.ip: "any", keys.mask: ANY_HOST}
    if end is None:
        return
    for family in _FAMILIES:
        name = family.named(end)
        if name is not None:
            group = family.row(ctx, name)
            match[family.key(keys)] = required(
                group, "logicalId", f"{family.noun} {name}"
            )
        elif null_unset_group:
            match[family.key(keys)] = None


def write_traffic(
    label: str,
    match: dict[str, Json],
    wanted: RuleMatch,
    ctx: Desired,
    *,
    null_unset_group: bool,
) -> None:
    """Sets *match*'s sides, protocol and ports to *wanted*'s; a side read so stays."""
    for side, end in wanted.sides.items():
        if read_endpoint(label, match, ctx.names, side) != end:
            write_side(match, side, end, ctx, null_unset_group=null_unset_group)
    protocol = wanted.protocol
    match[PROTOCOL_KEY] = ANY_NUMBER if protocol is None else PROTOCOL_NUMBERS[protocol]
    for side, ports in wanted.side_ports.items():
        keys = SIDE_KEYS[side]
        low, high = (ANY_NUMBER, ANY_NUMBER) if ports is None else number_bounds(ports)
        match |= {keys.port_low: low, keys.port_high: high}


def _used_groups(node: Json, keys: frozenset[str]) -> Iterator[str]:
    if is_dict(node):
        for key, value in node.items():
            if key in keys and value is not None:
                yield str(value)
            else:
                yield from _used_groups(value, keys)
    elif isinstance(node, list):
        for item in node:
            yield from _used_groups(item, keys)


def _family_refs(module: dict[str, Json], family: _GroupFamily, ctx: Desired) -> None:
    keys = frozenset(family.key(side) for side in SIDE_KEYS.values())
    used = dict.fromkeys(_used_groups(module.get("data"), keys))
    known = family.groups(ctx)
    groups = {logical_id: group_at(known, logical_id) for logical_id in used}
    unknown = [logical_id for logical_id, group in groups.items() if group is None]
    if unknown:
        raise PutError(f"no {family.noun} has logicalId {unknown[0]!r}")
    kept = [
        row
        for row in module_refs(module, family.ref)
        if str(row.get("logicalId")) in used
    ]
    held = {str(row.get("logicalId")) for row in kept}
    new = [
        ref_row(group, family.ref, None, module)
        for logical_id, group in groups.items()
        if logical_id not in held and group is not None
    ]
    put_refs(module, family.ref, [*kept, *new])


def group_refs(module: dict[str, Json], ctx: Desired) -> None:
    """Sets *module*'s group ref rows to one per address and service group it uses."""
    for family in _FAMILIES:
        _family_refs(module, family, ctx)
