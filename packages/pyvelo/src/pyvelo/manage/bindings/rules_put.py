"""Writes shared by the firewall and business policy rules."""

from collections.abc import Collection, Iterator, Mapping
from ipaddress import IPv4Network
from typing import Final

from pyvelo.core.json import Json, copy_json, is_dict
from pyvelo.manage.bindings.desired import Desired, PutError, named_or_refused
from pyvelo.manage.bindings.helpers import module_refs
from pyvelo.manage.bindings.put_helpers import put_refs, ref_row, required
from pyvelo.manage.bindings.rules_get import (
    ANY_HOST,
    GROUP_KINDS,
    PROTOCOL_KEY,
    SIDE_KEYS,
    GroupKind,
    Ipv6Keys,
    read_endpoint,
)
from pyvelo.manage.model import kind_noun
from pyvelo.manage.model.common import ANY_NUMBER, number_bounds
from pyvelo.manage.model.rule_match import (
    PROTOCOL_NUMBERS,
    Endpoint,
    RuleMatch,
    Side,
)

_PREFIX_RULE_TYPE: Final = "prefix"


def rule_name(row: Mapping[str, Json]) -> str | None:
    """The rule row's name, the key its put matches rows by."""
    name = row.get("name")
    return name if isinstance(name, str) else None


def write_side(
    match: dict[str, Json],
    side: Side,
    end: Endpoint | None,
    ctx: Desired,
    *,
    null_unset_group: bool,
) -> None:
    """Sets *match*'s keys of *side* to *end*, with rule type prefix; None is any.

    A group key already null is kept. With *null_unset_group*, a side naming one
    group states the other as null.
    """
    keys = SIDE_KEYS[side]
    for key in (group.key(keys) for group in GROUP_KINDS):
        if match.get(key) is not None:
            del match[key]
    match[keys.rule_type] = _PREFIX_RULE_TYPE
    if isinstance(end, IPv4Network):
        match |= {keys.ip: str(end.network_address), keys.mask: str(end.netmask)}
        return
    match |= {keys.ip: "any", keys.mask: ANY_HOST}
    if end is None:
        return
    for group in GROUP_KINDS:
        name = group.named(end)
        if name is not None:
            noun = kind_noun(group.kind)
            row = named_or_refused(noun, group.desired(ctx), name)
            match[group.key(keys)] = required(row, "logicalId", f"{noun} {name}")
        elif null_unset_group:
            match[group.key(keys)] = None


def write_ip_version(
    match: dict[str, Json], action: dict[str, Json], keys: Ipv6Keys, *, ipv4: bool
) -> None:
    """Sets the rule's IP version: IPv4 drops *keys*, both versions sets them.

    A rule already for both versions keeps its key set, as the UI keeps it.
    """
    was_ipv4 = match.get("ipVersion") == "IPv4"
    for found, wanted in ((match, keys.match), (action, keys.action)):
        for key, value in wanted.items():
            if ipv4:
                found.pop(key, None)
            elif was_ipv4 or key in found:
                found[key] = copy_json(value)
    match["ipVersion"] = "IPv4" if ipv4 else "IPv4v6"


def write_traffic(
    label: str,
    match: dict[str, Json],
    wanted: RuleMatch,
    ctx: Desired,
    *,
    null_unset_group: bool,
) -> None:
    """Sets *match*'s sides, protocol and ports to *wanted*'s.

    A side that already reads as wanted is left as stored.
    """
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


def _used(module: dict[str, Json], family: GroupKind) -> dict[str, None]:
    """The logical ID of each group of *family* that *module*'s data names."""
    keys = frozenset(family.key(side) for side in SIDE_KEYS.values())
    return dict.fromkeys(_used_groups(module.get("data"), keys))


def _used_refs(
    module: dict[str, Json], family: GroupKind, used: Collection[str]
) -> list[dict[str, Json]]:
    return [
        row
        for row in module_refs(module, family.ref)
        if str(row.get("logicalId")) in used
    ]


def drop_unused_group_refs(module: dict[str, Json]) -> None:
    """Takes out *module*'s ref rows of groups that its rules do not name."""
    for family in GROUP_KINDS:
        put_refs(module, family.ref, _used_refs(module, family, _used(module, family)))


def _family_refs(module: dict[str, Json], family: GroupKind, ctx: Desired) -> None:
    used = _used(module, family)
    by_id = {str(row.get("logicalId")): row for row in family.desired(ctx).values()}
    unknown = [logical_id for logical_id in used if logical_id not in by_id]
    if unknown:
        raise PutError(f"no {kind_noun(family.kind)} has logicalId {unknown[0]!r}")
    kept = _used_refs(module, family, used)
    held = {str(row.get("logicalId")) for row in kept}
    new = [
        ref_row(by_id[logical_id], family.ref, None, module)
        for logical_id in used
        if logical_id not in held
    ]
    put_refs(module, family.ref, [*kept, *new])


def group_refs(module: dict[str, Json], ctx: Desired) -> None:
    """Sets *module*'s group ref rows to one per address and service group it uses."""
    for family in GROUP_KINDS:
        _family_refs(module, family, ctx)
