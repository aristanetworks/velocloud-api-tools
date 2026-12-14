"""Reads shared by the firewall and business policy rules."""

from collections.abc import Callable, Mapping
from ipaddress import IPv4Network
from typing import Final

from pyvelo.config.bindings.base import Names, Read, Unrepresentable
from pyvelo.config.bindings.helpers import built, expect, read_each
from pyvelo.config.flatten import render_value
from pyvelo.config.model.profile import Destination, GroupRef
from pyvelo.core.json import Json, is_dict

ANY_HOST: Final = "255.255.255.255"
ANY_MASKS: Final = ("any", ANY_HOST)
TYPICAL_MATCH: Final[dict[str, Json]] = {
    "classid": -1,
    "dipV6": "any",
    "dport_high": -1,
    "dport_low": -1,
    "dscp": -1,
    "dvlan": -1,
    "hostname": "",
    "ipVersion": "IPv4v6",
    "os_version": -1,
    "proto": -1,
    "sip": "any",
    "sipV6": "any",
    "sport_high": -1,
    "sport_low": -1,
    "svlan": -1,
}
TYPICAL_MATCH_IF_PRESENT: Final[dict[str, Json]] = {
    "dInterface": "",
    "d_rule_type": "prefix",
    "sInterface": "",
    "s_rule_type": "prefix",
}
V6_KEYS: Final = frozenset({"sipV6", "dipV6"})
DESTINATION_KEYS: Final = frozenset({"dip", "dsm", "ssm", "dAddressGroup"})
RULE_KEYS: Final = frozenset({"name", "match", "action", "ruleLogicalId"})


def _any_mask(
    label: str, match: Mapping[str, Json], key: str
) -> Unrepresentable | None:
    mask = match.get(key)
    if mask in ANY_MASKS:
        return None
    return Unrepresentable(f'{label} match: {key} is {render_value(mask)}, not "any"')


def rule_destination(
    label: str, match: Mapping[str, Json], names: Names
) -> Read[Destination | None]:
    """A rule's destination: an address group, a prefix or None; its source is any."""
    if problem := _any_mask(label, match, "ssm"):
        return problem
    ip, mask, group = match.get("dip"), match.get("dsm"), match.get("dAddressGroup")
    if group is not None:
        name = names.address_groups.get(str(group))
        if name is None:
            return Unrepresentable(f"{label}: no address group has logicalId {group!r}")
        return (
            expect(f"{label} match", match, {"dip": "any"})
            or _any_mask(label, match, "dsm")
            or built(label, lambda: GroupRef(address_group=name))
        )
    if ip == "any":
        return _any_mask(label, match, "dsm")
    try:
        return IPv4Network(f"{ip}/{mask}")
    except ValueError:
        return Unrepresentable(f"{label}: destination {ip}/{mask} is no prefix")


def read_rules[T](
    kind: str, rows: list[Json], read: Callable[[Json], Read[T]]
) -> Read[tuple[T, ...]]:
    """*read* of each rule in order, or why not; two rules of one name are held."""
    seen: set[str] = set()
    for row in rows:
        name = row.get("name") if is_dict(row) else None
        if isinstance(name, str):
            if name in seen:
                return Unrepresentable(f"{kind} rule {name!r}: named twice")
            seen.add(name)
    return read_each(rows, read)
