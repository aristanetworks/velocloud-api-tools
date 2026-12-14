"""Small reads over module JSON that bindings share."""

import json
from collections.abc import Callable, Iterable, Mapping
from ipaddress import IPv4Interface, IPv4Network
from typing import Final, cast

from pyvelo.config.bindings.base import Names, Read, Unrepresentable
from pyvelo.config.model.profile import Destination, GroupRef
from pyvelo.config.snapshot import EdgeWire, ProfileWire
from pyvelo.core.json import ABSENT, Json, is_dict, is_list, same_json

ANY_MASKS: Final = ("any", "255.255.255.255")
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
DESTINATION_KEYS: Final = frozenset({"dip", "dsm", "ssm", "dAddressGroup"})
RULE_KEYS: Final = frozenset({"name", "match", "action", "ruleLogicalId"})


def as_object(value: Json) -> dict[str, Json]:
    """*value* if it is a JSON object, else an empty one."""
    return value if is_dict(value) else {}


def module_data(wire: ProfileWire | EdgeWire, name: str) -> dict[str, Json]:
    """The data of module *name*; empty when the module is missing."""
    module = wire.modules.get(name)
    data = module.get("data") if module is not None else None
    return data if is_dict(data) else {}


def refs(wire: ProfileWire | EdgeWire, module: str, ref: str) -> list[dict[str, Json]]:
    """The rows of *ref* in module *module*, whether stored as one row or a list."""
    found = wire.modules.get(module, {}).get("refs")
    value = found.get(ref) if is_dict(found) else None
    rows = value if is_list(value) else [value]
    return [row for row in rows if is_dict(row)]


def segment_name(segment: dict[str, Json]) -> str:
    """The name of the segment a module's segment entry embeds."""
    embedded = segment.get("segment")
    name = embedded.get("name") if is_dict(embedded) else None
    if not isinstance(name, str):
        raise TypeError(f"a segment entry without a segment name: {segment!r}")
    return name


def segment_refs(
    wire: ProfileWire | EdgeWire, ref: str, segment: str
) -> list[dict[str, Json]]:
    """The rows of device settings ref *ref* that belong to segment *segment*."""
    owners = {
        owner
        for row in refs(wire, "deviceSettings", "deviceSettings:segment")
        if row.get("name") == segment and isinstance(owner := row.get("logicalId"), str)
    }
    return [
        row
        for row in refs(wire, "deviceSettings", ref)
        if row.get("segmentLogicalId") in owners
    ]


def segment_ids(wire: ProfileWire | EdgeWire) -> dict[int, str]:
    """Segment names by segment ID, from the device settings' segment entries."""
    entries = module_data(wire, "deviceSettings").get("segments")
    found: dict[int, str] = {}
    for entry in entries if is_list(entries) else []:
        embedded = entry.get("segment") if is_dict(entry) else None
        segment_id = embedded.get("segmentId") if is_dict(embedded) else None
        if is_dict(entry) and isinstance(segment_id, int):
            found[segment_id] = segment_name(entry)
    return found


def typed[T](row: Mapping[str, Json], _: type[T]) -> T:
    """*row* as the TypedDict of the slice a binding reads."""
    return cast("T", row)


def _shown(value: object) -> str:
    return "absent" if value is ABSENT else json.dumps(value, sort_keys=True)


def expect(
    item_label: str,
    row: Mapping[str, object],
    typical: Mapping[str, Json],
    if_present: Mapping[str, Json] | None = None,
) -> Unrepresentable | None:
    """Why *row* is unrepresentable: its first key that differs from *typical*.

    Keys of *if_present* may also be absent.
    """
    optional = if_present or {}
    for key, made in {**typical, **optional}.items():
        value = row.get(key, ABSENT)
        if value is ABSENT and key in optional:
            continue
        if not same_json(value, made):
            return Unrepresentable(
                f"{item_label}: {key} is {_shown(value)}, not {_shown(made)}"
            )
    return None


def lacks(
    item_label: str, row: Mapping[str, Json], keys: frozenset[str]
) -> Unrepresentable | None:
    """Why *row* is unrepresentable: the *keys* it lacks."""
    missing = sorted(keys - row.keys())
    return (
        Unrepresentable(f"{item_label}: lacks {', '.join(missing)}")
        if missing
        else None
    )


def cidr(ip: str, prefix: int | str) -> IPv4Interface:
    """An address with its prefix length, or with a dotted mask."""
    return IPv4Interface(f"{ip}/{prefix}")


def _any_mask(
    label: str, match: Mapping[str, Json], key: str
) -> Unrepresentable | None:
    mask = match.get(key)
    if mask in ANY_MASKS:
        return None
    return Unrepresentable(f'{label} match: {key} is {_shown(mask)}, not "any"')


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
            or GroupRef(address_group=name)
        )
    if ip == "any":
        return _any_mask(label, match, "dsm")
    try:
        return IPv4Network(f"{ip}/{mask}")
    except ValueError:
        return Unrepresentable(f"{label}: destination {ip}/{mask} is no prefix")


def read_each[T](
    rows: list[Json], read: Callable[[Json], Read[T]]
) -> Read[tuple[T, ...]]:
    """*read* of each row in order, or why the first unreadable row cannot be read."""
    found: list[T] = []
    for row in rows:
        item = read(row)
        if isinstance(item, Unrepresentable):
            return item
        found.append(item)
    return tuple(found)


def unknown_key(
    item_label: str, row: Mapping[str, Json], *known: Iterable[str]
) -> Unrepresentable | None:
    """Why *row* is unrepresentable: its first key in none of *known*."""
    allowed = {key for keys in known for key in keys}
    extra = sorted(row.keys() - allowed)
    return Unrepresentable(f"{item_label}: has key {extra[0]}") if extra else None
