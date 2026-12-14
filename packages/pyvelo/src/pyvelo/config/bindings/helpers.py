"""Small reads over module JSON that bindings share."""

import json
from collections.abc import Mapping
from ipaddress import IPv4Interface
from typing import cast

from pyvelo.config.bindings.base import Unrepresentable
from pyvelo.config.snapshot import EdgeWire, ProfileWire
from pyvelo.core.json import ABSENT, Json, is_dict, is_list, same_json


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
