"""Small writes over module JSON that puts share.

Slice: the rows or keys a binding reads; a put writes only these.
Stamp: a new item made from a captured new-item template.
Patch: a changed row written on a copy, setting only the keys the binding maps.
Keep: an item whose reading already equals the desired value stays the same object.
"""

import dataclasses
from collections.abc import Callable, Iterator, Mapping, Sequence

from pyvelo.core.json import Json, copy_json, is_dict
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.desired import PutError
from pyvelo.manage.bindings.helpers import (
    SEGMENT_REF,
    as_list,
    as_object,
    module_refs,
    named_row,
    segment_id_in,
    segment_ids,
    segment_name,
)
from pyvelo.manage.bindings.resources_get import edge_family
from pyvelo.manage.identity import ConfiguredWire
from pyvelo.manage.snapshot import MODULE_NAMES, EdgeWire, Module
from pyvelo.wire import TemplateName, template


def segment_row(module: dict[str, Json], segment: str) -> dict[str, Json]:
    """The module's segment ref row named *segment*."""
    row = named_row(module_refs(module, SEGMENT_REF), segment)
    if row is None:
        raise PutError(f"no segment ref row for {segment!r}")
    return row


def lan_block(module: dict[str, Json]) -> dict[str, Json]:
    """The `lan` block of a device settings module's data."""
    lan = as_object(module.get("data")).get("lan")
    if not is_dict(lan):
        raise PutError("device settings have no lan block")
    return lan


def fill_absent(row: dict[str, Json], template: Mapping[str, Json]) -> None:
    """Add to *row*, in place and at any depth, each key of *template* it lacks.

    Unlike `laid_over`, *row* keeps its key order, the added keys coming last.
    """
    for key, value in template.items():
        if key not in row:
            row[key] = copy_json(value)
        elif is_dict(inner := row[key]) and is_dict(value):
            fill_absent(inner, value)


def replace_row(row: dict[str, Json], new: Mapping[str, Json]) -> None:
    """Make *row* hold exactly *new* in place, so lists holding it see the change."""
    row.clear()
    row.update(new)


def with_module[W: ConfiguredWire](
    wire: W, name: Module, change: Callable[[dict[str, Json]], None]
) -> W:
    """A new wire whose module *name* is a copy that *change* edits; others shared."""
    if name not in wire.modules:
        raise PutError(f"module {MODULE_NAMES[name]} is not read")
    module = copy_json(wire.modules[name])
    change(module)
    return dataclasses.replace(wire, modules={**wire.modules, name: module})


def segment_entry(
    data: dict[str, Json], segment: str, module: Module
) -> dict[str, Json]:
    """The entry for *segment* in module *module*'s data."""
    for entry in as_list(data.get("segments")):
        if is_dict(entry) and segment_name(entry) == segment:
            return entry
    raise PutError(f"module {MODULE_NAMES[module]} has no segment {segment!r}")


def segment_id(wire: ConfiguredWire, segment: str) -> int:
    """The ID of segment *segment*, from the device settings' segment entries."""
    found = segment_id_in(segment_ids(wire), segment)
    if found is None:
        raise PutError(f"no segment named {segment!r}")
    return found


def put_keyed[K, V](  # noqa: PLR0913, PLR0917 (the slice key and three row writes)
    rows: list[dict[str, Json]],
    desired: Mapping[K, V] | Sequence[tuple[K, V]],
    key: Callable[[dict[str, Json]], K | None],
    same: Callable[[dict[str, Json], V], bool],
    patch: Callable[[dict[str, Json], V], None],
    stamp: Callable[[K, V], dict[str, Json]],
    *,
    ordered: bool,
) -> list[dict[str, Json]]:
    """*rows* with the slice keyed by *key* made *desired*; rows keyed None kept."""
    wanted = dict(desired.items() if isinstance(desired, Mapping) else desired)
    written: dict[K, dict[str, Json]] = {}
    for row in rows:
        found = key(row)
        if found is None or found not in wanted or found in written:
            continue
        value = wanted[found]
        if same(row, value):
            written[found] = row
        else:
            written[found] = copy_json(row)
            patch(written[found], value)
    new = [k for k in wanted if k not in written]
    written |= {k: stamp(k, wanted[k]) for k in new}
    result: list[dict[str, Json]] = []
    slots = iter(wanted)
    for row in rows:
        found = key(row)
        if found is None:
            result.append(row)
        elif ordered:
            if (slot := next(slots, None)) is not None:
                result.append(written[slot])
        elif found in written and found not in new:
            result.append(written.pop(found))
    result.extend(written[k] for k in (slots if ordered else new))
    return result


def required(row: Mapping[str, Json], key: str, what: str) -> Json:
    """The value at *key* in *row*, or a PutError naming *what* lacks it."""
    if key not in row:
        raise PutError(f"{what} has no {key}")
    return row[key]


def ref_row(
    target: Mapping[str, Json],
    ref: str,
    segment: Mapping[str, Json] | None,
    module: Mapping[str, Json],
) -> dict[str, Json]:
    """A new *ref* row in *module* copying object row *target*, in *segment* if any."""
    held = "the module"
    row = "the object row"
    seg = "the segment ref row"
    return {
        "configurationId": required(module, "configurationId", held),
        "moduleId": required(module, "id", held),
        "ref": ref,
        "enterpriseObjectId": required(target, "id", row),
        "logicalId": required(target, "logicalId", row),
        "name": required(target, "name", row),
        "object": required(target, "object", row),
        "type": required(target, "type", row),
        "data": copy_json(required(target, "data", row)),
        "segmentLogicalId": (
            None if segment is None else required(segment, "logicalId", seg)
        ),
        "segmentObjectId": (
            None if segment is None else required(segment, "enterpriseObjectId", seg)
        ),
    }


def put_refs(
    module: dict[str, Json], ref: str, rows: Sequence[dict[str, Json]]
) -> None:
    """Sets *ref* in *module*: one row as an object, several as a list, none removed."""
    found = module.get("refs")
    refs: dict[str, Json] = dict(found) if is_dict(found) else {}
    match rows:
        case []:
            refs.pop(ref, None)
        case [row]:
            refs[ref] = row
        case _:
            refs[ref] = list(rows)
    if refs.get(ref) == (found.get(ref) if is_dict(found) else None) and (
        (ref in refs) == (is_dict(found) and ref in found)
    ):
        return
    module["refs"] = refs or None


def stamped(name: TemplateName, **values: Json) -> dict[str, Json]:
    """Template *name* with top-level keys set from *values*."""
    found = template(name)
    if not is_dict(found):
        raise TypeError(f"template {name} is not a JSON object")
    return found | values


def rebuilt(template: Json, existing: Json) -> Json:
    """*template*'s key set, each value from *existing* where it has the key."""
    if is_dict(template) and is_dict(existing):
        return {
            key: rebuilt(value, existing[key]) if key in existing else copy_json(value)
            for key, value in template.items()
        }
    return copy_json(existing)


def lacked(template: Json, existing: Json) -> Iterator[tuple[str, ...]]:
    """The path of each key that `rebuilt` adds to *existing*."""
    if is_dict(template) and is_dict(existing):
        for key, value in template.items():
            if key not in existing:
                yield (key,)
            else:
                yield from ((key, *path) for path in lacked(value, existing[key]))


def laid_over(top: dict[str, Json], base: dict[str, Json]) -> dict[str, Json]:
    """*top* over *base*: objects merged key by key, any other value from *top*."""
    merged = {key: copy_json(value) for key, value in base.items()}
    for key, value in top.items():
        below = merged.get(key)
        merged[key] = (
            laid_over(value, below)
            if is_dict(value) and is_dict(below)
            else copy_json(value)
        )
    return merged


def edge_family_of(wire: EdgeWire) -> str:
    """The edge's device family, or PutError when its model names none."""
    family = edge_family(wire)
    if isinstance(family, Unrepresentable):
        raise PutError(family.reason)
    return family
