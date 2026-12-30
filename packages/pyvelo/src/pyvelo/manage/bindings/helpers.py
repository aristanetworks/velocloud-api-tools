"""Small reads over module JSON that bindings share."""

import functools
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Final, NamedTuple, cast

from pydantic import TypeAdapter, ValidationError

from pyvelo.core.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    dig,
    is_dict,
    is_list,
    same_json,
)
from pyvelo.core.masking import is_secret, masked
from pyvelo.manage.bindings.base import Read, Unrepresentable
from pyvelo.manage.flatten import FieldPath, render_path, render_value
from pyvelo.manage.identity import ConfiguredWire
from pyvelo.manage.load import validation_problems
from pyvelo.manage.model import kind_noun
from pyvelo.manage.ownership import ObjectGroupKind
from pyvelo.manage.snapshot import MODULE_NAMES, EdgeWire, Module
from pyvelo.wire.fills import EdgeModule
from pyvelo.wire.row_tables import Key, Modeled, Unchecked, meanings

UNSUPPORTED: Final = "edge overrides are not supported yet"
NOT_YET: Final = "is not supported yet"
SEGMENT_REF: Final = "deviceSettings:segment"
IPV4_BITS: Final = 32
_ALL_ONES: Final = (1 << IPV4_BITS) - 1


def as_object(value: Json) -> dict[str, Json]:
    """*value* if it is a JSON object, else an empty one."""
    return value if is_dict(value) else {}


def is_enabled(block: Mapping[str, Json]) -> bool:
    """Whether *block*, settings with a switch of their own, is on."""
    return block.get("enabled") is True


def as_list(value: Json) -> list[Json]:
    """*value* if it is a JSON array, else an empty one."""
    if is_list(value):
        return value
    return []


def rows_at(value: Json, *path: str) -> list[dict[str, Json]]:
    """The object rows of the array at *path* in *value*; none if the path is absent."""
    return [row for row in as_list(dig(value, *path)) if is_dict(row)]


def _is_named(row: Json, name: str) -> bool:
    return is_dict(row) and row.get("name") == name


def named_row(rows: Iterable[Json], name: str) -> dict[str, Json] | None:
    """The first object row in *rows* whose `name` is *name*, if any."""
    return next((row for row in rows if is_dict(row) and _is_named(row, name)), None)


def without_named(rows: Iterable[Json], name: str) -> list[Json]:
    """*rows* without the object rows whose `name` is *name*."""
    return [row for row in rows if not _is_named(row, name)]


def with_named(rows: Iterable[Json], name: str, new: dict[str, Json]) -> list[Json]:
    """*rows* with each object row named *name* replaced by *new*, or *new* added."""
    found = list(rows)
    if not any(_is_named(row, name) for row in found):
        return [*found, new]
    return [new if _is_named(row, name) else row for row in found]


def module_data(wire: ConfiguredWire, name: Module) -> dict[str, Json]:
    """The data of module *name*, which the snapshot keeps only as an object."""
    data = wire.modules[name].get("data")
    if not is_dict(data):
        raise TypeError(f"module {MODULE_NAMES[name]} holds no data object")
    return data


def stored_models(wire: ConfiguredWire) -> dict[str, Json]:
    """The port settings of each device family in *wire*'s device settings."""
    return as_object(module_data(wire, "deviceSettings").get("models"))


def edge_profile_data(wire: EdgeWire, module: EdgeModule) -> dict[str, Json]:
    """The data of *module* in *wire*'s profile; empty when it has no profile."""
    return {} if wire.profile is None else module_data(wire.profile, module)


def module_refs(module: Mapping[str, Json], ref: str) -> list[dict[str, Json]]:
    """The rows of *ref* in *module*, whether stored as one row or a list."""
    found = module.get("refs")
    value = found.get(ref) if is_dict(found) else None
    rows = value if is_list(value) else [value]
    return [row for row in rows if is_dict(row)]


def refs(wire: ConfiguredWire, module: Module, ref: str) -> list[dict[str, Json]]:
    """The rows of *ref* in module *module*, whether stored as one row or a list."""
    return module_refs(wire.modules.get(module, {}), ref)


def embedded_segment_name(segment: Mapping[str, Json]) -> str | None:
    """The name of the segment *segment* embeds; None when it embeds none."""
    embedded = segment.get("segment")
    name = embedded.get("name") if is_dict(embedded) else None
    return name if isinstance(name, str) else None


def segment_name(segment: dict[str, Json]) -> str:
    """The name of the segment a module's segment entry embeds."""
    name = embedded_segment_name(segment)
    if name is None:
        raise TypeError(
            "a segment entry without a segment name, with the keys"
            f" {', '.join(sorted(segment))}"
        )
    return name


def per_segment[T](
    wire: ConfiguredWire,
    module: Module,
    read: Callable[[str, dict[str, Json]], Read[T] | None],
) -> Read[dict[str, Read[T]]]:
    """*read* of each segment of *module* by name; None leaves out, a repeat holds."""
    entries = module_data(wire, module).get("segments")
    seen: set[str] = set()
    found: dict[str, Read[T]] = {}
    for entry in as_list(entries):
        if not is_dict(entry):
            continue
        name = embedded_segment_name(entry)
        if name is None:
            return Unrepresentable(
                f"{MODULE_NAMES[module]}: a segment entry has no segment name"
            )
        if name in seen:
            found[name] = Unrepresentable(
                f"segment {name!r}: listed twice in {MODULE_NAMES[module]}"
            )
            continue
        seen.add(name)
        if (result := read(name, entry)) is not None:
            found[name] = result
    return found


def segments_where(
    wire: ConfiguredWire,
    module: Module,
    test: Callable[[dict[str, Json]], bool],
) -> Read[frozenset[str]]:
    """The segments of *module* whose entry passes *test*, or why one cannot be read."""
    found = per_segment(wire, module, lambda _, entry: test(entry))
    if isinstance(found, Unrepresentable):
        return found
    if problem := next(
        (v for v in found.values() if isinstance(v, Unrepresentable)), None
    ):
        return problem
    return frozenset(name for name, passes in found.items() if passes is True)


def module_segment_refs(
    module: Mapping[str, Json], ref: str, segment: str
) -> list[dict[str, Json]]:
    """The rows of *ref* in device settings *module* that belong to *segment*."""
    owners = {
        owner
        for row in module_refs(module, SEGMENT_REF)
        if row.get("name") == segment and isinstance(owner := row.get("logicalId"), str)
    }
    return [
        row for row in module_refs(module, ref) if row.get("segmentLogicalId") in owners
    ]


def segment_refs(wire: ConfiguredWire, ref: str, segment: str) -> list[dict[str, Json]]:
    """The rows of device settings ref *ref* that belong to segment *segment*."""
    return module_segment_refs(wire.modules.get("deviceSettings", {}), ref, segment)


def segment_ids(wire: ConfiguredWire) -> dict[int, str]:
    """Segment names by segment ID, from the device settings' segment entries."""
    entries = module_data(wire, "deviceSettings").get("segments")
    found: dict[int, str] = {}
    for entry in as_list(entries):
        embedded = entry.get("segment") if is_dict(entry) else None
        segment_id = embedded.get("segmentId") if is_dict(embedded) else None
        if is_dict(entry) and isinstance(segment_id, int):
            found[segment_id] = segment_name(entry)
    return found


def segment_id_in(segments: Mapping[int, str], segment: str) -> int | None:
    """The ID *segments* gives segment *segment*, if it names one."""
    return next((found for found, name in segments.items() if name == segment), None)


@functools.cache
def _adapter(kind: type) -> TypeAdapter[object]:
    return TypeAdapter[object](kind)


def typed[T](label: str, row: Mapping[str, Json], kind: type[T]) -> Read[T]:
    """*row* as TypedDict *kind* if every declared key has its type, else why not."""
    try:
        _adapter(kind).validate_python(row, strict=True)
    except ValidationError as error:
        return Unrepresentable(f"{label}: {refusal(error)}")
    return cast("T", row)


def _shown(path: FieldPath, value: Value) -> str:
    """*value*, stored at *path*, as text that has none of its secrets."""
    return render_value(value if isinstance(value, Absent) else masked(value, at=path))


def _other_than(path: FieldPath, found: Value, wanted: Value) -> str:
    """That *path* holds *found* and not *wanted*, without the secrets in them."""
    shown, other = _shown(path, found), _shown(path, wanted)
    if is_secret(path) or shown == other:
        return f"{render_path(path)} differs (secret)"
    return f"{render_path(path)} is {shown}, not {other}"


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
        value = cast("Value", row.get(key, ABSENT))
        if value is ABSENT and key in optional:
            continue
        if not same_json(value, made):
            return Unrepresentable(f"{item_label}: {_other_than((key,), value, made)}")
    return None


def unread_key(
    label: str, row: Mapping[str, Json], table: Sequence[Key]
) -> Unrepresentable | None:
    """Why *row*, a row's `meanings`, is unreadable: its first key of another value."""
    whole_row = dict(row)
    for key in table:
        if isinstance(key.reads, Modeled | Unchecked):
            continue
        *parents, last = key.path
        holder = as_object(dig(whole_row, *parents))
        if problem := expect(" ".join([label, *parents]), holder, {last: key.reads}):
            return problem
    return None


def cidr(ip: str, prefix: int | str) -> IPv4Interface:
    """An address with its prefix length, or with a dotted mask."""
    return IPv4Interface(f"{ip}/{prefix}")


def _mask_length(mask: str | int) -> Read[int]:
    text = str(mask)
    if text.isdecimal() and str(int(text)) == text and int(text) <= IPV4_BITS:
        return int(text)
    try:
        hosts = ~int(IPv4Address(text)) & _ALL_ONES
    except ValueError:
        return Unrepresentable(f"{text} is no IPv4 netmask or prefix length")
    if hosts & (hosts + 1):
        return Unrepresentable("a non-contiguous mask is not a supported form")
    return IPV4_BITS - hosts.bit_length()


def ipv4_prefix(at: str, ip: str, mask: str | int) -> Read[IPv4Network]:
    """*ip* under a prefix length or a contiguous dotted mask, host bits cleared."""
    try:
        address = IPv4Address(ip)
    except ValueError:
        return Unrepresentable(f"{at}: {ip} is no IPv4 address")
    length = _mask_length(mask)
    if isinstance(length, Unrepresentable):
        return Unrepresentable(f"{at}: {length.reason}")
    return IPv4Network((address, length), strict=False)


def ipv4_interface(
    label: str, ip: str | None, prefix: int | str | None
) -> Read[IPv4Interface]:
    """*ip* with *prefix*, or why the pair is no IPv4 address."""
    try:
        return cidr(str(ip), str(prefix))
    except ValueError:
        return Unrepresentable(f"{label}: {ip}/{prefix} is not an IPv4 address")


def overrides(label: str, value: Json) -> Unrepresentable | None:
    """Why an edge row is not the profile's: its override is not false."""
    if value is False:
        return None
    return Unrepresentable(
        f"{label}: override is {render_value(value)}; the edge overrides the profile"
    )


def refusal(error: ValidationError, annotation: object = object) -> str:
    """The user model's reasons for refusing a value, one per problem.

    *annotation* is the value's, for its unions; object where it is not known.
    """
    return "; ".join(
        str(problem) for problem in validation_problems(error, None, annotation)
    )


def built[M](label: str, make: Callable[[], M]) -> Read[M]:
    """What *make* builds, or why the user model refuses the values *label* names."""
    try:
        return make()
    except ValidationError as error:
        return Unrepresentable(f"{label}: {refusal(error)}")


def group_label(kind: ObjectGroupKind, row: Mapping[str, Json]) -> str:
    """Object group *row* named as text, such as address group 'dc'."""
    return f"{kind_noun(kind)} {row.get('name')!r}"


def group_rows(kind: ObjectGroupKind, row: Mapping[str, Json]) -> Read[list[Json]]:
    """The data rows object group *row* holds, or why its data is not a list."""
    data = row.get("data")
    if not is_list(data):
        return Unrepresentable(
            f"{group_label(kind, row)}: data is {data!r}, not a list of rows"
        )
    return data


def listed(label: str, key: str, value: Json) -> Read[list[Json]]:
    """*value* as a list, null as an empty one, or why it is neither."""
    if value is None:
        return []
    if is_list(value):
        return value
    return Unrepresentable(f"{label}: {key} is {_shown((key,), value)}, not a list")


def read_each[R, T](
    rows: Iterable[R], read: Callable[[R], Read[T]]
) -> Read[tuple[T, ...]]:
    """*read* of each row in order, or why the first unreadable row cannot be read."""
    found: list[T] = []
    for row in rows:
        item = read(row)
        if isinstance(item, Unrepresentable):
            return item
        found.append(item)
    return tuple(found)


def read_keyed[R, K, V](
    rows: Iterable[R],
    read: Callable[[R], Read[tuple[K, V]]],
    repeated: Callable[[K], str],
) -> Read[dict[K, V]]:
    """*read* of each row as key and value, or the first hold or repeated key."""
    found: dict[K, V] = {}
    for row in rows:
        item = read(row)
        if isinstance(item, Unrepresentable):
            return item
        key, value = item
        if key in found:
            return Unrepresentable(repeated(key))
        found[key] = value
    return found


def unknown_key(
    item_label: str, row: Mapping[str, Json], *known: Iterable[str]
) -> Unrepresentable | None:
    """Why *row* is unrepresentable: its first key in none of *known*."""
    allowed = {key for keys in known for key in keys}
    extra = sorted(row.keys() - allowed)
    return Unrepresentable(f"{item_label}: has key {extra[0]}") if extra else None


class Difference(NamedTuple):
    """Where two JSON values first differ, and the value each holds there."""

    path: FieldPath
    found: Value
    wanted: Value


def _is_nothing(value: Value) -> bool:
    return value is None or value is ABSENT


def first_difference(
    found: Value,
    wanted: Value,
    *,
    ignored: Collection[str] = (),
    at: FieldPath = (),
) -> Difference | None:
    """Where *found* first differs from *wanted*; *ignored* top-level keys skipped.

    An object differs from an absent or null one by the first key it has.
    """
    if is_dict(found) and is_dict(wanted):
        for key in sorted(found.keys() | wanted.keys()):
            if not at and key in ignored:
                continue
            inner = found.get(key, ABSENT), wanted.get(key, ABSENT)
            if difference := first_difference(*inner, at=(*at, key)):
                return difference
        return None
    if same_json(found, wanted):
        return None
    inside = None
    if is_dict(found) and _is_nothing(wanted):
        inside = first_difference(found, {}, at=at)
    elif is_dict(wanted) and _is_nothing(found):
        inside = first_difference({}, wanted, at=at)
    return inside or Difference(at, found, wanted)


def override_change(
    label: str,
    found: Mapping[str, Json],
    wanted: Mapping[str, Json],
    table: Sequence[Key],
    *,
    ignored: Collection[str] = (),
) -> Unrepresentable | None:
    """Why stored *found* means another row than *wanted*: its first difference."""
    difference = first_difference(
        meanings(found, table), meanings(wanted, table), ignored=ignored
    )
    if difference is None:
        return None
    return Unrepresentable(
        f"{label}: {_other_than(*difference)}; an override that changes it {NOT_YET}"
    )


def device_segments(wire: ConfiguredWire) -> dict[str, dict[str, Json]]:
    """Each segment's device settings, by name; none when they cannot be told apart."""
    found = per_segment(wire, "deviceSettings", lambda _, entry: entry)
    if isinstance(found, Unrepresentable):
        return {}
    return {name: entry for name, entry in found.items() if is_dict(entry)}
