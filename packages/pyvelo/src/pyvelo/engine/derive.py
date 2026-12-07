import dataclasses
import functools
import uuid
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Self

from pyvelo.engine.annotations import RefRow
from pyvelo.engine.facts import Answer, Facts, answer_of
from pyvelo.engine.findings import Finding
from pyvelo.engine.json import ABSENT, Absent, Json, Value, copy_json, is_dict, is_list
from pyvelo.engine.names import NameLookup, is_name, resolve_text
from pyvelo.engine.pairing import key_fields
from pyvelo.engine.paths import Path
from pyvelo.engine.places import Place
from pyvelo.engine.records import Note
from pyvelo.engine.schema import (
    ENGINE_UNSENT_REF_ROWS,
    MODULE_ROOTS,
    Field,
    HubService,
    List,
    Map,
    Node,
    Object,
    SegmentIdentity,
    Tuple,
    Union,
    schema_of,
)
from pyvelo.engine.segment_ids import entry_segment, segment_value
from pyvelo.engine.text import KeyValue

SEGMENTS = "segments"
NO_SEGMENT: Final = -1

SERVICE_TYPES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "deviceSettings:dns:primaryProvider": "dns",
        "deviceSettings:dns:backupProvider": "dns",
        "deviceSettings:dns:privateProviders": "dns",
        "deviceSettings:authentication": "authentication",
        "deviceSettings:css:provider": "cloudSecurityService",
    }
)
UNSENT_REFS: Final = frozenset(
    row.name for row in ENGINE_UNSENT_REF_ROWS.values() if row.name is not None
)
_OBJECT_TYPES: Final[Mapping[str, str]] = MappingProxyType(
    {
        **SERVICE_TYPES,
        "deviceSettings:segment:netflowCollectors": "netflowCollector",
        "deviceSettings:segment:netflowFilters": "netflowFilter",
        "deviceSettings:interface:prefixTag": "prefixTag",
    }
)
_SERVICE_KINDS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "dns": "services.dns",
        "prefixTag": "services.prefixTag",
        "netflowCollector": "services.netflowCollector",
        "netflowFilter": "services.netflowFilter",
    }
)
ROW_ANNOTATIONS: Final = (RefRow,)


def row_type(field: Field) -> str | None:
    """The service type whose logical ID the field's ref row names."""
    row = field.annotation(RefRow)
    if row is None or row.name is None or row.value is not None:
        return None
    return _OBJECT_TYPES.get(row.name)


def row_kind(field: Field) -> str | None:
    """The enterprise service kind whose logical ID the field's ref row names."""
    return _SERVICE_KINDS.get(row_type(field) or "")


def named_ref_key(
    place: Place, key: KeyValue | None, names: NameLookup | None
) -> str | None:
    """Resolve a list selector by its declared service row and loaded names."""
    if names is None or not isinstance(key, str):
        return None
    chains = key_fields(place)
    if chains is None or len(chains) != 1:
        return None
    field = chains[0][-1]
    service = row_type(field)
    if service is None or not is_name(field, key):
        return None
    try:
        resolved = resolve_text(field, key, names, (service,))
    except LookupError:
        return None
    return resolved if isinstance(resolved, str) else None


@dataclass(frozen=True, slots=True, order=True)
class RowKey:
    ref: str
    logical_id: str
    segment_id: int


type KeyOf = Callable[[str, Json], RowKey | None]
type RowBuilder = Callable[[RowKey], Json]


@dataclass(frozen=True, slots=True)
class RowsPlanned:
    added: frozenset[RowKey]
    removed: frozenset[RowKey]
    findings: tuple[Note, ...]
    refused: tuple[Finding, ...] = ()
    kept: frozenset[RowKey] = frozenset()


@dataclass(frozen=True, slots=True)
class RowsSent:
    rows: dict[str, Json] = dataclasses.field(repr=False)
    dropped: tuple[tuple[RowKey, Json], ...] = dataclasses.field(repr=False)
    built: tuple[tuple[RowKey, Json], ...] = dataclasses.field(default=(), repr=False)


def _at_level(row: RefRow, layer: str | None) -> bool:
    return row.level is None or row.level == layer


def _scoped(row: RefRow) -> bool:
    return row.row_only or row.scope == "segment"


def _owned(field: Field) -> RefRow | None:
    row = field.annotation(RefRow)
    return row if row is not None and row.name is not None else None


def _declared(node: Node, seen: frozenset[type]) -> frozenset[RefRow]:
    match node:
        case Object(cls) as obj if cls not in seen:
            found: set[RefRow] = set()
            for field in obj.fields:
                row = _owned(field)
                if row is not None:
                    found.add(row)
                found |= _declared(field.node, seen | {cls})
            return frozenset(found)
        case List(item) | Map(_, item):
            return _declared(item, seen)
        case Tuple(items):
            return frozenset().union(*(_declared(i, seen) for i in items))
        case Union(variants):
            return frozenset().union(*(_declared(v, seen) for v in variants))
        case _:
            return frozenset()


@functools.cache
def _rows_below(node: Node) -> frozenset[RefRow]:
    return _declared(node, frozenset())


def client_refs(root: Object, layer: str | None = None) -> frozenset[str]:
    return frozenset(
        row.name
        for row in _rows_below(root)
        if row.name is not None
        and row.name not in UNSENT_REFS
        and _at_level(row, layer)
    )


@functools.cache
def declaration(name: str) -> RefRow:
    found = RefRow(name, row_only=True)
    for cls in MODULE_ROOTS.values():
        for row in _rows_below(schema_of(cls)):
            if row.name == name:
                if not row.match_item:
                    return row
                found = row
    return found


def _at(value: Value, dotted: str) -> Value:
    for step in dotted.split("."):
        if not is_dict(value):
            return ABSENT
        value = value.get(step, ABSENT)
    return value


def _step(node: Node, value: Value, step: str) -> tuple[Node, Value]:
    if not is_dict(value):
        return node, ABSENT
    objects = [node] if isinstance(node, Object) else []
    if isinstance(node, Union):
        objects = [v for v in node.variants if isinstance(v, Object)]
    for obj in objects:
        found = obj.by_wire_or_key.get(step) or next(
            (f for f in obj.fields if f.attr == step), None
        )
        if found is not None:
            return found.node, found.held_value(value)
    return node, value.get(step, ABSENT)


def _text(
    found: Value, *, names_segment: bool = False
) -> tuple[str, int | None] | None:
    if names_segment and not isinstance(found, Absent):
        number = segment_value(found)
        if isinstance(number, int):
            return str(number), number
    if isinstance(found, str) and found:
        return found.lower(), None
    if isinstance(found, int) and not isinstance(found, bool):
        return str(found), found
    return None


def _identity(row: RefRow, node: Node, held: Value) -> tuple[str, int | None] | None:
    holder: Value = ABSENT
    found = held
    if row.value is not None:
        for step in row.value.split("."):
            holder = found
            node, found = _step(node, found, step)
    if row.types is not None and (
        not is_dict(holder) or holder.get("type") not in row.types
    ):
        return None
    return _text(found, names_segment=_names_segment(row))


def _referent(row: RefRow) -> str:
    if row.identity is SegmentIdentity:
        return "segment"
    return "hub_service" if row.identity is HubService else "service"


def _names_segment(row: RefRow) -> bool:
    return row.row is not None and row.row.rpartition(".")[2] == "segmentId"


@dataclass(frozen=True, slots=True)
class _Site:
    row: RefRow
    name: str
    field: Field
    holder: dict[str, Json]
    held: Value
    segment: int | None
    stub: Field | None = None


def _stub_name(node: Object, value: dict[str, Json], row: RefRow) -> str:
    stub = node.by_wire_or_key.get("ref")
    held = None if stub is None else stub.held_value(value)
    return held if isinstance(held, str) and held else row.name or ""


def _below(node: Node, value: Value) -> list[tuple[Node, Value]]:
    match node:
        case List(item) if is_list(value):
            return [(item, entry) for entry in value]
        case Map(_, item) if is_dict(value):
            return [(item, entry) for entry in value.values()]
        case Tuple(items) if is_list(value):
            return list(zip(items, value, strict=False))
        case Union(variants):
            return [(variant, value) for variant in variants]
        case _:
            return []


def _fields(
    node: Object, value: dict[str, Json], segment: int | None, layer: str | None
) -> Iterator[tuple[_Site | None, Field, Value]]:
    for field in node.fields:
        held = field.held_value(value)
        row = _owned(field)
        site = None
        if row is not None and _at_level(row, layer):
            site = _Site(
                row,
                _stub_name(node, value, row),
                field,
                value,
                held,
                segment,
                node.by_wire_or_key.get("ref"),
            )
        yield site, field, held


def _walk(
    node: Node, value: Value, segment: int | None, layer: str | None
) -> Iterator[_Site]:
    if not _rows_below(node):
        return
    if not isinstance(node, Object) or not is_dict(value):
        for child, held in _below(node, value):
            yield from _walk(child, held, segment, layer)
        return
    for site, field, held in _fields(node, value, segment, layer):
        if site is not None:
            yield site
        if not isinstance(held, Absent):
            yield from _walk(field.node, held, segment, layer)


def _sites(root: Object, value: Value, layer: str | None) -> Iterator[_Site]:
    if not is_dict(value):
        return
    for site, field, held in _fields(root, value, None, layer):
        if site is not None:
            yield site
        if field.wire == SEGMENTS and isinstance(field.node, List) and is_list(held):
            for entry in held:
                number = entry_segment(entry)
                yield from _walk(field.node.item, entry, number, layer)
        elif not isinstance(held, Absent):
            yield from _walk(field.node, held, None, layer)


def _key(site: _Site) -> RowKey | None:
    found = _identity(site.row, site.field.node, site.held)
    if found is None:
        return None
    text, number = found
    if _scoped(site.row):
        if site.segment is None:
            return None
        return RowKey(site.name, text, site.segment)
    segment = number if number is not None and _names_segment(site.row) else None
    return RowKey(site.name, text, NO_SEGMENT if segment is None else segment)


SERVICE_REF_KIND = (
    "rows would be planned for a service the client then reads as another kind of "
    "object; name a service of the kind this place expects and leave the stub's "
    "ref out, so the engine writes it"
)


def _names_another_kind(site: _Site) -> bool:
    return site.row.name is not None and _OBJECT_TYPES.get(
        site.name
    ) != _OBJECT_TYPES.get(site.row.name)


def derive(root: Object, value: Json, layer: str | None = None) -> frozenset[RowKey]:
    return frozenset(
        key
        for site in _sites(root, value, layer)
        if site.row.name not in UNSENT_REFS
        and not _names_another_kind(site)
        and (key := _key(site)) is not None
    )


def _another_kind(
    root: Object, value: Json, layer: str | None
) -> frozenset[tuple[str, str, str]]:
    found = (
        (site, _identity(site.row, site.field.node, site.held))
        for site in _sites(root, value, layer)
        if site.row.name not in UNSENT_REFS and _names_another_kind(site)
    )
    return frozenset(
        (site.row.name or "", site.name, identity[0])
        for site, identity in found
        if identity is not None
    )


def key_of_facts(facts: Facts) -> KeyOf:
    def key_of(name: str, row: Json) -> RowKey | None:
        if not is_dict(row):
            return None
        held = declaration(name)
        found = _text(
            _at(row, held.row or "logicalId"), names_segment=_names_segment(held)
        )
        if found is None:
            return None
        text, number = found
        if not _scoped(held):
            if number is not None and _names_segment(held):
                return RowKey(name, text, number)
            return RowKey(name, text, NO_SEGMENT)
        object_id = row.get("segmentObjectId")
        segment = facts.segment_of_object(object_id)
        if segment is None and object_id is None:
            segment = facts.segment_of_logical(row.get("segmentLogicalId"))
        return None if segment is None else RowKey(name, text, segment)

    return key_of


def _rows(held: Json | None) -> list[Json]:
    if held is None:
        return []
    return list(held) if is_list(held) else [held]


type _RefId = str | int | None
type _RefIds = tuple[_RefId, _RefId]


@dataclass(frozen=True, slots=True)
class WriteRefIdentity:
    key: _RefId
    logical: _RefId = dataclasses.field(compare=False)

    def could_match(self, other: Self) -> bool:
        if self.key is None or other.key is None:
            return True
        if type(self.key) is type(other.key):
            return self.key == other.key
        # Only a logical identity known before the write can rule out an
        # otherwise unresolved cross-representation match.
        return (
            self.logical is None
            or other.logical is None
            or self.logical == other.logical
        )


type WriteRefKey = tuple[WriteRefIdentity, WriteRefIdentity]


def _ref_id(value: Value) -> _RefId:
    found = _text(value)
    if found is None:
        return None
    text, number = found
    return text if number is None else number


def _write_ref_ids(row: Json, declared: RefRow) -> tuple[_RefIds, _RefIds]:
    if not is_dict(row):
        return (None, None), (None, None)
    target = _ref_id(row.get("enterpriseObjectId"))
    logical = _ref_id(_at(row, declared.row or "logicalId"))
    if not _scoped(declared):
        return (target, logical), (None, None)
    return (target, logical), (
        _ref_id(row.get("segmentObjectId")),
        _ref_id(row.get("segmentLogicalId")),
    )


def _canonical_ref_ids(
    snapshots: list[list[_RefIds]],
) -> list[list[WriteRefIdentity]]:
    known = {
        logical
        for snapshot in snapshots[:-1]
        for _, logical in snapshot
        if logical is not None
    }
    by_logical: dict[_RefId, str | int] = {}
    by_object: dict[_RefId, str | int] = {}
    for snapshot in snapshots:
        for object_id, logical in snapshot:
            if object_id is not None and logical is not None:
                _ = by_logical.setdefault(logical, object_id)
                if logical in known:
                    _ = by_object.setdefault(object_id, logical)
    return [
        [
            WriteRefIdentity(
                object_id
                if object_id is not None
                else by_logical.get(logical, logical),
                by_object.get(object_id, logical)
                if logical in known or object_id in by_object
                else None,
            )
            for object_id, logical in snapshot
        ]
        for snapshot in snapshots
    ]


def write_ref_keys(
    name: str, layer: str | None, before: Json, sent: Json, stored: Json
) -> tuple[frozenset[WriteRefKey], ...]:
    """Identify each snapshot's bindings, including all replayed rows for layer None."""
    declared = declaration(name)
    if layer is not None and (name in UNSENT_REFS or not _at_level(declared, layer)):
        return frozenset(), frozenset(), frozenset()
    rows = [
        [_write_ref_ids(row, declared) for row in _rows(held)]
        for held in (before, sent, stored)
    ]
    referents = _canonical_ref_ids(
        [[target for target, _ in rows_at] for rows_at in rows]
    )
    segments = _canonical_ref_ids(
        [[segment for _, segment in rows_at] for rows_at in rows]
    )
    return tuple(
        frozenset(zip(targets, scopes, strict=True))
        for targets, scopes in zip(referents, segments, strict=True)
    )


def _row_only_sites(root: Object, value: Json, layer: str | None) -> list[_Site]:
    if not any(row.row_only for row in _rows_below(root)):
        return []
    return [site for site in _sites(root, value, layer) if site.row.row_only]


def _provider_id(holder: dict[str, Json]) -> str | None:
    value = holder.get("logicalId", holder.get("logical_id"))
    if not isinstance(value, str):
        return None
    try:
        return str(uuid.UUID(value))
    except ValueError:
        return None


def _site_group(site: _Site) -> tuple[str, int | None]:
    return site.name, site.segment


def _named_site(site: _Site) -> tuple[str, int | None, str | None]:
    name = site.holder.get("name")
    return site.name, site.segment, name if isinstance(name, str) and name else None


type _RowGroup = tuple[str, int | None]
type _NamedRowGroup = tuple[str, int | None, str | None]


def _row_values(
    original: list[_Site], rows_read: Mapping[str, Json], key_of: KeyOf
) -> tuple[dict[_RowGroup, str], dict[_NamedRowGroup, set[str]]]:
    held: dict[_RowGroup, str] = {}
    named: defaultdict[_NamedRowGroup, set[str]] = defaultdict(set)
    for name in {site.name for site in original}:
        for row in _rows(rows_read.get(name)):
            key = key_of(name, row)
            if key is None or not is_dict(row):
                continue
            _ = held.setdefault((name, key.segment_id), key.logical_id)
            label = row.get("name")
            if isinstance(label, str) and label:
                named[name, key.segment_id, label].add(key.logical_id)
    return held, named


def with_row_values(
    root: Object,
    value: Json,
    rows_read: Mapping[str, Json],
    key_of: KeyOf | None,
    layer: str | None = None,
) -> Json:
    """Fill row-only fields using inline identity or the supplied association rows."""
    original = _row_only_sites(root, value, layer)
    if not original:
        return value
    held, named = (
        ({}, {}) if key_of is None else _row_values(original, rows_read, key_of)
    )
    providers = [
        (site, _provider_id(site.holder)) for site in original if site.row.match_item
    ]
    counts = Counter(
        _named_site(site) for site, logical_id in providers if logical_id is None
    )
    claimed = {
        (*_site_group(site), logical_id)
        for site, logical_id in providers
        if logical_id is not None
    }
    if not held and not claimed:
        return value
    copied = copy_json(value)
    for site in _row_only_sites(root, copied, layer):
        if not isinstance(site.held, Absent):
            continue
        group = _site_group(site)
        if site.row.match_item:
            found = _provider_id(site.holder)
            named_site = _named_site(site)
            if found is None and counts[named_site] == 1:
                matches = named.get(named_site)
                if matches is not None and len(matches) == 1:
                    (match,) = matches
                    if (*group, match) not in claimed:
                        found = match
        else:
            found = held.get(group)
        if found is not None:
            site.holder[site.field.wire] = found
    return copied


def without_row_values(
    root: Object, value: Json, layer: str | None = None, *, before: Json = None
) -> Json:
    """Leave row-only fields out of the delivered wire data."""
    if not any(
        not isinstance(s.held, Absent) for s in _row_only_sites(root, value, layer)
    ):
        return value
    before_sites = _row_only_sites(root, before, layer)
    was = {_site_group(s): s.held for s in before_sites if not s.row.match_item}
    named = {
        (*_named_site(s), s.held)
        for s in before_sites
        if s.row.match_item
        and isinstance(s.held, str)
        and _provider_id(s.holder) is None
    }
    copied = copy_json(value)
    for site in _row_only_sites(root, copied, layer):
        key = site.field.held_key(site.holder)
        if key is None:
            continue
        del site.holder[key]
        if site.row.match_item:
            if (
                isinstance(site.held, str)
                and _provider_id(site.holder) != site.held
                and (*_named_site(site), site.held) not in named
            ):
                site.holder["logicalId"] = site.held
                _name_stub(site)
        elif site.held != was.get(_site_group(site)):
            _name_stub(site)
    return copied


def _name_stub(site: _Site) -> None:
    stub = site.stub
    if stub is not None and stub.held_key(site.holder) is None:
        site.holder[stub.wire] = site.name


def repeated_keys(
    rows_read: Mapping[str, Json], names: frozenset[str], key_of: KeyOf
) -> tuple[RowKey, ...]:
    """The keys that more than one row as read holds, in key order."""
    counts = Counter(
        key
        for name in names
        for row in _rows(rows_read.get(name))
        if (key := key_of(name, row)) is not None
    )
    return tuple(sorted(key for key, count in counts.items() if count > 1))


def _held_keys(
    rows_read: Mapping[str, Json], names: frozenset[str], key_of: KeyOf
) -> frozenset[RowKey]:
    keys = (key_of(name, row) for name in names for row in _rows(rows_read.get(name)))
    return frozenset(key for key in keys if key is not None)


def plan_rows(  # noqa: PLR0913 (the two values, the rows read, how a row is keyed, the layer)
    root: Object,
    read: Json,
    payload: Json,
    rows_read: Mapping[str, Json],
    key_of: KeyOf,
    *,
    layer: str | None = None,
) -> RowsPlanned:
    before = derive(root, read, layer)
    after = derive(root, payload, layer)
    added, removed = after - before, before - after
    held = _held_keys(rows_read, client_refs(root, layer), key_of)
    sites = _row_only_sites(root, read, layer)
    groups = {_site_group(site) for site in sites}
    unlinked = {
        _site_group(site)
        for site in sites
        if site.row.match_item and isinstance(site.held, Absent)
    }
    held = frozenset(
        key
        for key in held
        if key in before
        or (
            (key.ref, key.segment_id) not in unlinked
            and (
                (key.ref, key.segment_id) in groups
                or not declaration(key.ref).match_item
            )
        )
    )
    findings = tuple(
        Note(Path(()), "ref_row_disagrees", (key.ref, key.logical_id))
        for key in sorted((before ^ held) - added - removed)
    )
    refused = tuple(
        _refused(
            "service_ref_kind",
            {"ref": ref, "named": named, "value": value, "why": SERVICE_REF_KIND},
        )
        for ref, named, value in sorted(
            _another_kind(root, payload, layer) - _another_kind(root, read, layer)
        )
    )
    return RowsPlanned(added, removed, findings, refused, before - removed)


def rows_sent(
    rows_read: Mapping[str, Json],
    planned: RowsPlanned,
    key_of: KeyOf,
    build: RowBuilder,
) -> RowsSent:
    """The rows read less those of removed keys, plus one row per added key."""
    changed = {key.ref for key in planned.added | planned.removed}
    sent: dict[str, Json] = {}
    dropped: list[tuple[RowKey, Json]] = []
    built: list[tuple[RowKey, Json]] = []
    present: set[RowKey] = set()
    for name, held in rows_read.items():
        if name not in changed:
            sent[name] = held
            continue
        kept: list[Json] = []
        for row in _rows(held):
            key = key_of(name, row)
            if key is not None and key in planned.removed:
                dropped.append((key, row))
                continue
            kept.append(row)
            if key is not None:
                present.add(key)
        if kept:
            sent[name] = kept
    for key in sorted(planned.added):
        if key not in present:
            row = build(key)
            built.append((key, row))
            sent[key.ref] = [*_rows(sent.get(key.ref)), row]
            present.add(key)
    return RowsSent(sent, tuple(dropped), tuple(built))


def stored_referents(keys: Iterable[RowKey], facts: Facts) -> tuple[Finding, ...]:
    """A warning for each stored row key whose referent the facts lack."""
    return tuple(
        dataclasses.replace(found, severity="warning")
        for key in sorted(keys)
        if isinstance(found := new_row(key, None, None, facts), Finding)
    )


def _refused(rule: str, data: dict[str, Json]) -> Finding:
    return Finding(Path(()), Path(()), rule, "refusal", data)


def _object_id(
    key: RowKey, row: RefRow, segment_object: int | None, facts: Facts
) -> int | Answer | Finding:
    if _referent(row) == "segment" and segment_object is not None:
        return segment_object
    if _referent(row) == "hub_service":
        found = (
            None
            if segment_object is None
            else facts.hub_service_named(segment_object, key.logical_id)
        )
        if found is None:
            fact = facts.segments.get(key.segment_id)
            segment = str(key.segment_id) if fact is None else fact.name
            data: dict[str, Json] = {"hub": key.logical_id, "segment": segment}
            return _refused("hub_service_missing", data)
        return found.object_id
    service = facts.services.get(key.logical_id)
    if service is None:
        return _refused("unknown_referent", {"ref": key.ref, "value": key.logical_id})
    wanted = SERVICE_TYPES.get(key.ref)
    if wanted is not None and service.type != wanted:
        return _refused("wrong_service_type", {"wanted": wanted, "found": service.type})
    return service.id


def new_row(
    key: RowKey, configuration_id: int | None, module_id: int | None, facts: Facts
) -> Json | Finding:
    held = declaration(key.ref)
    segment_object: int | None = None
    if _scoped(held) or _referent(held) == "segment":
        segment = facts.segments.get(key.segment_id)
        if segment is None:
            data: dict[str, Json] = {"ref": key.ref, "value": key.segment_id}
            return _refused("unknown_referent", data)
        segment_object = segment.object_id
    object_id = _object_id(key, held, segment_object, facts)
    if isinstance(object_id, Finding):
        return object_id
    row: dict[str, Json] = {"configurationId": configuration_id}
    if module_id is not None:
        row["moduleId"] = module_id
    row["enterpriseObjectId"] = (
        answer_of(object_id) if isinstance(object_id, Answer) else object_id
    )
    row["ref"] = key.ref
    if _scoped(held):
        row["segmentObjectId"] = segment_object
    return row
