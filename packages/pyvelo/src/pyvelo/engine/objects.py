from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Literal, cast

from pyvelo.engine.contracts import ObjectStep, read_edits
from pyvelo.engine.diff import Add, Edit, Locator, Set
from pyvelo.engine.export import named
from pyvelo.engine.findings import Finding, of_error
from pyvelo.engine.grammar import WAS, split_form
from pyvelo.engine.jobs import EditJob, Pointer
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    copy_json,
    is_dict,
    is_list,
)
from pyvelo.engine.normalize import derived_wires, strip_owned, without_stale_derived
from pyvelo.engine.order import Job
from pyvelo.engine.pairing import ListKeys
from pyvelo.engine.parsed import FORM, Form
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope, field_place, root_place
from pyvelo.engine.records import Context, DocumentError
from pyvelo.engine.requires import (
    Fact,
    NameFree,
    ObjectKnown,
    SegmentNamed,
    object_kinds_of,
)
from pyvelo.engine.schema import (
    OBJECTS_ROOT,
    Field,
    List,
    Node,
    Object,
    SchemaError,
    schema_of,
)
from pyvelo.engine.segment_ids import segment_of

type Family = Literal["service", "object_group", "segment"]


@dataclass(frozen=True, slots=True)
class ObjectKind:
    collection: str
    type_text: str | None
    family: Family
    usage: bool
    data_type: str | None = None
    writable: bool = True


OBJECT_KINDS: Final[Mapping[str, ObjectKind]] = MappingProxyType(
    {
        "services.dns": ObjectKind("services.dns", "dns", "service", usage=True),
        "services.prefixTag": ObjectKind(
            "services.prefixTag", "prefixTag", "service", usage=True
        ),
        "services.netflowCollector": ObjectKind(
            "services.netflowCollector", "netflowCollector", "service", usage=True
        ),
        "services.netflowFilter": ObjectKind(
            "services.netflowFilter", "netflowFilter", "service", usage=True
        ),
        "services.radius": ObjectKind(
            "services.radius",
            "authentication",
            "service",
            usage=True,
            data_type="Radius",
        ),
        "services.tacacs": ObjectKind(
            "services.tacacs",
            "tacacs",
            "service",
            usage=True,
            data_type="Tacacs",
        ),
        "object_groups.address": ObjectKind(
            "object_groups.address", "address_group", "object_group", usage=False
        ),
        "object_groups.port": ObjectKind(
            "object_groups.port", "port_group", "object_group", usage=False
        ),
        "segments": ObjectKind("segments", None, "segment", usage=True),
        **{
            f"security_objects.{wire}": ObjectKind(
                f"security_objects.{wire}",
                type_text,
                "object_group",
                usage=False,
                writable=False,
            )
            for wire, type_text in (
                ("service_group", "securityServiceGroup"),
                ("idps", "idps"),
                ("url_category_filtering", "urlCategoryFiltering"),
                ("url_reputation_filtering", "urlReputationFiltering"),
                ("malicious_ip_filtering", "maliciousIpFiltering"),
            )
        },
    }
)

_NAME_IN_DATA: Final = frozenset(
    {"services.netflowCollector", "services.netflowFilter"}
)
ROOT: Final = schema_of(OBJECTS_ROOT)
_SCOPE: Final = Scope()
_SEGMENT_INSERTED: Final[Mapping[str, Json]] = MappingProxyType(
    {"delegateToEnterprise": True, "delegateToEnterpriseProxy": True}
)

type _Derived = dict[tuple[str, str], dict[str, Json]]


def _steps(kind: str) -> tuple[str, ...]:
    return tuple(OBJECT_KINDS[kind].collection.split("."))


def holds(kind: str, row: Json) -> bool:
    """Whether a row listed under *kind*'s type text is one of *kind*'s rows."""
    wanted = OBJECT_KINDS[kind].data_type
    data = row.get("data") if is_dict(row) else None
    return wanted is None or (is_dict(data) and data.get("type") == wanted)


def _row_of(kind: str) -> Object:
    node: Node = ROOT
    for wire in _steps(kind):
        field = node.by_key(wire) if isinstance(node, Object) else None
        if field is None:
            raise SchemaError(f"objects root: no list for {kind}")
        node = field.node
    if not isinstance(node, List) or not isinstance(node.item, Object):
        raise SchemaError(f"objects root: {kind} is not a list of rows")
    return node.item


def row_schema(kind: str) -> Object:
    """The schema of one row of *kind*."""
    return _row_of(kind)


def _derived_wires(kind: str) -> frozenset[str]:
    return derived_wires(_row_of(kind).field("data").node)


def _held(value: Json, steps: Sequence[str]) -> Json:
    for wire in steps:
        value = value.get(wire) if is_dict(value) else None
    return value


def _stated(document: Json, kind: str) -> Json:
    """The entries *document* states for *kind*, under attribute or wire names."""
    node: Node = ROOT
    for wire in _steps(kind):
        if not isinstance(node, Object) or not is_dict(document):
            return None
        held = node.by_key(wire)
        if held is None:
            return None
        document = next(
            (v for k, v in document.items() if _wire_of(node, k) == wire), None
        )
        node = held.node
    return document


def _completed(value: Json, rows: Mapping[str, Sequence[Json]]) -> Json:
    copied = copy_json(value)
    out: dict[str, Json] = copied if is_dict(copied) else {}
    for kind in OBJECT_KINDS:
        *outer, last = _steps(kind)
        here = out
        for wire in outer:
            inner = here.get(wire)
            if not is_dict(inner):
                inner = here[wire] = {}
            here = inner
        if kind in rows:
            here[last] = [copy_json(row) for row in rows[kind]]
        elif not is_list(here.get(last)):
            here[last] = []
    return out


def stored_objects(rows: Mapping[str, Sequence[Json]]) -> Json:
    """The root's stored value from the raw listings, one list per kind."""
    return _completed({}, rows)


@dataclass(frozen=True, slots=True)
class ObjectUnit:
    kind: str
    address: str
    stored: Json | None
    end: Json | None
    edits: tuple[Edit, ...]


@dataclass(frozen=True, slots=True)
class ObjectPlan:
    units: Mapping[str, ObjectUnit]
    findings: tuple[Finding, ...]
    stored: Json = None


class _ReadOnly(Exception):  # noqa: N818 (a document entry refused, not an error in it)
    finding: Finding

    def __init__(self, path: Path, kind: str) -> None:
        super().__init__(kind)
        self.finding = Finding(path, path, "kind_read_only", "refusal", {"kind": kind})


def _kind_of(steps: tuple[str, ...]) -> str | None:
    text = ".".join(steps)
    return text if text in OBJECT_KINDS else None


def _wire_of(obj: Object, key: str) -> str | None:
    field = obj.by_key(key)
    return None if field is None else field.wire


def _stored_names(stored: Json, kind: str) -> set[str]:
    held = _held(stored, _steps(kind))
    if not is_list(held):
        return set()
    return {name for row in held if (name := _name(row))}


def _states_fields(body: dict[str, Json]) -> bool:
    return any(not key.startswith("_") for key in body)


def _row_entry(kind: str, name: str, body: Json, names: set[str], where: Path) -> Json:
    if not is_dict(body):
        return body
    row = _row_of(kind)
    out: dict[str, Json] = {}
    data: dict[str, Json] = {}
    for key, value in body.items():
        field = row.by_key(key)
        if key.startswith("_") or (field is not None and field.wire != "data"):
            if field is not None and field.wire == "id":
                raise DocumentError(
                    where.child(ItemStep(name)).child(FieldStep("id")),
                    "server_owned",
                    {"key": "id"},
                )
            out[key] = value
        elif field is not None:
            out["data"] = value
        else:
            data[key] = value
    if data:
        held = out.get("data")
        out["data"] = {**held, **data} if is_dict(held) else data
    if kind in _NAME_IN_DATA and _states_fields(body) and name not in names:
        held = out.get("data")
        named = held if is_dict(held) else {}
        if "name" not in named:
            out["data"] = {**named, "name": name}
    return out


def _rows_document(document: Json, stored: Json, derived: _Derived) -> Json:
    """The document with each flat entry split into its row and its data."""
    if not is_dict(document):
        return document
    out: dict[str, Json] = {}
    for key, value in document.items():
        field = ROOT.by_key(key)
        if field is None:
            if key.startswith("_"):
                out[key] = value
                continue
            raise _ReadOnly(Path((FieldStep(key),)), key)
        if isinstance(field.node, List):
            out[key] = _kind_entries((field.wire,), value, stored, derived)
            continue
        if not isinstance(field.node, Object) or not is_dict(value):
            out[key] = value
            continue
        inner: dict[str, Json] = {}
        for sub, entries in value.items():
            wire = _wire_of(field.node, sub)
            steps = (field.wire, wire or sub)
            if wire is None or _kind_of(steps) is None:
                if sub.startswith("_"):
                    inner[sub] = entries
                    continue
                path = Path(tuple(FieldStep(s) for s in steps))
                raise _ReadOnly(path, ".".join(steps))
            inner[sub] = _kind_entries(steps, entries, stored, derived)
        out[key] = inner
    return out


def _read_form(
    document: Json, stored: Json, derived: _Derived
) -> tuple[Json, frozenset[Path] | None]:
    """The rows document, and the entries it reads complete when its form is."""
    form: Form = "patch"
    if is_dict(document):
        form, document = split_form(document)
    rows = _rows_document(document, stored, derived)
    if form == "patch":
        return rows, None
    return rows, frozenset(
        _item_path(kind, paired)
        for kind in OBJECT_KINDS
        if is_dict(entries := _stated(rows, kind))
        for name, entry in entries.items()
        if not name.startswith("_")
        for paired in _paired_names(kind, name, entry, stored)
    )


def _paired_names(kind: str, name: str, entry: Json, stored: Json) -> set[str]:
    """The entry's name and the stored names it may pair with, by `_was` or ID."""
    out = {name}
    if not is_dict(entry):
        return out
    was = entry.get(WAS)
    if is_list(was):
        out.update(former for former in was if isinstance(former, str))
    stated = entry.get("logicalId")
    if isinstance(stated, str):
        out.update(
            _name(row)
            for row in _rows(stored, _steps(kind))
            if isinstance(found := _logical_id(row), str)
            and found.lower() == stated.lower()
        )
    return out


def _split_derived(kind: str, name: str, entry: Json, derived: _Derived) -> Json:
    held = entry.get("data") if is_dict(entry) else None
    wires = _derived_wires(kind)
    if not is_dict(entry) or not is_dict(held) or not wires & held.keys():
        return entry
    derived[kind, name] = {k: v for k, v in held.items() if k in wires}
    return {**entry, "data": {k: v for k, v in held.items() if k not in wires}}


def _by_number(entry: Json, name: str, stored: Json, names: set[str]) -> Json:
    if not is_dict(entry) or name in names or "_was" in entry or "logicalId" in entry:
        return entry
    data = entry.get("data")
    number = segment_of(data)
    if not isinstance(number, int):
        return entry
    for row in _rows(stored, ("segments",)):
        if segment_of(row.get("data")) == number:
            return {**entry, "logicalId": _logical_id(row)}
    return entry


def _kind_entries(
    steps: tuple[str, ...], entries: Json, stored: Json, derived: _Derived
) -> Json:
    kind = _kind_of(steps)
    if kind is None or not is_dict(entries):
        return entries
    where = Path(tuple(FieldStep(s) for s in steps))
    names = _stored_names(stored, kind)
    held = _ids_by_name(stored, kind)
    out: dict[str, Json] = {}
    for name, body in entries.items():
        if name.startswith("_"):
            out[name] = body
            continue
        entry = _row_entry(kind, name, body, names, where)
        entry = _split_derived(kind, name, entry, derived)
        if kind == "segments":
            entry = _by_number(entry, name, stored, names)
        key, entry = _by_stated_id(name, entry, held)
        out[key] = entry
    return out


def _ids_by_name(stored: Json, kind: str) -> dict[str, str]:
    return {
        _name(row): found
        for row in _rows(stored, _steps(kind))
        if isinstance(found := _logical_id(row), str)
    }


def _by_stated_id(name: str, entry: Json, held: Mapping[str, str]) -> tuple[str, Json]:
    stated = entry.get("logicalId") if is_dict(entry) else None
    other = held.get(name)
    if not is_dict(entry) or not isinstance(stated, str) or other is None:
        return name, entry
    if other.lower() == stated.lower():
        return name, entry
    return stated, {**entry, "name": name}


def _logical_id(row: Json) -> Json:
    return row.get("logicalId") if is_dict(row) else None


def _name(row: Json) -> str:
    found = row.get("name") if is_dict(row) else None
    return found if isinstance(found, str) else ""


def _inserted(unit: ObjectUnit, data: dict[str, Json], depth: int) -> ObjectUnit:
    fixed: dict[str, Json] = {**cast("dict[str, Json]", unit.end), "data": data}
    edits = tuple(
        Add(e.path, fixed, e.after)
        if isinstance(e, Add) and len(e.path.steps) == depth
        else e
        for e in unit.edits
    )
    return ObjectUnit(unit.kind, unit.address, None, fixed, edits)


def _with_derived(unit: ObjectUnit, derived: _Derived, depth: int) -> ObjectUnit:
    end = unit.end
    if unit.stored is not None or not is_dict(end):
        return unit
    stated = derived.get((unit.kind, _name(end)))
    data = end.get("data")
    if not stated or not is_dict(data):
        return unit
    return _inserted(unit, {**data, **stated}, depth)


def _following(unit: ObjectUnit, depth: int) -> tuple[ObjectUnit, tuple[Finding, ...]]:
    end, held = unit.end, unit.stored
    if unit.kind not in _NAME_IN_DATA or not is_dict(end):
        return unit, ()
    data = end.get("data")
    if not is_dict(data) or data.get("name") == end.get("name"):
        return unit, ()
    if held is not None and _name(held) == _name(end):
        if "name" not in data:
            return unit, ()
        at = _item_path(unit.kind, _name(end)).child(FieldStep("data"))
        shown = {"stored": data["name"], "name": end.get("name")}
        warning = Finding(
            Path(()), at.child(FieldStep("name")), "data_name_differs", "warning", shown
        )
        return unit, (warning,)
    named: dict[str, Json] = {**data, "name": end.get("name")}
    if held is None:
        return _inserted(unit, named, depth), ()
    fixed: dict[str, Json] = {**end, "data": named}
    at = _item_path(unit.kind, _name(fixed)).child(FieldStep("data"))
    before = data.get("name", ABSENT)
    edits = (*unit.edits, Set(at.child(FieldStep("name")), before, end.get("name")))
    return ObjectUnit(unit.kind, unit.address, held, fixed, edits), ()


def _item_path(kind: str, name: str) -> Path:
    return Path((*(FieldStep(s) for s in _steps(kind)), ItemStep(name)))


def _rows(value: Json, steps: Sequence[str]) -> list[dict[str, Json]]:
    held = _held(value, steps)
    return [r for r in held if is_dict(r)] if is_list(held) else []


type _Pair = tuple[dict[str, Json] | None, dict[str, Json] | None]
type _Owner = tuple[Literal["id", "name"], str]


def _owner(row: Json) -> _Owner | None:
    found = _logical_id(row)
    if isinstance(found, str) and found:
        return "id", found.lower()
    name = row.get("name") if is_dict(row) else None
    return ("name", name) if isinstance(name, str) else None


def _owned_edits(
    stored: Json, edits: Sequence[Edit], ctx: Context
) -> tuple[Json, dict[str, dict[_Owner, list[Edit]]]]:
    """The end value, and each edit by its kind and the row it changes when applied."""
    locator = Locator(ROOT, copy_json(stored), ctx.scope)
    prefixes = {
        kind: tuple(FieldStep(s) for s in _steps(kind)) for kind in OBJECT_KINDS
    }
    owned: dict[str, dict[_Owner, list[Edit]]] = {}
    for edit in edits:
        steps = edit.path.steps
        kind = next((k for k, p in prefixes.items() if steps[: len(p)] == p), None)
        owner = None
        if kind is not None:
            depth = len(prefixes[kind])
            if isinstance(edit, Add) and len(steps) == depth:
                owner = _owner(edit.item)
            elif len(steps) > depth:
                row = locator.value_at(Path(steps[: depth + 1]))
                owner = None if isinstance(row, Absent) else _owner(row)
        if kind is not None and owner is not None:
            owned.setdefault(kind, {}).setdefault(owner, []).append(edit)
        locator.change(edit)
    return locator.value, owned


def _kind_units(
    kind: str,
    stored: Json,
    end: Json,
    owned: Mapping[_Owner, Sequence[Edit]],
    derived: _Derived,
) -> tuple[list[ObjectUnit], list[Finding]]:
    steps = _steps(kind)
    depth = len(steps)
    after_rows = _rows(end, steps)
    by_id = {_logical_id(r): r for r in after_rows if _logical_id(r) is not None}
    pairs: list[_Pair] = [(r, by_id.get(_logical_id(r))) for r in _rows(stored, steps)]
    pairs.extend((None, r) for r in after_rows if _logical_id(r) is None)
    out: list[ObjectUnit] = []
    findings: list[Finding] = []
    for held, now in pairs:
        owner = _owner(held if held is not None else now)
        mine = owned.get(owner) if owner is not None else None
        if not mine:
            continue
        shown = held if now is None else now
        unit = ObjectUnit(kind, f"{kind}[{_name(shown)}]", held, now, tuple(mine))
        unit, found = _following(_with_derived(unit, derived, depth), depth)
        out.append(unit)
        findings.extend(found)
    return out, findings


def temporary_name(name: str, logical_id: str) -> str:
    """The name a rename in a cycle holds between its two writes."""
    return f"{name} ~{logical_id[:8]}"


def _temporary_rows(value: Json, kinds: Sequence[str]) -> tuple[Finding, ...]:
    found: list[Finding] = []
    for kind in kinds:
        for row in _rows(value, _steps(kind)):
            name, logical = _name(row), _logical_id(row)
            if isinstance(logical, str) and name.lower().endswith(
                f" ~{logical[:8].lower()}"
            ):
                data: dict[str, Json] = {"name": name, "logicalId": logical}
                at = _item_path(kind, name)
                found.append(Finding(Path(()), at, "temporary_name", "refusal", data))
    return tuple(found)


def _stated_kinds(rows: Json) -> tuple[str, ...]:
    return tuple(
        kind
        for kind in OBJECT_KINDS
        if is_dict(held := _stated(rows, kind))
        and any(not key.startswith("_") for key in held)
    )


def plan_objects(
    stored: Json, document: Json, ctx: Context, *, before: Json | None = None
) -> ObjectPlan:
    """The document read against the stored objects, its edits grouped by object."""
    stored = _completed(stored, {})
    derived: _Derived = {}
    try:
        rows, items = _read_form(document, stored, derived)
        was, was_items = (
            (None, None) if before is None else _read_form(before, stored, {})
        )
    except _ReadOnly as refused:
        return ObjectPlan({}, (refused.finding,), stored)
    except DocumentError as error:
        return ObjectPlan({}, (of_error(Path(()), error),), stored)
    stated = _stated_kinds(rows)
    try:
        edits = read_edits(ROOT, stored, rows, ctx, was, complete_at=(items, was_items))
    except DocumentError as error:
        held = _temporary_rows(stored, stated)
        return ObjectPlan({}, (of_error(Path(()), error), *held), stored)
    end, owned = _owned_edits(stored, edits, ctx)
    held = _temporary_rows(end, stated)
    if held:
        return ObjectPlan({}, held, stored)
    units: dict[str, ObjectUnit] = {}
    findings: list[Finding] = []
    for kind in OBJECT_KINDS:
        planned, found = _kind_units(kind, stored, end, owned.get(kind, {}), derived)
        findings.extend(found)
        findings.extend(_case_clashes(kind, end, planned))
        for unit in planned:
            address = unit.address
            if address in units:
                address = f"{address}#{_logical_id(unit.stored)}"
            units[address] = ObjectUnit(
                unit.kind, address, unit.stored, unit.end, unit.edits
            )
    gated = _read_only_writes(units.values())
    if gated:
        return ObjectPlan({}, gated, stored)
    return ObjectPlan(MappingProxyType(units), tuple(findings), stored)


def named_objects(stored: Json) -> Json:
    """The objects as a complete document, by kind and name, in attribute names."""
    value = _completed(stored, {})
    shown = named(ROOT, value, _SCOPE)
    out: dict[str, Json] = {FORM: "complete"}
    for kind in OBJECT_KINDS:
        steps = _steps(kind)
        held = _held(value, steps)
        attrs = _attrs(steps)
        exported = _held(shown, attrs)
        if not is_list(held) or not is_list(exported) or not held:
            continue
        place = Locator(ROOT, value, _SCOPE).place_at(
            Path(tuple(FieldStep(s) for s in steps))
        )
        keys = None if place is None else ListKeys(place, held, _SCOPE)
        entries: dict[str, Json] = {}
        for index, (row, entry) in enumerate(zip(held, exported, strict=True)):
            step = None if keys is None else keys.step(held, index)
            key = (
                step.key
                if isinstance(step, ItemStep) and isinstance(step.key, str)
                else _name(row)
            )
            entries[key] = _flat_entry(kind, entry, keep_name=key != _name(row))
        here = out
        for attr in attrs[:-1]:
            here = cast("dict[str, Json]", here.setdefault(attr, {}))
        here[attrs[-1]] = entries
    return out


def _attrs(steps: Sequence[str]) -> tuple[str, ...]:
    out: list[str] = []
    obj = ROOT
    for wire in steps:
        field = cast("Field", obj.by_key(wire))
        out.append(field.attr)
        if isinstance(field.node, Object):
            obj = field.node
    return tuple(out)


def _flat_entry(kind: str, entry: Json, *, keep_name: bool) -> Json:
    if not is_dict(entry):
        return entry
    row = _row_of(kind)
    out = {k: v for k, v in entry.items() if keep_name or k != "name"}
    data = out.get("data")
    if is_dict(data) and all(row.by_key(k) is None for k in data):
        del out["data"]
        out.update(data)
    return out


def _read_only_writes(units: Iterable[ObjectUnit]) -> tuple[Finding, ...]:
    kinds = dict.fromkeys(u.kind for u in units if not OBJECT_KINDS[u.kind].writable)
    return tuple(
        _ReadOnly(Path(tuple(FieldStep(s) for s in _steps(kind))), kind).finding
        for kind in kinds
    )


def named_kinds(document: Json) -> frozenset[str]:
    """The kinds whose collection *document* states."""
    if not is_dict(document):
        return frozenset()
    found: set[str] = set()
    for key, value in document.items():
        field = ROOT.by_key(key)
        if field is None:
            continue
        if isinstance(field.node, List):
            found.add(field.wire)
        elif isinstance(field.node, Object) and is_dict(value):
            found.update(
                f"{field.wire}.{wire}"
                for sub in value
                if (wire := _wire_of(field.node, sub)) is not None
            )
    return frozenset(found & OBJECT_KINDS.keys())


def kinds_to_read(
    *documents: Json, modules: Iterable[str] = (), writable: bool = True
) -> frozenset[str]:
    """The kinds a save reads: those named or *modules* name, and any *writable*."""
    named = frozenset().union(
        *(named_kinds(d) for d in documents), *(object_kinds_of(m) for m in modules)
    )
    return frozenset(
        kind
        for kind, held in OBJECT_KINDS.items()
        if (writable and held.writable) or kind in named
    )


def _case_clashes(kind: str, end: Json, units: Sequence[ObjectUnit]) -> list[Finding]:
    """A written row whose name another row shares without regard to case."""
    by_folded: dict[str, list[str]] = {}
    for row in _rows(end, _steps(kind)):
        by_folded.setdefault(_name(row).casefold(), []).append(_name(row))
    found: list[Finding] = []
    for unit in units:
        if not is_dict(unit.end):
            continue
        names = by_folded.get(_name(unit.end).casefold(), [])
        if len(names) > 1:
            at = _item_path(kind, _name(unit.end))
            data: dict[str, Json] = {"names": list[Json](sorted(names))}
            found.append(
                Finding(Path(()), at, "names_differ_only_in_case", "refusal", data)
            )
    return found


def _renamed(unit: ObjectUnit) -> tuple[str, str] | None:
    held, end = unit.stored, unit.end
    if not is_dict(held) or not is_dict(end) or _name(held) == _name(end):
        return None
    return _name(held), _name(end)


def _folded_rename(unit: ObjectUnit) -> tuple[str, str] | None:
    names = _renamed(unit)
    if names is None or names[0].casefold() == names[1].casefold():
        return None
    return names[0].casefold(), names[1].casefold()


def _cycle_heads(units: Sequence[ObjectUnit]) -> set[int]:
    by_old: dict[str, int] = {}
    for index, unit in enumerate(units):
        names = _folded_rename(unit)
        if names is not None:
            by_old[names[0]] = index
    heads: set[int] = set()
    seen: set[int] = set()
    for start in by_old.values():
        walk: list[int] = []
        at: int | None = start
        while at is not None and at not in seen:
            seen.add(at)
            walk.append(at)
            names = _folded_rename(units[at])
            at = by_old.get(names[1]) if names is not None else None
        if at is not None and at in walk:
            heads.add(min(walk[walk.index(at) :]))
    return heads


def _through_temporary(unit: ObjectUnit) -> tuple[ObjectUnit, ObjectUnit]:
    held = cast("dict[str, Json]", unit.stored)
    old = _name(held)
    logical = _logical_id(held)
    temporary = temporary_name(old, logical if isinstance(logical, str) else "")
    parked: dict[str, Json] = {**held, "name": temporary}
    at = _item_path(unit.kind, old)
    edits: tuple[Edit, ...] = (Set(at.child(FieldStep("name")), old, temporary),)
    data = held.get("data")
    if unit.kind in _NAME_IN_DATA and is_dict(data) and "name" in data:
        parked["data"] = {**data, "name": temporary}
        shown = _item_path(unit.kind, temporary).child(FieldStep("data"))
        shown = shown.child(FieldStep("name"))
        edits = (*edits, Set(shown, data["name"], temporary))
    first = ObjectUnit(unit.kind, f"{unit.kind}[{temporary}]", held, parked, edits)
    name_at = at.child(FieldStep("name"))
    data_name = _item_path(unit.kind, _name(unit.end)).child(FieldStep("data"))
    data_name = data_name.child(FieldStep("name"))
    moved = tuple(
        Set(
            _item_path(unit.kind, temporary).child(FieldStep("name")),
            temporary,
            e.after,
        )
        if isinstance(e, Set) and e.path == name_at
        else Set(e.path, temporary, e.after)
        if isinstance(e, Set) and e.path == data_name
        else e
        for e in unit.edits
    )
    return first, ObjectUnit(unit.kind, unit.address, parked, unit.end, moved)


def break_name_cycles(plan: ObjectPlan) -> ObjectPlan:
    """The plan with each cycle of renames opened through a temporary name."""
    found: list[ObjectUnit] = []
    for kind in OBJECT_KINDS:
        mine = [u for u in plan.units.values() if u.kind == kind]
        heads = _cycle_heads(mine)
        for index, unit in enumerate(mine):
            found.extend(_through_temporary(unit) if index in heads else (unit,))
    if len(found) == len(plan.units):
        return plan
    units = {unit.address: unit for unit in found}
    return ObjectPlan(MappingProxyType(units), plan.findings, plan.stored)


def stored_rows(plan: ObjectPlan) -> dict[str, list[Json]] | None:
    """The plan's stored rows by kind, or ``None`` when it was made without them."""
    if plan.stored is None:
        return None
    return {kind: list(_rows(plan.stored, _steps(kind))) for kind in OBJECT_KINDS}


def unit_step(unit: ObjectUnit) -> ObjectStep:
    """The unit's write, its data as the document ends it."""
    return object_step(unit, unit.end.get("data") if is_dict(unit.end) else None)


def object_step(unit: ObjectUnit, data: Json) -> ObjectStep:
    """The unit's write: its row's fields and its data, less stale derived keys."""
    held, end = unit.stored, unit.end
    row_id = held.get("id") if is_dict(held) else None
    if end is None or not is_dict(end):
        return ObjectStep(unit.kind, unit.address, "delete", row_id, None)
    row = _row_of(unit.kind)
    place = field_place(root_place(row), row.field("data"))
    if held is None:
        sent = strip_owned(place, data, _SCOPE)
        if is_dict(sent) and is_dict(data):
            wires = _derived_wires(unit.kind)
            sent = {**sent, **{k: v for k, v in data.items() if k in wires}}
        if unit.kind == "segments":
            sent = {**_SEGMENT_INSERTED, **(sent if is_dict(sent) else {})}
        op: Literal["insert", "update"] = "insert"
    else:
        stored_data = held.get("data") if is_dict(held) else None
        sent = without_stale_derived(place, stored_data, data)
        op = "update"
    out: dict[str, Json] = {"name": end.get("name")}
    was = held.get("description") if is_dict(held) else None
    if end.get("description") is not None or was is not None:
        out["description"] = end.get("description")
    if unit.kind == "segments":
        out["type"] = end.get("type")
    data_type = OBJECT_KINDS[unit.kind].data_type
    if data_type is not None and is_dict(sent):
        sent = {**sent, "type": data_type}
    out["data"] = sent
    return ObjectStep(unit.kind, unit.address, op, row_id, out)


def _known(kind: str, row: Json) -> tuple[Fact, ...]:
    found = _logical_id(row)
    return (
        (ObjectKnown(kind, found.lower()),) if isinstance(found, str) and found else ()
    )


def _object_job(
    unit: ObjectUnit, names: frozenset[str], minted: str | None
) -> Job[Fact, Pointer]:
    kind, held, end = unit.kind, unit.stored, unit.end
    folded = {name.casefold() for name in names}

    def taken(name: str) -> tuple[Fact, ...]:
        return (NameFree(kind, name),) if name.casefold() in folded else ()

    if held is None:
        free = taken(_name(end))
        known = frozenset(
            _known(kind, end) or ((ObjectKnown(kind, minted),) if minted else ())
        )
        return Job(unit.address, needs_before=free, creates=known, deletes=free)
    if end is None:
        freed = frozenset({NameFree(kind, _name(held))})
        return Job(unit.address, creates=freed, deletes=_known(kind, held))
    old, new = _name(held), _name(end)
    if old == new:
        return Job(unit.address)
    if old.casefold() == new.casefold():
        return Job(unit.address)
    free = taken(new)
    freed = frozenset({NameFree(kind, old)})
    return Job(
        unit.address,
        needs_before=free,
        creates=freed,
        deletes=(*free, *segment_named(unit)),
    )


def segment_named(unit: ObjectUnit) -> tuple[SegmentNamed, ...]:
    """The fact a segment rename ends, as every configuration holding it reads it."""
    data = unit.stored.get("data") if is_dict(unit.stored) else None
    number = segment_of(data)
    if unit.kind != "segments" or not isinstance(number, int) or _renamed(unit) is None:
        return ()
    return (SegmentNamed(number),)


def object_jobs(
    plan: ObjectPlan,
    stored_names: Mapping[str, frozenset[str]],
    minted: Mapping[str, str] | None = None,
) -> tuple[EditJob[Edit, Fact], ...]:
    """One job per object write; a name only a stored object holds is waited for."""
    logical = minted or {}
    return tuple(
        EditJob(
            unit.edits[0],
            _item_path(unit.kind, _name(unit.stored if unit.end is None else unit.end)),
            _object_job(
                unit,
                stored_names.get(unit.kind, frozenset()),
                logical.get(unit.address),
            ),
        )
        for unit in plan.units.values()
        if unit.edits
    )
