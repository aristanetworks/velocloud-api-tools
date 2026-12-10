from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Final, Literal

from pyvelo.engine.change import (
    Change,
    CompleteAt,
    refuse_redundant,
    reset_places,
    three_way,
)
from pyvelo.engine.compose import refuse_conflicts
from pyvelo.engine.derive import (
    KeyOf,
    RowKey,
    RowsPlanned,
    client_refs,
    key_of_facts,
    new_row,
    plan_rows,
    repeated_keys,
    rows_sent,
    stored_referents,
    with_row_values,
    without_row_values,
)
from pyvelo.engine.diff import Clash, Edit, apply, diff
from pyvelo.engine.document import plan_edits, read_document, read_levels
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import Finding, of_note
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    is_dict,
    is_list,
    same_json,
)
from pyvelo.engine.owned import Owns
from pyvelo.engine.paths import Path, render
from pyvelo.engine.records import Context, Document, DocumentError, Levels, Reading
from pyvelo.engine.repairs import Repair, stored_repairs
from pyvelo.engine.roles import HubKind, Role, RoleEdit, RoleKey
from pyvelo.engine.schema import MODULE_ROOTS, Object, schema_of
from pyvelo.engine.validate import Sets

MODULES: Final = ("firewall", "QOS")
APPEND_ONLY_REF_NAMES: Final = frozenset(
    {"deviceSettings:vnfs:edge", "objectGroup:addressGroup", "objectGroup:portGroup"}
)
UNIT: Final = Path(())


@dataclass(frozen=True, slots=True)
class RowRead:
    """A document read against its stored data, before derived edits."""

    reading: Reading
    edits: tuple[Edit, ...]
    payload: Json
    change: Change | None
    raw: Json
    document: Document
    before: Json | None
    resets: Owns = ()
    enforce: bool = True

    def made_from(
        self,
        raw: Json,
        document: Document,
        before: Json | None,
        reading: tuple[Owns, bool] = ((), True),
    ) -> bool:
        return (
            same_json(self.raw, raw)
            and same_json(document_key(self.document), document_key(document))
            and same_json(self.before, before)
            and (self.resets, self.enforce) == reading
        )


@dataclass(frozen=True, slots=True)
class RowPlan:
    reading: Reading
    edits: tuple[Edit, ...]
    payload: Json
    changed: bool
    rows: RowsPlanned
    repairs: tuple[Repair, ...]
    change: Change | None = None
    refs: dict[str, Json] | None = field(default=None, repr=False)
    findings: tuple[Finding, ...] = ()
    dropped: tuple[tuple[RowKey, Json], ...] = field(default=(), repr=False)
    built: tuple[tuple[RowKey, Json], ...] = field(default=(), repr=False)
    read: RowRead | None = None
    filled: Json = None


def document_key(document: Document | None) -> Json:
    """A JSON value that is equal for equal documents; no document is a list."""
    return list(document.levels) if isinstance(document, Levels) else document


def _no_key(_name: str, _row: Json) -> None:
    return None


def _shown(value: Value) -> Json:
    return None if isinstance(value, Absent) else value


def _both_changed(root: Object, clashes: tuple[Clash, ...]) -> DocumentError:
    places: list[Json] = [
        {
            "path": render(clash.path, root),
            "before": _shown(clash.before),
            "after": _shown(clash.after),
            "stored": _shown(clash.stored),
        }
        for clash in clashes
    ]
    return DocumentError(clashes[0].path, "both_changed", {"places": places})


@dataclass(frozen=True, slots=True)
class _Rows:
    refs: dict[str, Json] | None = field(repr=False)
    refused: tuple[Finding, ...]
    dropped: tuple[tuple[RowKey, Json], ...]
    built: tuple[tuple[RowKey, Json], ...]


@dataclass(frozen=True, slots=True)
class RowIds:
    configuration_id: int | None
    module_id: int | None


def _with_segments(payload: Json) -> bool:
    held = payload.get("segments") if is_dict(payload) else None
    return is_list(held) and len(held) > 0


def _sent_rows(  # noqa: PLR0913 (what was planned, what was read, how a row is made)
    planned: RowsPlanned,
    rows_read: dict[str, Json],
    key_of: KeyOf,
    facts: Facts,
    ids: RowIds,
    *,
    send: bool,
) -> _Rows:
    refused: list[Finding] = []

    def build(key: RowKey) -> Json:
        made = new_row(key, ids.configuration_id, ids.module_id, facts)
        if isinstance(made, Finding):
            refused.append(made)
            return None
        return made

    if not (planned.added or planned.removed or send):
        return _Rows(None, (), (), ())
    sent = rows_sent(rows_read, planned, key_of, build)
    if refused:
        return _Rows(None, tuple(refused), sent.dropped, ())
    return _Rows(sent.rows, (), sent.dropped, sent.built)


def _repeated(key: RowKey) -> Finding:
    data: dict[str, Json] = {"ref": key.ref, "logical_id": key.logical_id}
    return Finding(UNIT, UNIT, "rows_repeated", "warning", data)


def plan_row(  # noqa: PLR0913 (the document, what it is read against, the rows read)
    module: str,
    raw: Json,
    document: Document,
    ctx: Context,
    *,
    refs: Value = ABSENT,
    key_of: KeyOf | None = None,
    before: Json | None = None,
    facts: Facts | None = None,
    send_refs: bool = False,
    ids: RowIds | None = None,
    extra: Sequence[Edit] = (),
    read: RowRead | None = None,
    resets: Owns = (),
    enforce: bool = True,
    sets: Sets | None = None,
) -> RowPlan:
    if module not in MODULE_ROOTS:
        raise ValueError(f"no contract for module {module!r}")
    root = schema_of(MODULE_ROOTS[module])
    layer = ctx.scope.layer
    rows_read = (
        {k: v for k, v in refs.items() if k not in APPEND_ONLY_REF_NAMES}
        if is_dict(refs)
        else {}
    )
    keyed = key_of or (_no_key if facts is None else key_of_facts(facts))
    raw = with_row_values(root, raw, rows_read, keyed, layer)
    if read is None or not read.made_from(raw, document, before, (resets, enforce)):
        read = _read(root, raw, document, ctx, before, how=(resets, enforce))
    reading, edits, payload, change = (
        read.reading,
        read.edits,
        read.payload,
        read.change,
    )
    if extra:
        payload = apply(root, extra, payload, ctx.scope)
        edits = diff(root, raw, payload, ctx.scope)
    rows = plan_rows(root, raw, payload, rows_read, keyed, layer=layer)
    repeated = repeated_keys(rows_read, client_refs(root, layer), keyed)
    repairs = stored_repairs(
        root, raw, ctx.scope, ctx.names, sets=sets, profile=ctx.profile
    )
    filled = payload
    payload = without_row_values(root, payload, layer, before=raw)
    sent = _Rows(None, (), (), ())
    if facts is not None and ids is not None and edits:
        send = send_refs and _with_segments(payload)
        sent = _sent_rows(rows, rows_read, keyed, facts, ids, send=send)
    stored = () if facts is None else stored_referents(rows.kept, facts)
    findings = (
        *(of_note(UNIT, note) for note in (*reading.notes, *rows.findings)),
        *rows.refused,
        *stored,
        *(_repeated(key) for key in repeated),
        *sent.refused,
    )
    return RowPlan(
        reading,
        edits,
        payload,
        bool(edits),
        rows,
        repairs,
        change,
        sent.refs,
        findings,
        sent.dropped,
        sent.built,
        read,
        filled,
    )


def _read(  # noqa: PLR0913 (the document, what it is read against, how it is read)
    root: Object,
    raw: Json,
    document: Document,
    ctx: Context,
    before: Json | None,
    *,
    how: tuple[Owns, bool] = ((), True),
    complete_at: CompleteAt = (None, None),
) -> RowRead:
    resets, enforce = how
    if isinstance(document, Levels):
        if before is not None or resets:
            raise TypeError("levels are read in turn, with no base and no resets")
        for level in document.levels:
            refuse_redundant(level, (), (), enforce=enforce)
        reading = read_levels(root, document, raw, ctx=ctx)
        refuse_conflicts(root, document.levels, ctx)
        edits = plan_edits(root, raw, reading, ctx.scope)
        payload = apply(root, edits, raw, ctx.scope)
        return RowRead(
            reading, edits, payload, None, raw, document, before, resets, enforce
        )
    if before is None:
        refuse_redundant(document, (), resets, enforce=enforce)
        owned = reset_places(root, raw, resets, ctx.scope)
        reading = read_document(
            root, document, raw, owns=owned, ctx=ctx, complete_at=complete_at[0]
        )
        edits = plan_edits(root, raw, reading, ctx.scope)
        payload = apply(root, edits, raw, ctx.scope)
        return RowRead(
            reading, edits, payload, None, raw, document, before, resets, enforce
        )
    change = three_way(
        root,
        before,
        document,
        raw,
        resets=resets,
        enforce=enforce,
        ctx=ctx,
        complete_at=complete_at,
    )
    if change.clashes:
        raise _both_changed(root, change.clashes)
    payload = change.payload
    reading = Reading(payload, notes=change.notes)
    edits = diff(root, raw, payload, ctx.scope)
    return RowRead(
        reading, edits, payload, change, raw, document, before, resets, enforce
    )


def read_edits(  # noqa: PLR0913 (the document, what it is read against, how it is read)
    root: Object,
    raw: Json,
    document: Document,
    ctx: Context,
    before: Json | None,
    *,
    complete_at: CompleteAt = (None, None),
) -> tuple[Edit, ...]:
    """The edits a document makes to *raw*, read against *before* when given."""
    return _read(root, raw, document, ctx, before, complete_at=complete_at).edits


def placeholder(kind: Literal["version", "answer"], step: int, *rest: Json) -> Json:
    return {"_placeholder": [kind, step, *rest]}


@dataclass(frozen=True, slots=True)
class ModuleStep:
    module: str
    id: Json
    version: Json
    data: Json = field(repr=False)
    refs: dict[str, Json] | None = field(repr=False)
    insert: bool
    configuration_id: Json = None
    ha_disable: bool = field(default=False, kw_only=True, repr=False)


@dataclass(frozen=True, slots=True)
class ObjectStep:
    kind: str
    unit: str
    op: Literal["insert", "update", "delete"]
    id: Json
    row: Json


@dataclass(frozen=True, slots=True)
class CreateStep:
    kind: Literal["profile", "edge"]
    unit: str
    op: Literal["create", "delete"]
    params: Json


@dataclass(frozen=True, slots=True)
class CallStep:
    method: str
    params: Json
    key: RoleKey
    enable: bool


_CALL_NAMES: Final[Mapping[tuple[HubKind, Role], str]] = MappingProxyType(
    {
        ("edge", "hub"): "edge/{}EdgeForEdgeHub",
        ("edge", "bridge"): "edge/{}EdgeForEdgeToEdgeBridge",
        ("edge", "backhaul"): "edge/{}EdgeForBackHaul",
        ("cluster", "hub"): "enterprise/{}ClusterForEdgeHub",
        ("cluster", "bridge"): "enterprise/{}ClusterForEdgeToEdgeBridge",
        ("cluster", "backhaul"): "enterprise/{}ClusterForBackHaul",
    }
)


def role_call(
    edit: RoleEdit, module_id: Json, enterprise_id: int | None = None
) -> CallStep | None:
    enable = edit.after is not None
    entry = edit.after if enable else edit.before
    if not is_dict(entry):
        return None
    kind: HubKind
    match entry.get("kind"):
        case "edge":
            kind = "edge"
        case "cluster":
            kind = "cluster"
        case _:
            return None
    name = _CALL_NAMES[kind, edit.key.role]
    params: dict[str, Json] = {
        "id": entry.get("targetId"),
        "configurationId": edit.key.configuration_id,
        "moduleId": module_id,
        "segmentObjectId": entry.get("segmentObjectId"),
    }
    if enterprise_id is not None:
        params["enterpriseId"] = enterprise_id
    return CallStep(
        name.format("enable" if enable else "disable"), params, edit.key, enable
    )
