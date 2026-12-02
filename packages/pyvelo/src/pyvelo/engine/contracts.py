from dataclasses import dataclass
from typing import Final

from pyvelo.engine.change import Change, three_way
from pyvelo.engine.derive import KeyOf, RowsPlanned, plan_rows
from pyvelo.engine.diff import Clash, Edit, apply, diff
from pyvelo.engine.document import plan_edits, read_document
from pyvelo.engine.json import ABSENT, Absent, Json, Value, is_dict
from pyvelo.engine.paths import render
from pyvelo.engine.records import Context, DocumentError, Reading
from pyvelo.engine.repairs import Repair, stored_repairs
from pyvelo.engine.schema import MODULE_ROOTS, Object, schema_of

MODULES: Final = ("firewall", "QOS")


@dataclass(frozen=True, slots=True)
class RowPlan:
    reading: Reading
    edits: tuple[Edit, ...]
    payload: Json
    changed: bool
    rows: RowsPlanned
    repairs: tuple[Repair, ...]
    change: Change | None = None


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


def plan_row(  # noqa: PLR0913 (the document, what it is read against, the rows read)
    module: str,
    raw: Json,
    document: Json,
    ctx: Context,
    *,
    refs: Value = ABSENT,
    key_of: KeyOf | None = None,
    before: Json | None = None,
) -> RowPlan:
    if module not in MODULES:
        raise ValueError(f"no contract for module {module!r}")
    root = schema_of(MODULE_ROOTS[module])
    change: Change | None = None
    if before is None:
        reading = read_document(root, document, raw, ctx=ctx)
        edits = plan_edits(root, raw, reading, ctx.scope)
        payload = apply(root, edits, raw, ctx.scope)
    else:
        change = three_way(root, before, document, raw, ctx=ctx)
        if change.clashes:
            raise _both_changed(root, change.clashes)
        reading = Reading(change.payload, notes=change.notes)
        payload = change.payload
        edits = diff(root, raw, payload, ctx.scope)
    rows_read = refs if is_dict(refs) else {}
    rows = plan_rows(root, raw, payload, rows_read, key_of or _no_key)
    repairs = stored_repairs(root, raw, ctx.scope, ctx.names)
    return RowPlan(reading, edits, payload, bool(edits), rows, repairs, change)
