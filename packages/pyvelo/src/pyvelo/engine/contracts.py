from dataclasses import dataclass
from typing import Final

from pyvelo.engine.derive import KeyOf, RowsPlanned, plan_rows
from pyvelo.engine.diff import Edit, apply
from pyvelo.engine.document import plan_edits, read_document
from pyvelo.engine.json import ABSENT, Json, Value, is_dict
from pyvelo.engine.records import Context, Reading
from pyvelo.engine.repairs import Repair, stored_repairs
from pyvelo.engine.schema import MODULE_ROOTS, schema_of

MODULES: Final = ("firewall", "QOS")


@dataclass(frozen=True, slots=True)
class RowPlan:
    reading: Reading
    edits: tuple[Edit, ...]
    payload: Json
    changed: bool
    rows: RowsPlanned
    repairs: tuple[Repair, ...]


def _no_key(_name: str, _row: Json) -> None:
    return None


def plan_row(  # noqa: PLR0913 (the document, what it is read against, the rows read)
    module: str,
    raw: Json,
    document: Json,
    ctx: Context,
    *,
    refs: Value = ABSENT,
    key_of: KeyOf | None = None,
) -> RowPlan:
    if module not in MODULES:
        raise ValueError(f"no contract for module {module!r}")
    root = schema_of(MODULE_ROOTS[module])
    reading = read_document(root, document, raw, ctx=ctx)
    edits = plan_edits(root, raw, reading, ctx.scope)
    payload = apply(root, edits, raw, ctx.scope)
    rows_read = refs if is_dict(refs) else {}
    rows = plan_rows(root, raw, payload, rows_read, key_of or _no_key)
    repairs = stored_repairs(root, raw, ctx.scope, ctx.names)
    return RowPlan(reading, edits, payload, bool(edits), rows, repairs)
