import functools
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from pyvelo.engine.diff import Add, Edit, Move, Remove, Replace, Set, apply
from pyvelo.engine.document import plan_edits, read_document
from pyvelo.engine.json import ABSENT, Absent, Json, Value, is_dict, is_list
from pyvelo.engine.owned import (
    AnyItem,
    OwnedPattern,
    PatternStep,
    covers,
    parse_owned,
    under,
)
from pyvelo.engine.paths import FieldStep
from pyvelo.engine.records import Context, DocumentError, Reading
from pyvelo.engine.schema import MODULE_ROOTS, schema_of

MODULES: Final = ("firewall", "QOS")

BACKHAUL: Final[Mapping[str, tuple[str, ...]]] = {
    "QOS": tuple(
        f"segments[*].rules[*].action.{action}.routeCfg.backhaulEdges"
        for action in (
            "edge2EdgeRouteAction",
            "edge2DataCenterRouteAction",
            "edge2CloudRouteAction",
        )
    )
}


@dataclass(frozen=True, slots=True)
class RowPlan:
    reading: Reading
    edits: tuple[Edit, ...]
    payload: Json
    changed: bool


@functools.cache
def _patterns(module: str) -> tuple[OwnedPattern, ...]:
    root = schema_of(MODULE_ROOTS[module])
    return tuple(parse_owned(text, root) for text in BACKHAUL.get(module, ()))


def _holds(value: Value, steps: tuple[PatternStep, ...]) -> bool:
    if not steps:
        return not isinstance(value, Absent) and bool(value)
    step, rest = steps[0], steps[1:]
    if isinstance(step, AnyItem):
        return is_list(value) and any(_holds(item, rest) for item in value)
    if isinstance(step, FieldStep):
        return is_dict(value) and _holds(value.get(step.wire, ABSENT), rest)
    return False


def _carried(edit: Edit) -> tuple[Value, ...]:
    match edit:
        case Add(item=item) | Remove(item=item):
            return (item,)
        case Set(before=before, after=after) | Replace(before=before, after=after):
            return (before, after)
        case Move():
            return ()


def _touches(edit: Edit, pattern: OwnedPattern) -> bool:
    if covers(pattern, edit.path):
        return True
    if not under(edit.path, pattern):
        return False
    depth = len(edit.path.steps) + isinstance(edit, Add)
    return any(_holds(value, pattern.steps[depth:]) for value in _carried(edit))


def _refuse_backhaul(module: str, edits: tuple[Edit, ...]) -> None:
    for edit in edits:
        if any(_touches(edit, pattern) for pattern in _patterns(module)):
            raise DocumentError(edit.path, "ref_row_unowned")


def plan_row(module: str, raw: Json, document: Json, ctx: Context) -> RowPlan:
    if module not in MODULES:
        raise ValueError(f"no contract for module {module!r}")
    root = schema_of(MODULE_ROOTS[module])
    reading = read_document(root, document, raw, ctx=ctx)
    edits = plan_edits(root, raw, reading, ctx.scope)
    _refuse_backhaul(module, edits)
    return RowPlan(reading, edits, apply(root, edits, raw, ctx.scope), bool(edits))
