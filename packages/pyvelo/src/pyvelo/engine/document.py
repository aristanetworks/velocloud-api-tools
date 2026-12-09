from collections.abc import Iterable

from pyvelo.engine.compose import compose
from pyvelo.engine.diff import (
    Add,
    Edit,
    Replace,
    Set,
    diff,
)
from pyvelo.engine.export import named
from pyvelo.engine.grammar import check_json, parse
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
)
from pyvelo.engine.owned import (
    AnyItem,
    OwnedPattern,
    Owns,
    PatternStep,
    address,
    check_owns,
    configuration_documents,
    covers,
    matches,
    nest,
    parse_owned,
    under,
)
from pyvelo.engine.pairing import (
    value_at,
)
from pyvelo.engine.paths import (
    Path,
)
from pyvelo.engine.places import (
    Scope,
)
from pyvelo.engine.reading import (
    NO_CONTEXT,
    changed,
    check_valid,
    read_parsed,
    turn_on_flags,
)
from pyvelo.engine.records import (
    Context,
    DocumentError,
    DocumentRule,
    Levels,
    Note,
    NoteRule,
    Reading,
    new_uuid,
)
from pyvelo.engine.schema import (
    Object,
)
from pyvelo.engine.writing import document, within

__all__ = [
    "AnyItem",
    "Context",
    "DocumentError",
    "DocumentRule",
    "Note",
    "NoteRule",
    "OwnedPattern",
    "Owns",
    "PatternStep",
    "Reading",
    "address",
    "changed",
    "compose",
    "configuration_documents",
    "covers",
    "document",
    "matches",
    "named",
    "nest",
    "new_uuid",
    "parse_owned",
    "plan_edits",
    "read_document",
    "read_levels",
    "target",
    "turn_on_flags",
    "under",
]


def read_document(  # noqa: PLR0913 (the reading's inputs, as target takes them)
    root: Object,
    document: Json,
    stored: Json,
    *,
    owns: Owns = (),
    ctx: Context = NO_CONTEXT,
    at: str | Path | None = None,
    applied: bool = False,
    complete_at: Iterable[Path] | None = None,
) -> Reading:
    check_owns(root, owns, ctx.scope.layer)
    where = address(root, at)
    check_json(document, where)
    parsed = parse(root, nest(where, document), ctx.scope)
    reading = read_parsed(
        parsed,
        stored,
        owns=owns,
        ctx=ctx,
        applied=applied,
        at=where,
        complete_at=complete_at,
    )
    if reading.value is not stored:
        check_valid(root, reading.value, stored, ctx.scope)
    return reading


def read_levels(
    root: Object, levels: Levels, stored: Json, *, ctx: Context = NO_CONTEXT
) -> Reading:
    """Each level read over what the one before it gives; a refusal names its level."""
    value = stored
    notes: dict[Note, None] = {}
    pins: dict[Path, None] = {}
    for index, level in enumerate(levels.levels):
        try:
            reading = read_document(root, level, value, ctx=ctx)
        except DocumentError as error:
            raise DocumentError(
                error.path, error.rule, {**error.data, "level": index}
            ) from None
        value = reading.value
        notes.update(dict.fromkeys(reading.notes))
        pins.update(dict.fromkeys(reading.pins))
    held = tuple(
        pin
        for pin in pins
        if not isinstance(value_at(root, value, pin, scope=ctx.scope), Absent)
    )
    return Reading(value, tuple(notes), held)


def target(  # noqa: PLR0913 (the reading's inputs)
    root: Object,
    document: Json,
    stored: Json,
    *,
    owns: Owns = (),
    ctx: Context = NO_CONTEXT,
    at: str | Path | None = None,
) -> Json:
    return read_document(root, document, stored, owns=owns, ctx=ctx, at=at).value


def _carries(edit: Edit, pin: Path) -> bool:
    if within(edit.path, pin):
        return True
    return isinstance(edit, Set | Add | Replace) and within(pin, edit.path)


def plan_edits(
    root: Object, stored: Json, reading: Reading, scope: Scope
) -> tuple[Edit, ...]:
    edits = diff(root, stored, reading.value, scope)
    pinned = [
        Set(pin, ABSENT, value_at(root, reading.value, pin, scope=scope))
        for pin in reading.pins
        if not any(_carries(edit, pin) for edit in edits)
        and isinstance(value_at(root, stored, pin, scope=scope), Absent)
    ]
    return (*edits, *pinned)
