from pyvelo.engine.compose import compose, conflicts
from pyvelo.engine.diff import (
    Add,
    Edit,
    Replace,
    Set,
    diff,
)
from pyvelo.engine.export import named
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    is_dict,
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
    root_place,
)
from pyvelo.engine.reading import (
    Reader,
    changed,
    check_json,
    check_valid,
    turn_on_flags,
)
from pyvelo.engine.records import (
    Context,
    DocumentError,
    DocumentRule,
    Note,
    NoteRule,
    Reading,
    new_uuid,
)
from pyvelo.engine.schema import (
    Object,
)
from pyvelo.engine.writing import document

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
    "conflicts",
    "covers",
    "document",
    "matches",
    "named",
    "nest",
    "new_uuid",
    "parse_owned",
    "plan_edits",
    "read_document",
    "target",
    "turn_on_flags",
    "under",
]


_NO_CONTEXT = Context()


def read_document(  # noqa: PLR0913 (the reading's inputs, as target takes them)
    root: Object,
    document: Json,
    stored: Json,
    *,
    owns: Owns = (),
    ctx: Context = _NO_CONTEXT,
    at: str | Path | None = None,
    strict_names: bool = False,
) -> Reading:
    check_owns(root, owns, ctx.scope.layer)
    where = address(root, at)
    check_json(document, where)
    doc = nest(where, document)
    if not is_dict(doc):
        raise DocumentError(Path(), "not_json")
    reader = Reader(ctx, strict_names=strict_names, owns=owns)
    value = reader.object(root_place(root), doc, stored, ctx.profile)
    if value is not stored:
        check_valid(root, value, stored, ctx.scope.layer)
    return Reading(
        value,
        notes=tuple(reader.notes),
        pins=tuple(reader.pins),
        reached=tuple(dict.fromkeys(reader.reached)),
        ordered=tuple(dict.fromkeys(reader.ordered)),
    )


def target(  # noqa: PLR0913 (the reading's inputs)
    root: Object,
    document: Json,
    stored: Json,
    *,
    owns: Owns = (),
    ctx: Context = _NO_CONTEXT,
    at: str | Path | None = None,
) -> Json:
    return read_document(root, document, stored, owns=owns, ctx=ctx, at=at).value


def _within(path: Path, outer: Path) -> bool:
    return path.steps[: len(outer.steps)] == outer.steps


def _carries(edit: Edit, pin: Path) -> bool:
    if _within(edit.path, pin):
        return True
    return isinstance(edit, Set | Add | Replace) and _within(pin, edit.path)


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
