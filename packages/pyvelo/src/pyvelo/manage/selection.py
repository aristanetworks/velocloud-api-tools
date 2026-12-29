"""What adopt or roll back acts on, named as the drift report names it.

selection = resources and fields as the user names them, or all the report lists;
chosen = a selection resolved against a plan: fields to settle, guarded resources,
    and held units roll back writes whole.
"""

from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from types import MappingProxyType
from typing import Final, Literal, override

from pyvelo.core.json import ABSENT
from pyvelo.manage.compare import (
    OUTSIDE,
    RENAMED_OUTSIDE,
    Action,
    FieldOutcome,
    RefusalKind,
    ResourceComparison,
)
from pyvelo.manage.drift_report import guard_reason
from pyvelo.manage.flatten import (
    FieldPath,
    flatten,
    is_model,
    overlaps,
    parse_path,
    render_path,
    starts_with,
)
from pyvelo.manage.guard import Guarded
from pyvelo.manage.load import Documents
from pyvelo.manage.model import KIND_WORDS, RESOURCES, Resource, ResourceKey, kind_named
from pyvelo.manage.model_path import PathRefused, known_steps, model_steps, retagged
from pyvelo.manage.ownership import Kind
from pyvelo.manage.plan import Plan
from pyvelo.manage.recorded_ports import early_problems
from pyvelo.manage.rule_comments import drops_comments, only_adds_message
from pyvelo.manage.units import Unit, moved_units, unit_of

type Verb = Literal["adopt", "rollback"]
type Everything = Literal["--all"]
type Selection = tuple[Named, ...] | Everything

EVERYTHING: Final[Everything] = "--all"
_GUARDED: Final = (
    "being built and changed outside the run; roll it back or undo the edit in the VCO"
)
_RETIRED: Final = "retired; to keep it, restore its file"
_LEFT: Final = "listed under stop_managing, so it is not compared"
_HELD_UNIT: Final = "cannot be read: {}; only roll back settles it, writing it whole"
_RENAMED_WHILE_BUILT: Final[Mapping[Verb, str]] = {
    "rollback": "rolling that back is not supported yet",
    "adopt": "undo the rename in the VCO",
}


class SelectionRefused(Exception):  # noqa: N818 (a refusal, not a failure)
    """A selection a verb cannot act on, with each part it refuses."""

    problems: tuple[str, ...]

    def __init__(self, problems: tuple[str, ...]) -> None:
        """Keep *problems*, also as the only argument, so the error pickles."""
        super().__init__(problems)
        self.problems = problems

    @override
    def __str__(self) -> str:
        """One line per problem."""
        return "\n".join(f"refused: {problem}" for problem in self.problems)


@dataclass(frozen=True)
class Named:
    """A resource, or a field of it and what is under it, as the report names it."""

    key: ResourceKey
    path: FieldPath = ()
    """The field; empty for the whole resource."""

    @property
    def label(self) -> str:
        """The resource and field as text, as the user names them."""
        return f"{self.key.label} {render_path(self.path)}".rstrip()


@dataclass(frozen=True)
class Chosen:
    """A selection resolved: the fields to settle and the guarded resources."""

    fields: Mapping[ResourceKey, frozenset[FieldPath]]
    """The drifted and conflicting leaves by resource, with each list item's order."""
    guarded: tuple[Guarded, ...]
    """Resources being built and changed outside the run, settled whole."""
    released: Mapping[ResourceKey, frozenset[FieldPath]] = field(
        default_factory=dict[ResourceKey, frozenset[FieldPath]]
    )
    """The held units roll back writes whole, by resource: both sides of each."""


NOTHING_CHOSEN: Final = Chosen(MappingProxyType({}), ())


def parse_selection(
    words: Sequence[str],
    files: Mapping[ResourceKey, PurePosixPath],
    *,
    everything: bool = False,
) -> Selection:
    """`<kind> <name> [field path]` or `<file> [field path]`, repeated, or `--all`."""
    if everything:
        if words:
            raise SelectionRefused((f"{EVERYTHING} names everything; name no more",))
        return EVERYTHING
    if not words:
        raise SelectionRefused((f"name a resource, a field of one, or {EVERYTHING}",))
    by_file = {file: key for key, file in files.items()}
    named: list[Named] = []
    at = 0
    while at < len(words):
        key, at = _resource(words, at, by_file)
        if at < len(words) and _is_path(words, at, by_file):
            try:
                named.append(Named(key, parse_path(words[at])))
            except ValueError as error:
                raise SelectionRefused((str(error),)) from error
            at += 1
        else:
            named.append(Named(key))
    return tuple(named)


def _kind_of(word: str) -> Kind | None:
    return KIND_WORDS.get(word) or kind_named(word)


def _starts(word: str, by_file: Mapping[PurePosixPath, ResourceKey]) -> bool:
    return _kind_of(word) is not None or PurePosixPath(word) in by_file


def _is_path(
    words: Sequence[str], at: int, by_file: Mapping[PurePosixPath, ResourceKey]
) -> bool:
    """Whether *words[at]* is a field path: not a file, and not a kind with a name."""
    if PurePosixPath(words[at]) in by_file:
        return False
    if _kind_of(words[at]) is None:
        return True
    return at + 1 == len(words) or _starts(words[at + 1], by_file)


def _resource(
    words: Sequence[str], at: int, by_file: Mapping[PurePosixPath, ResourceKey]
) -> tuple[ResourceKey, int]:
    """The resource named at *words[at]*, and where the words after it start."""
    word = words[at]
    if (key := by_file.get(PurePosixPath(word))) is not None:
        return key, at + 1
    kind = _kind_of(word)
    if kind is None:
        kinds = ", ".join(KIND_WORDS)
        problem = f"{word!r} is neither a kind ({kinds}) nor a file of the files"
        raise SelectionRefused((problem,))
    if at + 1 == len(words):
        raise SelectionRefused((f"{word} names no resource",))
    return ResourceKey(kind, words[at + 1]), at + 2


def chosen(  # noqa: PLR0913 (what is named, by which verb, and the plan's findings)
    selection: Selection,
    *,
    verb: Verb,
    plan: Plan,
    guarded: Sequence[Guarded],
    documents: Documents,
    held: Mapping[ResourceKey, Mapping[FieldPath, str]],
) -> Chosen:
    """What *selection* settles in *plan* and *guarded*; raises SelectionRefused.

    *held* = the paths the plan's reading holds, by resource.
    """
    comparisons = {c.key: c for c in plan.resources}
    guards = {g.key: g for g in guarded}
    left = documents.target.stop_managing.keys()
    named = (
        selection if isinstance(selection, tuple) else _everything(plan, guarded, verb)
    )
    if not named:
        raise SelectionRefused((f"nothing drifted or conflicts; nothing to {verb}",))
    fields: dict[ResourceKey, frozenset[FieldPath]] = {}
    found: dict[ResourceKey, Guarded] = {}
    released: dict[ResourceKey, frozenset[FieldPath]] = {}
    problems: list[str] = []
    for one in named:
        if one.key in left:
            problems.append(f"{one.key.label}: {_LEFT}; nothing to {verb}")
            continue
        guard, comparison = guards.get(one.key), comparisons.get(one.key)
        if guard is not None:
            settled = _guarded(one, verb, guard)
        elif (unit := _held_unit(one, held.get(one.key, {}))) is not None:
            settled = _released(one, verb, unit, held[one.key])
        else:
            settled = _compared(one, verb, comparison, documents.get(one.key))
        match settled:
            case str() as problem:
                problems.append(problem)
            case Guarded():
                found[one.key] = settled
            case Unit():
                released[one.key] = released.get(one.key, frozenset()) | set(settled)
            case paths:
                fields[one.key] = fields.get(one.key, frozenset()) | paths
    if problems:
        raise SelectionRefused(tuple(dict.fromkeys(problems)))
    return Chosen(fields, tuple(found.values()), released)


def _held_unit(one: Named, held: Mapping[FieldPath, str]) -> Unit | None:
    """The unit *one* names or lies in, when the reading holds it."""
    unit = unit_of(one.key.kind, one.path)
    return unit if unit is not None and not held.keys().isdisjoint(unit) else None


def _released(
    one: Named, verb: Verb, unit: Unit, held: Mapping[FieldPath, str]
) -> str | Unit:
    """*unit*, which roll back writes whole, or why *one* cannot settle it."""
    if one.path not in unit:
        return _part_of(one, unit.inherited)
    if verb == "adopt":
        reason = next(held[s] for s in (unit.overridden, unit.inherited) if s in held)
        return f"{one.label}: {_HELD_UNIT.format(reason)}"
    return unit


def _part_of(one: Named, whole: FieldPath, *, gone: bool = False) -> str:
    named = render_path(whole)
    settled = "the VCO no longer has; it is rolled back" if gone else "is settled"
    return f"{one.label}: part of {named}, which {settled} whole; name {named}"


def _everything(
    plan: Plan, guarded: Sequence[Guarded], verb: Verb
) -> tuple[Named, ...]:
    """What `--all` names; adopt leaves out guarded resources, never settling them."""
    settled = () if verb == "adopt" else guarded
    return (
        *(Named(g.key) for g in settled if g.needs is None),
        *(
            Named(c.key)
            for c in plan.resources
            if any(ch.outcome in OUTSIDE for ch in c.changes)
        ),
    )


def _nothing(one: Named, verb: Verb) -> str:
    return f"{one.label}: no drift or conflict to {verb}"


def _guarded(one: Named, verb: Verb, guard: Guarded) -> str | Guarded:
    """*guard* when *one* names its outside edits, or why it settles nothing."""
    if guard.needs is not None:
        return f"{one.key.label}: {guard_reason(guard)}; nothing to {verb}"
    if not any(overlaps(p, one.path) for p in guard.paths):
        return _nothing(one, verb)
    if guard.renamed_to is not None:
        renamed = RENAMED_OUTSIDE.format(guard.renamed_to)
        advice = _RENAMED_WHILE_BUILT[verb]
        return f"{one.key.label}: {renamed} while being built; {advice}"
    return f"{one.key.label}: {_GUARDED}" if verb == "adopt" else guard


def _compared(
    one: Named,
    verb: Verb,
    comparison: ResourceComparison | None,
    stated: Resource | None,
) -> str | frozenset[FieldPath]:
    """The drifted and conflicting paths *one* names, or why it settles nothing."""
    if comparison is None:
        return _nothing(one, verb)
    refused = comparison.refusal is not RefusalKind.RETIRED_CHANGED
    if comparison.action is Action.REFUSE and refused:
        return f"{one.key.label}: {comparison.reason}; nothing to {verb}"
    drifts = [c for c in comparison.changes if c.outcome in OUTSIDE]
    outside = [c.path for c in drifts]
    moved = moved_units(one.key.kind, drifts)
    gone = _gone_entry(one, verb, comparison, stated, moved)
    if (whole := gone or _settled_whole(one, outside, moved)) is not None:
        return _part_of(one, whole, gone=gone is not None)
    paths = [p for p in outside if starts_with(p, one.path)]
    units = [u for u in moved if any(u.covers(p) for p in paths)]
    paths += [p for p in outside if p not in paths and any(u.covers(p) for u in units)]
    if not paths:
        return _unread(one, verb, comparison)
    if problem := _unsettled(verb, comparison, paths, stated=stated is not None):
        return problem
    return frozenset(_with_orders(one.key.kind, paths))


def _gone_entry(
    one: Named,
    verb: Verb,
    comparison: ResourceComparison,
    stated: Resource | None,
    moved: Iterable[Unit],
) -> FieldPath | None:
    """The map entry the VCO lacks, which rolling back only *one* leaves incomplete."""
    if verb == "adopt" or stated is None or any(u.covers(one.path) for u in moved):
        return None
    gone = {c.path for c in comparison.changes if c.observed is ABSENT}
    outside = [c.path for c in comparison.changes if c.outcome in OUTSIDE]
    stated_paths = flatten(stated).leaves
    steps = known_steps(RESOURCES[one.key.kind], one.path)
    for end, step in enumerate(steps[: len(one.path) - 1], 1):
        entry = one.path[:end]
        if step.role != "entry" or not is_model(step.core):
            continue
        needed = {n for n, f in step.core.model_fields.items() if f.is_required()}
        leaves = {p for p in stated_paths if starts_with(p, entry)}
        lost = not leaves.isdisjoint(outside) and leaves <= gone
        if lost and needed - {one.path[end]}:
            return entry
    return None


def _settled_whole(
    one: Named, outside: Sequence[FieldPath], moved: Iterable[Unit]
) -> FieldPath | None:
    """What *one* lies in that is settled whole: a changed value, unit or mode."""
    whole = next(
        (
            p
            for p in outside
            if p != one.path
            and starts_with(one.path, p)
            and _order_of(one.key.kind, one.path[: len(p) + 1]) != p
        ),
        None,
    )
    if whole is not None:
        return whole
    unit = next((u for u in moved if u.covers(one.path) and one.path not in u), None)
    if unit is not None:
        return unit.inherited
    return next(
        (
            value
            for value in retagged(RESOURCES[one.key.kind], outside)
            if value != one.path and starts_with(one.path, value)
        ),
        None,
    )


def _unsettled(
    verb: Verb,
    comparison: ResourceComparison,
    paths: Sequence[FieldPath],
    *,
    stated: bool,
) -> str | None:
    """Why *verb* cannot settle *paths*.

    A retired file, comments to drop, or a port recorded before all its settings were;
    rolling back a retired resource deletes it, whatever its ports.
    """
    if verb == "adopt":
        return None if stated else f"{comparison.key.label}: {_RETIRED}"
    for port, problem in (early_problems(comparison) if stated else {}).items():
        unit = unit_of(comparison.key.kind, port)
        if any(
            starts_with(p, port) or (unit is not None and unit.covers(p)) for p in paths
        ):
            return problem
    dropping = (
        c.path
        for c in comparison.changes
        if c.path in paths and drops_comments(comparison.key, c)
    )
    if (path := next(dropping, None)) is not None:
        return f"{only_adds_message(comparison.key, path)}; nothing to {verb}"
    return None


def _unread(one: Named, verb: Verb, comparison: ResourceComparison) -> str:
    """Why *one* names nothing to settle: a held field under it, or no change."""
    held = next(
        (
            c
            for c in comparison.changes
            if c.outcome is FieldOutcome.HELD and overlaps(c.path, one.path)
        ),
        None,
    )
    if held is None:
        return _nothing(one, verb)
    return f"{one.label}: cannot be read: {held.reason}; nothing to {verb}"


def _with_orders(kind: Kind, paths: Sequence[FieldPath]) -> Iterator[FieldPath]:
    for path in paths:
        yield path
        order = _order_of(kind, path)
        if order is not None:
            yield order


def _order_of(kind: Kind, path: FieldPath) -> FieldPath | None:
    """The path of the order of the ordered list *path* is an item of, if it is one."""
    try:
        steps = model_steps(RESOURCES[kind], path)
    except PathRefused:
        return None
    return path[:-1] if steps[-1].role == "item" else None
