"""What adopt or roll back acts on, named as the drift report names it.

selection = resources and fields as the user names them, or all the report lists;
chosen = a selection resolved against a plan: fields to settle, guarded resources.
"""

import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
from types import MappingProxyType
from typing import Final, Literal, override

from pyvelo.config.compare import VCO_CHANGED, Action, FieldOutcome, ResourceComparison
from pyvelo.config.drift_report import OUTSIDE, guard_reason
from pyvelo.config.flatten import (
    FieldPath,
    is_model,
    item_type,
    parse_path,
    render_path,
    shape_of,
    starts_with,
)
from pyvelo.config.guard import Guarded
from pyvelo.config.load import Documents
from pyvelo.config.model import RESOURCES, ResourceKey, kind_named
from pyvelo.config.ownership import Granular, KeyedMap, Kind, Ordered
from pyvelo.config.plan import Plan

type Verb = Literal["adopt", "rollback"]
type Selection = tuple[Named, ...] | Literal["--all"]

EVERYTHING: Final = "--all"
_WORDS: Final[Mapping[str, Kind]] = {
    re.sub(r"(?<=[a-z])(?=[A-Z])", "-", kind).lower(): kind for kind in RESOURCES
}
"""Each kind as a selection's lowercase word: profile, edge, address-group."""
_GUARDED: Final = (
    "being built and changed outside the run; roll it back or undo the edit in the VCO"
)
_RETIRED: Final = "retired; to keep it, restore its file"


@dataclass(unsafe_hash=True)
class SelectionRefused(Exception):  # noqa: N818 (a refusal, not a failure)
    """A selection a verb cannot act on, with each part it refuses."""

    problems: tuple[str, ...]

    def __post_init__(self) -> None:
        """Keep the problems as the exception's arguments, so it pickles."""
        super().__init__(self.problems)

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


NOTHING_CHOSEN: Final = Chosen(MappingProxyType({}), ())


def parse_selection(
    words: Sequence[str], files: Mapping[ResourceKey, PurePosixPath]
) -> Selection:
    """`<kind> <name> [field path]` or `<file> [field path]`, repeated, or `--all`."""
    if EVERYTHING in words:
        if len(words) > 1:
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
    return _WORDS.get(word) or kind_named(word)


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
        kinds = ", ".join(_WORDS)
        problem = f"{word!r} is neither a kind ({kinds}) nor a file of the files"
        raise SelectionRefused((problem,))
    if at + 1 == len(words):
        raise SelectionRefused((f"{word} names no resource",))
    return ResourceKey(kind, words[at + 1]), at + 2


def chosen(
    selection: Selection,
    *,
    verb: Verb,
    plan: Plan,
    guarded: Sequence[Guarded],
    documents: Documents,
) -> Chosen:
    """What *selection* settles in *plan* and *guarded*; raises SelectionRefused."""
    comparisons = {c.key: c for c in plan.resources}
    guards = {g.key: g for g in guarded}
    named = selection if isinstance(selection, tuple) else _everything(plan, guarded)
    if not named:
        raise SelectionRefused((f"nothing drifted or conflicts; nothing to {verb}",))
    fields: dict[ResourceKey, frozenset[FieldPath]] = {}
    found: dict[ResourceKey, Guarded] = {}
    problems: list[str] = []
    for one in named:
        guard, comparison = guards.get(one.key), comparisons.get(one.key)
        if guard is not None:
            settled = _guarded(one, verb, guard)
        else:
            stated = documents.get(one.key) is not None
            settled = _compared(one, verb, comparison, stated=stated)
        match settled:
            case str() as problem:
                problems.append(problem)
            case Guarded():
                found[one.key] = settled
            case paths:
                fields[one.key] = fields.get(one.key, frozenset()) | paths
    if problems:
        raise SelectionRefused(tuple(dict.fromkeys(problems)))
    return Chosen(fields, tuple(found.values()))


def _everything(plan: Plan, guarded: Sequence[Guarded]) -> tuple[Named, ...]:
    return (
        *(Named(g.key) for g in guarded if g.needs is None),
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
    if not any(_related(p, one.path) for p in guard.paths):
        return _nothing(one, verb)
    return f"{one.key.label}: {_GUARDED}" if verb == "adopt" else guard


def _compared(
    one: Named, verb: Verb, comparison: ResourceComparison | None, *, stated: bool
) -> str | frozenset[FieldPath]:
    """The drifted and conflicting paths *one* names, or why it settles nothing."""
    if comparison is None:
        return _nothing(one, verb)
    if comparison.action is Action.REFUSE and comparison.reason != VCO_CHANGED:
        return f"{one.key.label}: {comparison.reason}; nothing to {verb}"
    outside = [c.path for c in comparison.changes if c.outcome in OUTSIDE]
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
        field = render_path(whole)
        return f"{one.label}: part of {field}, which is settled whole; name {field}"
    paths = [p for p in outside if starts_with(p, one.path)]
    if not paths:
        return _unread(one, verb, comparison)
    if verb == "adopt" and not stated:
        return f"{one.key.label}: {_RETIRED}"
    return frozenset(_with_orders(one.key.kind, paths))


def _unread(one: Named, verb: Verb, comparison: ResourceComparison) -> str:
    """Why *one* names nothing to settle: a held field under it, or no change."""
    held = next(
        (
            c
            for c in comparison.changes
            if c.outcome is FieldOutcome.HELD and _related(c.path, one.path)
        ),
        None,
    )
    if held is None:
        return _nothing(one, verb)
    return f"{one.label}: cannot be read: {held.reason}; nothing to {verb}"


def _related(path: FieldPath, other: FieldPath) -> bool:
    return starts_with(path, other) or starts_with(other, path)


def _with_orders(kind: Kind, paths: Sequence[FieldPath]) -> Iterator[FieldPath]:
    for path in paths:
        yield path
        order = _order_of(kind, path)
        if order is not None:
            yield order


def _order_of(kind: Kind, path: FieldPath) -> FieldPath | None:
    """The path of the order of the ordered list *path* is an item of, if it is one."""
    annotation: object = RESOURCES[kind]
    metadata: tuple[object, ...] = ()
    for depth, segment in enumerate(path):
        core, shape = shape_of(annotation, metadata)
        match shape:
            case Ordered():
                return path[:depth] if depth == len(path) - 1 else None
            case Granular() if is_model(core) and segment in core.model_fields:
                info = core.model_fields[segment]
                annotation, metadata = info.annotation, tuple(info.metadata)
            case KeyedMap():
                annotation, metadata = item_type(core), ()
            case _:
                return None
    return None
