from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from typing import cast

from pyvelo.engine import layers
from pyvelo.engine.diff import (
    Add,
    Clash,
    Edit,
    Locator,
    Move,
    Remove,
    Set,
    apply,
    apply_checked,
    diff,
    diff_at,
    place_at,
)
from pyvelo.engine.document import plan_edits, read_document
from pyvelo.engine.grammar import is_complete
from pyvelo.engine.json import Absent, Json, is_dict, is_list
from pyvelo.engine.owned import (
    OwnedPattern,
    OwnedPlace,
    Owns,
    covers,
    matches,
    under,
)
from pyvelo.engine.pairing import ListKeys, key_fields, key_of
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import (
    Place,
    Scope,
    entry_place,
    item_place,
    object_children,
    root_place,
    variant,
)
from pyvelo.engine.reading import NO_CONTEXT
from pyvelo.engine.records import (
    COMPLETE_REDUNDANT,
    PROFILE_NEEDED,
    Context,
    DocumentError,
    Note,
)
from pyvelo.engine.schema import Keyed, List, Map, Object, Positional
from pyvelo.engine.stated import StatedPlaces, stated
from pyvelo.engine.text import key_text
from pyvelo.engine.writing import within

type CompleteAt = tuple[frozenset[Path] | None, frozenset[Path] | None]


@dataclass(frozen=True, slots=True)
class Change:
    intent: tuple[Edit, ...]
    drift: tuple[Edit, ...]
    reverting: tuple[Edit, ...]
    clashes: tuple[Clash, ...]
    payload: Json
    notes: tuple[Note, ...]
    two_way: bool


@dataclass(slots=True)
class _Ids:
    ctx: Context
    made: dict[Path, list[Json]] = field(default_factory=dict[Path, list[Json]])

    def record(self, path: Path) -> Json:
        made = self.ctx.new_id(path)
        self.made.setdefault(path, []).append(made)
        return made

    def replay(self, path: Path) -> Json:
        made = self.made.get(path)
        return made.pop(0) if made else self.ctx.new_id(path)


def _at_or_under(path: Path, above: Path) -> bool:
    return path.steps[: len(above.steps)] == above.steps


def _inheriting_above(
    path: Path, stored: Locator, wanted: Locator, scope: Scope
) -> Path | None:
    for size in range(1, len(path.steps)):
        above = Path(path.steps[:size])
        place = stored.place_at(above)
        if place is None or place.field is None:
            continue
        field_ = place.field
        if (
            layers.inherits_here(field_, scope)
            and not layers.runs_local(field_, stored.value_at(above))
            and not layers.runs_local(field_, wanted.value_at(above))
        ):
            return above
    return None


def _left_out(held: StatedPlaces, stating: StatedPlaces) -> Iterator[Path]:
    covering = stating.owned
    for path in held.owned:
        if not any(
            Path(path.steps[:depth]) in covering for depth in range(len(path.steps) + 1)
        ):
            yield path


def _check_profile_given(
    root: Object, left_out: Iterator[Path], now: Json, goal: Json, ctx: Context
) -> None:
    """Without the profile, what an inheriting edge section runs with is unknown."""
    scope = ctx.scope
    if scope.layer != "edge" or not isinstance(ctx.profile, Absent):
        return
    stored, wanted = Locator(root, now, scope), Locator(root, goal, scope)
    for path in left_out:
        section = _inheriting_above(path, stored, wanted, scope)
        if section is not None:
            raise DocumentError(section, "profile_needed", {"why": PROFILE_NEEDED})


def _exact(
    patterns: tuple[OwnedPattern, ...], lists: frozenset[Path], edits: tuple[Edit, ...]
) -> tuple[Path, ...]:
    found: dict[Path, None] = {}
    for edit in edits:
        for pattern in patterns:
            if covers(pattern, edit.path):
                found[Path(edit.path.steps[: len(pattern.steps)])] = None
        for end in range(len(edit.path.steps) + 1):
            above = Path(edit.path.steps[:end])
            if above in lists:
                found[above] = None
    return tuple(found)


def _matching(
    place: Place, value: Json, pattern: OwnedPattern, scope: Scope
) -> Iterator[Path]:
    if not under(place.path, pattern):
        return
    if matches(pattern, place.path):
        yield place.path
        return
    here = variant(place, value)
    if here is None:
        return
    if isinstance(here.node, Object) and is_dict(value):
        for key, child in object_children(here, value):
            yield from _matching(child, value[key], pattern, scope)
    elif isinstance(here.node, List) and is_list(value):
        keys = ListKeys(here, value, scope)
        for index, item in enumerate(value):
            step = keys.step(value, index)
            yield from _matching(item_place(here, step), item, pattern, scope)
    elif isinstance(here.node, Map) and is_dict(value):
        for key, item in value.items():
            yield from _matching(entry_place(here, key), item, pattern, scope)


def reset_places(root: Object, now: Json, resets: Owns, scope: Scope) -> Owns:
    """Each stored field a reset names, owned so it takes its unset value."""
    found: dict[Path, None] = {}
    for reset in resets:
        if isinstance(reset, OwnedPlace):
            found[reset.path] = None
        else:
            found.update(dict.fromkeys(_matching(root_place(root), now, reset, scope)))
    return tuple(OwnedPlace(path) for path in found)


def _stated_edit(root: Object, value: Json, edit: Edit, after: StatedPlaces) -> bool:
    named = after.items | after.created | after.places
    if any(_at_or_under(edit.path, at) for at in after.list_values):
        return True
    match edit:
        case Move():
            return False
        case Add(path=at, item=item):
            place = place_at(root, value, at, after.scope)
            key = None if place is None else key_of(place, item, after.scope)
            return key is not None and at.child(ItemStep(key)) in named
        case _:
            return after.says(edit.path) or edit.path in named


def _renames(place: object) -> bool:
    return (
        isinstance(place, List) and isinstance(place.identity, Keyed)
    ) and place.identity.renames


def _likely_renames(
    root: Object, base: Json, intent: tuple[Edit, ...], before: StatedPlaces
) -> list[Note]:
    gone: dict[Path, list[Path]] = defaultdict(list)
    new: dict[Path, list[Add]] = defaultdict(list)
    for edit in intent:
        if isinstance(edit, Remove) and edit.path in before.items:
            gone[Path(edit.path.steps[:-1])].append(edit.path)
        elif isinstance(edit, Add):
            new[edit.path].append(edit)
    notes: list[Note] = []
    for at, removed in gone.items():
        added = new.get(at, [])
        if len(removed) != 1 or len(added) != 1:
            continue
        place = place_at(root, base, at, before.scope)
        if place is None or not _renames(place.node):
            continue
        key = key_of(place, added[0].item, before.scope)
        if key is None or at.child(ItemStep(key)) in before.items:
            continue
        step = removed[0].steps[-1]
        was = key_text(step.key) if isinstance(step, ItemStep) else None
        if was is not None:
            notes.append(Note(removed[0], "likely_rename", (was, key_text(key))))
    return notes


def _key_sets(
    root: Object, base: Json, intent: tuple[Edit, ...], after: StatedPlaces
) -> tuple[Set, ...]:
    """A key Set for each stated rename the diff gave as a remove and an add."""
    removed = {e.path for e in intent if isinstance(e, Remove)}
    added = [e for e in intent if isinstance(e, Add)]
    sets: list[Set] = []
    for new, old in (*after.renames, *after.formerly):
        at, was, now = Path(old.steps[:-1]), old.steps[-1], new.steps[-1]
        if old not in removed or Path(new.steps[:-1]) != at:
            continue
        if not isinstance(was, ItemStep) or not isinstance(now, ItemStep):
            continue
        place = place_at(root, base, at, after.scope)
        if place is None or not _renames(place.node):
            continue
        chains = key_fields(place)
        if chains is None or len(chains) != 1:
            continue
        keys = [key_of(place, e.item, after.scope) for e in added if e.path == at]
        if key_text(now.key) not in {key_text(k) for k in keys if k is not None}:
            continue
        key = Path((*old.steps, *(FieldStep(f.wire) for f in chains[0])))
        sets.append(Set(key, cast("Json", was.key), cast("Json", now.key)))
    return tuple(sets)


def _release_appended_lists(  # noqa: PLR0913 (the three-way values and their existing edits)
    root: Object,
    base: Json,
    now: Json,
    goal: Json,
    *,
    held: StatedPlaces,
    stating: StatedPlaces,
    intent: tuple[Edit, ...],
    drift: tuple[Edit, ...],
) -> tuple[Edit, ...]:
    """Release an omitted positional list against its stored items."""
    candidates = dict.fromkeys(
        edit.path
        for edit in drift
        if isinstance(edit, Add) and edit.path in held.list_values
    )
    if not candidates:
        return intent
    prior = Locator(root, base, held.scope)
    current, wanted = Locator(root, now, held.scope), Locator(root, goal, held.scope)
    released: dict[Path, tuple[Remove, ...]] = {}
    for path in candidates:
        if stating.says(path) or any(_at_or_under(p, path) for p in stating.lists):
            continue
        place = current.place_at(path)
        if (
            place is None
            or not isinstance(place.node, List)
            or not isinstance(place.node.identity, Positional)
        ):
            continue
        before = prior.value_at(path)
        old, new = current.value_at(path), wanted.value_at(path)
        if not is_list(before) or not is_list(old) or not is_list(new):
            continue
        end = len(before)
        if not 0 < end < len(old):
            continue
        if diff_at(place, before, old[:end], held.scope):
            continue
        if diff_at(place, old[end:], new, held.scope):
            continue
        released[path] = tuple(
            Remove(path.child(AtStep(i)), before[i]) for i in reversed(range(end))
        )
    if not released:
        return intent
    return (
        *(
            edit
            for edit in intent
            if not any(_at_or_under(edit.path, path) for path in released)
        ),
        *(edit for edits in released.values() for edit in edits),
    )


def refuse_redundant(after: Json, owns: Owns, resets: Owns, *, enforce: bool) -> None:
    """Refuse the options a complete document already says."""
    if not is_complete(after):
        return
    for option, given in (("owns", bool(owns)), ("resets", bool(resets))):
        if given:
            raise DocumentError(Path(), "complete_redundant", _redundant(option))
    if not enforce:
        raise DocumentError(Path(), "complete_redundant", _redundant("enforce"))


def _redundant(option: str) -> dict[str, Json]:
    return {"option": option, "why": COMPLETE_REDUNDANT}


def three_way(  # noqa: PLR0913 (the three documents, what is owned, the context)
    root: Object,
    before: Json | None,
    after: Json,
    now: Json,
    *,
    owns: Owns = (),
    resets: Owns = (),
    enforce: bool = True,
    ctx: Context = NO_CONTEXT,
    complete_at: CompleteAt = (None, None),
) -> Change:
    """Read a document against the one applied before it and what is stored now."""
    refuse_redundant(after, owns, resets, enforce=enforce)
    scope = ctx.scope
    was = {} if before is None else before
    ids = _Ids(ctx)
    items, was_items = complete_at
    try:
        read = read_document(
            root,
            was,
            now,
            ctx=replace(ctx, new_id=ids.record),
            applied=True,
            complete_at=was_items,
        )
        held = stated(root, was, now, scope, names=ctx.names, profile=ctx.profile)
    except DocumentError as error:
        data = {**error.data, "document": "before"}
        raise DocumentError(error.path, error.rule, data) from error
    base = read.value
    places = (
        *owns,
        *(
            ()
            if is_complete(after)
            else (
                OwnedPlace(p)
                for p in held.owned
                if items is None or not any(within(p, at) for at in items)
            )
        ),
        *reset_places(root, now, resets, scope),
    )
    goal = read_document(
        root,
        after,
        now,
        owns=places,
        ctx=replace(ctx, new_id=ids.replay),
        complete_at=items,
    )
    intent = plan_edits(root, base, goal, scope)
    stating = stated(root, after, now, scope, names=ctx.names, profile=ctx.profile)
    _check_profile_given(root, _left_out(held, stating), now, goal.value, ctx)
    keys = _key_sets(root, base, intent, stating)
    if keys:
        intent = (*keys, *plan_edits(root, apply(root, keys, base, scope), goal, scope))
    drift = diff(root, base, now, scope)
    intent = _release_appended_lists(
        root,
        base,
        now,
        goal.value,
        held=held,
        stating=stating,
        intent=intent,
        drift=drift,
    )
    patterns = tuple(o for o in owns if isinstance(o, OwnedPattern))
    exact = _exact(patterns, stating.list_values, intent)
    partial, clashes = apply_checked(
        root,
        intent,
        now,
        scope,
        drift=drift,
        exact=exact,
        unplaced=tuple(stating.unpositioned),
    )
    reverting: tuple[Edit, ...] = ()
    payload = now
    if not clashes:
        reverting = tuple(
            edit
            for edit in diff(root, partial, goal.value, scope)
            if any(covers(p, edit.path) for p in patterns)
            or any(_at_or_under(edit.path, at) for at in exact)
            or (enforce and _stated_edit(root, partial, edit, stating))
        )
        payload = apply(root, reverting, partial, scope)
    again = (n for n in read.notes if n.rule == "not_idempotent")
    notes = (
        *dict.fromkeys((*goal.notes, *again)),
        *_likely_renames(root, base, intent, held),
    )
    return Change(
        intent, drift, reverting, clashes, payload, notes, two_way=before is None
    )
