from collections.abc import Sequence
from dataclasses import dataclass, replace
from typing import final, override

from pyvelo.engine.diff import (
    Add,
    Edit,
    Locator,
    Move,
    Remove,
    Replace,
    Set,
    diff,
    diff_at,
    judge_each,
)
from pyvelo.engine.json import Absent, Json, is_dict, same_json
from pyvelo.engine.normalize import is_owned, is_readded
from pyvelo.engine.pairing import key_of, value_at
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Place, Scope, item_place, object_children, variant
from pyvelo.engine.schema import List, Object
from pyvelo.engine.secrets import is_secret, masked, masked_at
from pyvelo.engine.writing import document


def _shown(edits: tuple[Edit, ...]) -> str:
    return repr(tuple(f"{type(edit).__name__} {edit.path}" for edit in edits))


@dataclass(frozen=True, slots=True, repr=False)
class Checked:
    held: tuple[Edit, ...]
    left_out: tuple[Edit, ...]
    lost: tuple[Edit, ...]
    server: tuple[Edit, ...]

    @property
    def ok(self) -> bool:
        return not self.lost

    @override
    def __repr__(self) -> str:
        return (
            f"Checked(held={_shown(self.held)}, left_out={_shown(self.left_out)},"
            f" lost={_shown(self.lost)}, server={_shown(self.server)})"
        )


def _prefix(outer: Path, inner: Path) -> bool:
    return inner.steps[: len(outer.steps)] == outer.steps


def _overlap(a: Path, b: Path) -> bool:
    return _prefix(a, b) or _prefix(b, a)


def _list_of(edit: Edit) -> Path | None:
    match edit:
        case Add():
            return edit.path
        case Move() | Remove():
            return Path(edit.path.steps[:-1])
        case _:
            return None


@final
class _Places:
    locator: Locator
    scope: Scope

    def __init__(self, root: Object, sent: Json, scope: Scope) -> None:
        self.locator = Locator(root, sent, scope)
        self.scope = scope

    def at(self, path: Path) -> Place | None:
        place = self.locator.place_at(path)
        if place is not None or not path.steps:
            return place
        step = path.steps[-1]
        parent = self.locator.place_at(Path(path.steps[:-1]))
        if parent is None or not isinstance(step, FieldStep):
            return None
        for _, child in object_children(parent, {step.wire: None}):
            return Place(path, child.node, child.field)
        return None

    def shown(self, edit: Edit) -> Edit:
        """*edit* with each secret value in it masked."""
        if isinstance(edit, Move):
            return edit
        holder = edit.path if isinstance(edit, Add) else Path(edit.path.steps[:-1])
        found = [
            self.at(Path(holder.steps[:depth]))
            for depth in range(len(holder.steps) + 1)
        ]
        secret = any(p is not None and is_secret(p.field) for p in found)
        outer = found[-1]
        if isinstance(edit, Add | Remove):
            if outer is None:
                return edit
            item = masked_at(outer, [edit.item], secret=secret)
            return replace(edit, item=item[0] if isinstance(item, list) else item)
        place = self.at(edit.path)
        if place is None:
            return edit
        secret = secret or is_secret(place.field)
        return replace(
            edit,
            before=masked_at(place, edit.before, secret=secret),
            after=masked_at(place, edit.after, secret=secret),
        )

    def unkeyed(self, edit: Edit) -> Path | None:
        match edit:
            case Move() | Remove() if isinstance(edit.path.steps[-1], AtStep):
                return Path(edit.path.steps[:-1])
            case Add():
                place = self.locator.place_at(edit.path)
                if (
                    place is not None
                    and isinstance(place.node, List)
                    and key_of(place, edit.item, self.scope) is None
                ):
                    return edit.path
            case _:
                pass
        return None

    def concerns(self, change: Edit) -> Path:
        """The path a change reaches: a keyed item's own place for an Add."""
        if not isinstance(change, Add):
            return change.path
        place = self.locator.place_at(change.path)
        if place is None or not isinstance(place.node, List):
            return change.path
        key = key_of(place, change.item, self.scope)
        return change.path if key is None else change.path.child(ItemStep(key))

    def alike(self, listing: Path, a: Json, b: Json) -> bool:
        if same_json(a, b):
            return True
        place = self.locator.place_at(listing)
        if place is None:
            return False
        found = key_of(place, a, self.scope)
        return found is not None and found == key_of(place, b, self.scope)

    def same_item(self, listing: Path, a: Edit, b: Edit) -> bool:
        if isinstance(a, Move) and isinstance(b, Move):
            return True
        if not isinstance(a, Add | Remove) or not isinstance(b, Add | Remove):
            return False
        if isinstance(a, Remove) and isinstance(b, Remove) and a.path == b.path:
            return True
        return self.alike(listing, a.item, b.item)

    def related(self, a: Edit, b: Edit) -> bool:
        listed_a, listed_b = _list_of(a), _list_of(b)
        if listed_a is None and listed_b is None:
            return _overlap(a.path, b.path)
        if listed_a is None:
            return _across(a, b)
        if listed_b is None:
            return _across(b, a)
        return listed_a == listed_b and self.same_item(listed_a, a, b)


def _adopted(place: Place, old: Json, new: Json, scope: Scope) -> Json:
    chosen = variant(place, old)
    if chosen is None or not isinstance(chosen.node, Object):
        return old
    if not is_dict(old) or not is_dict(new):
        return old
    out = dict(old)
    for key, child in object_children(chosen, {**new, **old}):
        if is_owned(child, scope):
            if key in new:
                out[key] = new[key]
            else:
                _ = out.pop(key, None)
        elif key in old and key in new:
            out[key] = _adopted(child, old[key], new[key], scope)
    return out


def _settled(places: _Places, changes: Sequence[Edit]) -> list[Edit]:
    adds = [c for c in changes if isinstance(c, Add)]
    twins: dict[int, tuple[Place, Add]] = {}
    for change in changes:
        if not isinstance(change, Remove):
            continue
        step = change.path.steps[-1]
        listing = Path(change.path.steps[:-1])
        parent = places.locator.place_at(listing)
        if parent is None or not isinstance(step, ItemStep | AtStep):
            continue
        twin = next(
            (
                a
                for a in adds
                if a.path == listing and places.alike(listing, change.item, a.item)
            ),
            None,
        )
        if twin is not None:
            adds.remove(twin)
            twins[id(change)] = (item_place(parent, step), twin)
    paired = {id(twin) for _, twin in twins.values()}
    settled: list[Edit] = []
    for change in changes:
        found = twins.get(id(change))
        if found is not None and isinstance(change, Remove):
            place, twin = found
            aligned = _adopted(place, change.item, twin.item, places.scope)
            settled.extend(diff_at(place, aligned, twin.item, places.scope))
        elif id(change) not in paired:
            settled.append(change)
    return settled


def _shifted(edit: Edit, groups: set[Path]) -> Path | None:
    if not isinstance(edit, Set | Replace):
        return None
    return next(
        (
            group
            for group in groups
            if len(edit.path.steps) > len(group.steps)
            and _prefix(group, edit.path)
            and isinstance(edit.path.steps[len(group.steps)], AtStep)
        ),
        None,
    )


def _across(value: Edit, other: Edit) -> bool:
    if isinstance(other, Remove):
        return _overlap(value.path, other.path)
    return not isinstance(other, Move) and _prefix(value.path, other.path)


def _owns(places: _Places, root: Object, stored: Json, edit: Edit) -> bool:
    if not isinstance(edit, Set | Replace):
        return False
    place = places.at(edit.path)
    if place is None:
        return False
    now = value_at(root, stored, edit.path, scope=places.scope)
    if is_owned(place, places.scope):
        return isinstance(now, Absent) != isinstance(edit.after, Absent) or (
            not isinstance(now, Absent) and not same_json(now, edit.after)
        )
    return (
        isinstance(edit.after, Absent)
        and not isinstance(now, Absent)
        and is_readded(place, places.scope)
    )


def _readded(places: _Places, change: Edit) -> bool:
    if not isinstance(change, Set) or not isinstance(change.before, Absent):
        return False
    place = places.at(change.path)
    return place is not None and is_readded(place, places.scope)


def check(
    root: Object, edits: Sequence[Edit], sent: Json, stored: Json, scope: Scope
) -> Checked:
    places = _Places(root, sent, scope)
    unkeyed = [places.unkeyed(edit) for edit in edits]
    groups = {listing for listing in unkeyed if listing is not None}
    lists = [
        listing if listing is not None else _shifted(edit, groups)
        for edit, listing in zip(edits, unkeyed, strict=True)
    ]
    unplaced = frozenset(i for i, listing in enumerate(lists) if listing is not None)
    changes = (
        []
        if same_json(sent, stored)
        else _settled(places, diff(root, sent, stored, scope))
    )
    reached = [places.concerns(change) for change in changes]
    held: list[Edit] = []
    left_out: list[Edit] = []
    lost: list[Edit] = []
    judged = judge_each(root, edits, stored, scope, unplaced)
    for edit, verdict, listing in zip(edits, judged, lists, strict=True):
        if listing is None:
            stands = verdict
        else:
            stands = not any(_overlap(listing, path) for path in reached)
        if not stands:
            lost.append(edit)
        elif _owns(places, root, stored, edit):
            left_out.append(edit)
        else:
            held.append(edit)
    server = tuple(
        change
        for change, path in zip(changes, reached, strict=True)
        if not _readded(places, change)
        and not any(
            _overlap(listing, path)
            if listing is not None
            else places.related(change, edit)
            for edit, listing in zip(edits, lists, strict=True)
        )
    )
    return Checked(
        tuple(held),
        tuple(left_out),
        tuple(places.shown(edit) for edit in lost),
        tuple(places.shown(change) for change in server),
    )


def redo(root: Object, lost: Sequence[Edit], stored: Json, scope: Scope) -> Json:
    return masked(root, document(root, lost, stored, scope), scope)
