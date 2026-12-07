from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from typing import Literal, final, override

from pyvelo.engine.diff import (
    Add,
    Edit,
    EditError,
    Locator,
    Move,
    Remove,
    Replace,
    Set,
    diff,
    diff_at,
    judge_each,
    rename_of,
)
from pyvelo.engine.json import Absent, Json, copy_json, is_dict, is_list, same_json
from pyvelo.engine.normalize import is_owned, is_readded, own_order
from pyvelo.engine.pairing import key_of, pair_items, value_at
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Place, Scope, item_place, object_children, variant
from pyvelo.engine.schema import List, Object
from pyvelo.engine.secrets import is_secret, masked, masked_at
from pyvelo.engine.writing import document


def _shown(edits: tuple[Edit, ...]) -> str:
    return repr(tuple(f"{type(edit).__name__} {edit.path}" for edit in edits))


@dataclass(frozen=True, slots=True)
class ReferenceLoss:
    """A reference change to retry from the original module document."""

    path: Path
    action: Literal["add", "remove"]


@dataclass(frozen=True, slots=True, repr=False)
class Checked:
    held: tuple[Edit, ...]
    left_out: tuple[Edit, ...]
    lost: tuple[Edit, ...]
    server: tuple[Edit, ...]
    reference_losses: tuple[ReferenceLoss, ...] = field(default=(), kw_only=True)
    added_item_returned: bool = field(default=False, compare=False, kw_only=True)

    @property
    def ok(self) -> bool:
        return not (self.lost or self.reference_losses)

    @override
    def __repr__(self) -> str:
        return (
            f"Checked(held={_shown(self.held)}, left_out={_shown(self.left_out)},"
            f" lost={_shown(self.lost)}, server={_shown(self.server)},"
            f" reference_losses={self.reference_losses})"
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
    _positions: dict[Path, dict[int, int]]

    def __init__(self, root: Object, sent: Json, scope: Scope) -> None:
        self.locator = Locator(root, sent, scope)
        self.scope = scope
        self._positions = {}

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

    def placement(self, edit: Add | Move) -> tuple[Path, ItemStep] | None:
        if isinstance(edit, Add):
            item = self.concerns(edit)
            if item != edit.path and isinstance(step := item.steps[-1], ItemStep):
                return edit.path, step
        elif isinstance(step := edit.path.steps[-1], ItemStep):
            return Path(edit.path.steps[:-1]), step
        return None

    def placed(
        self, stored: Locator, edit: Add | Move, at: tuple[Path, ItemStep]
    ) -> bool:
        listing, step = at
        place, items = stored.place_at(listing), stored.value_at(listing)
        if place is None or not is_list(items):
            return False
        index = stored.index(place, items, step)
        if index is None:
            return False
        if isinstance(edit, Add) and own_order(place):
            return True
        if isinstance(edit.after, ItemStep):
            anchor = stored.index(place, items, edit.after)
            if anchor is None or anchor >= index:
                return False
        sent = self.locator.value_at(listing)
        if (
            not is_list(sent)
            or (intended := self.locator.index(place, sent, step)) is None
        ):
            return False
        positions = self.positions(place, sent, stored, items)
        # Every surviving peer bounds the placement. Newly inserted items
        # have no position in the sent list.
        return all(
            held < index if peer < intended else held > index
            for peer, held in positions.items()
            if peer != intended
        )

    def positions(
        self, place: Place, sent: list[Json], stored: Locator, items: list[Json]
    ) -> dict[int, int]:
        if place.path not in self._positions:
            keys = self.locator.keys(place, sent)
            steps = [keys.step(sent, i) for i in range(len(sent))]
            found = {
                i: index
                for i, step in enumerate(steps)
                if isinstance(step, ItemStep)
                and (index := stored.index(place, items, step)) is not None
            }
            if any(isinstance(step, AtStep) for step in steps):
                found.update(
                    (i, j)
                    for i, j in pair_items(place, sent, items, self.scope).pairs
                    if isinstance(steps[i], AtStep)
                )
            self._positions[place.path] = found
        return self._positions[place.path]

    def missing_move(self, edit: Move) -> bool:
        step = edit.path.steps[-1]
        if not isinstance(step, ItemStep):
            return False
        listing = Path(edit.path.steps[:-1])
        place, items = self.locator.place_at(listing), self.locator.value_at(listing)
        return (
            place is not None
            and isinstance(place.node, List)
            and is_list(items)
            and not self.locator.keys(place, items).holding(items, step.key)
        )

    def shown(self, edit: Edit) -> Edit:
        """*edit* with each secret value in it masked."""
        if isinstance(edit, Move) and isinstance(edit.item, Absent):
            return edit
        holder = edit.path if isinstance(edit, Add) else Path(edit.path.steps[:-1])
        found = [
            self.at(Path(holder.steps[:depth]))
            for depth in range(len(holder.steps) + 1)
        ]
        secret = any(p is not None and is_secret(p.field) for p in found)
        outer = found[-1]
        if isinstance(edit, Add | Remove | Move):
            if outer is None or isinstance(edit.item, Absent):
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

    def item_of(self, edit: Edit) -> Path | None:
        """The item an Add or a Remove reaches by a unique key, else its list."""
        listing = _list_of(edit)
        if listing is None or not isinstance(edit, Add | Remove):
            return None
        place, items = self.locator.place_at(listing), self.locator.value_at(listing)
        if place is None or not isinstance(place.node, List) or not is_list(items):
            return None
        key = key_of(place, edit.item, self.scope)
        if key is None:
            return None
        if self.locator.keys(place, items).find(items, key) is None:
            return listing
        return listing.child(ItemStep(key))

    def replaced(self, edits: Sequence[Edit]) -> set[Path]:
        """The items one write removes and adds again under the same key."""
        added = {self.item_of(edit) for edit in edits if isinstance(edit, Add)}
        removed = {self.item_of(edit) for edit in edits if isinstance(edit, Remove)}
        return {item for item in added & removed if item is not None}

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


def _replacing(places: _Places, edit: Edit, replaced: set[Path]) -> Path | None:
    item = places.item_of(edit)
    return item if item in replaced else None


def _shifted(edit: Edit, groups: set[Path]) -> Path | None:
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


def _followed(
    places: _Places, answer: _Places, edits: Sequence[Edit]
) -> tuple[Edit, ...]:
    renames: list[tuple[Path, Path]] = []
    for edit in edits:
        found = rename_of(edit, places.locator.place_at)
        if (
            found is not None
            and isinstance(answer.locator.value_at(found[0]), Absent)
            and not isinstance(answer.locator.value_at(found[1]), Absent)
        ):
            renames.append(found)
    if not renames:
        return tuple(edits)
    followed: list[Edit] = []
    for edit in edits:
        renamed = next(
            (
                Path((*new.steps, *edit.path.steps[len(item.steps) :]))
                for item, new in renames
                if _prefix(item, edit.path)
            ),
            None,
        )
        followed.append(edit if renamed is None else replace(edit, path=renamed))
    return tuple(followed)


def followed(
    root: Object, edits: Sequence[Edit], sent: Json, stored: Json, scope: Scope
) -> tuple[Edit, ...]:
    """The edits stated at the key each rename the VCO stored gave their item."""
    return _followed(_Places(root, sent, scope), _Places(root, stored, scope), edits)


def check(
    root: Object, edits: Sequence[Edit], sent: Json, stored: Json, scope: Scope
) -> Checked:
    places = _Places(root, sent, scope)
    answer = _Places(root, stored, scope)
    restated = _followed(places, answer, edits)
    replaced = places.replaced(restated)
    whole = [
        places.unkeyed(edit) or _replacing(places, edit, replaced) for edit in restated
    ]
    groups = {listing for listing in whole if listing is not None}
    lists = [
        listing if listing is not None else _shifted(edit, groups)
        for edit, listing in zip(restated, whole, strict=True)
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
    moves = {i for i, edit in enumerate(restated) if isinstance(edit, Move)}
    judged = judge_each(root, restated, stored, scope, unplaced | moves)
    added_item_returned = False
    for original, edit, verdict, listing in zip(
        edits, restated, judged, lists, strict=True
    ):
        if listing is not None:
            stands = not any(_overlap(listing, path) for path in reached)
        elif (
            isinstance(edit, Add | Move)
            and (placement := places.placement(edit)) is not None
        ):
            stands = (isinstance(edit, Move) or verdict) and places.placed(
                answer.locator, edit, placement
            )
            if isinstance(edit, Add) and verdict and not stands:
                parent, step = placement
                if not isinstance(answer.locator.value_at(parent.child(step)), Absent):
                    added_item_returned = True
        else:
            stands = verdict
        if not stands:
            lost.append(_lost_edit(places, answer, edit) if listing is None else edit)
        elif _owns(places, root, stored, edit):
            left_out.append(original)
        else:
            held.append(original)
    server = tuple(
        change
        for change, path in zip(changes, reached, strict=True)
        if not _readded(places, change)
        and not any(
            _overlap(listing, path)
            if listing is not None
            else places.related(change, edit)
            for edit, listing in zip(restated, lists, strict=True)
        )
    )
    return Checked(
        tuple(held),
        tuple(left_out),
        tuple(places.shown(edit) for edit in lost),
        tuple(places.shown(change) for change in server),
        added_item_returned=added_item_returned,
    )


def _lost_edit(sent: _Places, stored: _Places, edit: Edit) -> Edit:
    if isinstance(edit, Move) and stored.missing_move(edit):
        return replace(edit, item=sent.locator.value_at(edit.path))
    return edit


def redo(root: Object, lost: Sequence[Edit], stored: Json, scope: Scope) -> Json:
    places = _Places(root, copy_json(stored), scope)
    work = places.locator
    missing_moves = {
        edit.path
        for edit in lost
        if isinstance(edit, Move) and isinstance(work.value_at(edit.path), Absent)
    }
    # A rebuilt item already contains the intended values of its descendant edits.
    remaining = (
        edit
        for edit in lost
        if not any(
            _prefix(path, edit.path)
            and (path != edit.path or not isinstance(edit, Move))
            for path in missing_moves
        )
    )
    edits: list[Edit] = []
    for lost_edit in remaining:
        edit = lost_edit
        if isinstance(edit, Add):
            path = places.concerns(edit)
            place = work.place_at(path) if path != edit.path else None
            if place is not None and not isinstance(
                held := work.value_at(path), Absent
            ):
                wanted = _adopted(place, edit.item, held, scope)
                for change in diff_at(place, held, wanted, scope):
                    work.change(change)
                    edits.append(change)
                listing = work.place_at(edit.path)
                if listing is not None and own_order(listing):
                    continue
                edit = Move(path, edit.after)
        elif isinstance(edit, Move) and isinstance(work.value_at(edit.path), Absent):
            if isinstance(edit.item, Absent) or not places.missing_move(edit):
                continue
            edit = Add(Path(edit.path.steps[:-1]), edit.item, edit.after)
        try:
            work.change(edit)
        except EditError:
            if isinstance(edit, Add | Move):
                continue
            raise
        edits.append(edit)
    return masked(root, document(root, edits, stored, scope), scope)
