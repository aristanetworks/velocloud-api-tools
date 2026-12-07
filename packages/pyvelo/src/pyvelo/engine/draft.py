import contextlib
from collections.abc import Callable, Generator, Mapping
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import cast, final

from pyvelo.engine import choices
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
    differs,
)
from pyvelo.engine.grammar import check_written, is_exact, selector_step
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    copy_json,
    is_dict,
    is_list,
    same_json,
)
from pyvelo.engine.layers import (
    counterpart,
    group_copy,
    group_of,
    inherit,
    inherits_here,
    is_local,
    is_marker,
    localize_base,
    make_local,
    null_reads_as,
    profile_counterpart,
    refused_at,
    runs_as,
    runs_local,
)
from pyvelo.engine.normalize import strip_owned
from pyvelo.engine.pairing import (
    ListKeys,
    alt_fields,
    alt_of,
    key_fields,
    key_of,
    pairs_alone,
)
from pyvelo.engine.parsed import Fields
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path, Step
from pyvelo.engine.places import Layer, Place, Scope, entry_place, item_place
from pyvelo.engine.reading import read_added, read_field, read_item
from pyvelo.engine.records import MARKER_STATED, Context, DocumentError
from pyvelo.engine.schema import (
    BaseModel,
    Field,
    FieldValueError,
    Group,
    List,
    Map,
    Object,
    field_json,
    item_json,
    module_of,
    schema_of,
)
from pyvelo.engine.secrets import HeldSecrets, is_secret, referenced
from pyvelo.engine.templates import (
    family_change_of,
    family_changed,
    held_at,
    held_family,
)
from pyvelo.engine.validate import item_violations
from pyvelo.engine.views import (
    At,
    ListNode,
    MapNode,
    Unit,
    Write,
    field_at,
    held,
    list_keys,
    node,
    node_at,
    profile_view,
    unit_of,
    value_of,
)
from pyvelo.engine.writing import document, removal, written_field, written_value


class DraftClosed(RuntimeError):  # noqa: N818 (named for what happened, as the API reads)
    def __init__(self) -> None:
        super().__init__("the edit(...) block this came from has ended")


@dataclass(frozen=True, slots=True)
class UnitKey:
    module: str
    layer: Layer | None


def _written(at: At, name: str) -> Field:
    field = _field(cast("Object", at.place.node), name)
    if is_marker(field):
        raise DocumentError(
            at.place.path.child(FieldStep(field.wire)),
            "marker_stated",
            {"why": MARKER_STATED},
        )
    return field


def _field(obj: Object, name: str) -> Field:
    try:
        return obj.field(name)
    except KeyError:
        raise AttributeError(f"{obj.cls.__name__} has no field {name!r}") from None


def _dumped(path: Path, dump: Callable[[object], Json], value: object) -> Json:
    if node_at(value) is not None:
        value = value_of(value)
    try:
        return dump(value)
    except FieldValueError as error:
        found: list[Json] = [
            {"loc": list(loc), "type": kind} for loc, kind in error.errors
        ]
        raise DocumentError(path, "invalid", {"errors": found}) from None


def _copy(found: object) -> object:
    return value_of(found) if node_at(found) is not None else found


def _one_anchor(*given: object) -> None:
    if sum(1 for g in given if g is not None and g is not False) > 1:
        raise TypeError("give at most one of before, after, first or last")


class _Stale(Exception):  # noqa: N818 (internal signal, never raised out of the draft)
    pass


@dataclass(slots=True, eq=False)
class _Anchor:
    """An item or map entry, found by the identity of its object in the copy."""

    parent: "_Anchor | None"
    holder: tuple[FieldStep | EntryStep, ...]
    place: Place
    profile: Callable[[], Value]
    item: Json
    key: str | int | None
    path: tuple[Step, ...] | None
    depth: int
    hint: int
    version: int


def _moved(path: Path, depth: int, prefix: tuple[Step, ...]) -> Path:
    return Path((*prefix[: min(len(path.steps), depth)], *path.steps[depth:]))


def _rebased(at: At, depth: int, prefix: tuple[Step, ...]) -> At:
    locked = (
        None
        if at.locked is None
        else (_moved(at.locked[0], depth, prefix), at.locked[1])
    )
    return replace(
        at,
        place=replace(at.place, path=_moved(at.place.path, depth, prefix)),
        defaults=tuple((_moved(p, depth, prefix), d) for p, d in at.defaults),
        locked=locked,
    )


def _paired(default: Json, placed: Json, found: dict[int, Json]) -> None:
    if is_dict(default) and is_dict(placed):
        found[id(default)] = placed
        for key, value in default.items():
            if key in placed:
                _paired(value, placed[key], found)
    elif is_list(default) and is_list(placed) and len(default) == len(placed):
        found[id(default)] = placed
        for value, held in zip(default, placed, strict=True):
            _paired(value, held, found)


def _origins(stored: Json, working: Json, found: dict[int, tuple[Json, Json]]) -> None:
    if is_dict(stored) and is_dict(working):
        for key, value in stored.items():
            if key in working:
                _origins(value, working[key], found)
    elif is_list(stored) and is_list(working):
        for held, copied in zip(stored, working, strict=True):
            found[id(copied)] = (copied, held)
            _origins(held, copied, found)


type _Made = tuple[int | None, tuple[Step, ...]]


def _stale(path: Path) -> DocumentError:
    return DocumentError(path, "no_item", {"stale": True})


@dataclass(frozen=True, slots=True)
class _Owned:
    at: At
    field: Field
    old: Value
    profile: Value


def _same(a: Value, b: Value) -> bool:
    if isinstance(a, Absent) or isinstance(b, Absent):
        return isinstance(a, Absent) and isinstance(b, Absent)
    return same_json(a, b)


def _no_pin(path: Path) -> DocumentError:
    return DocumentError(path, "not_expressible", {"kind": "a_pin_with_no_value"})


def _refuse_held(
    place: Place,
    scope: Scope,
    item: Json,
    held_by: tuple[list[Json], ListKeys],
    skip: int = -1,
) -> None:
    items, index = held_by
    key, alt = key_of(place, item, scope), alt_of(place, item, scope)
    for named, by_alt in ((key, False), (alt, True)):
        if named is None:
            continue
        if any(i != skip for i in index.holding(items, named, by_alt=by_alt)):
            raise DocumentError(place.path.child(ItemStep(named)), "exists")


@final
class _Unit:
    __slots__ = (
        "copies",
        "ctx",
        "draft",
        "fresh",
        "locator",
        "made",
        "origins",
        "pins",
        "raw",
        "read",
        "replaced",
        "stored",
        "touched",
        "unit",
        "version",
    )

    def __init__(self, draft: "Draft", unit: Unit, raw: Json, ctx: Context) -> None:
        self.draft: Draft = draft
        self.unit: Unit = unit
        self.ctx: Context = replace(ctx, scope=unit.scope, profile=unit.profile())
        self.raw: Json = raw
        self.stored: Locator = Locator(unit.root, raw, unit.scope)
        self.locator: Locator = self.stored
        self.touched: bool = False
        self.copies: dict[int, Json] = {}
        self.origins: dict[int, tuple[Json, Json]] = {}
        self.replaced: list[Json] = []
        self.version: int = 0
        self.read: dict[Path, Value] = {}
        self.made: dict[_Made, tuple[Json, dict[int, Json]]] = {}
        self.pins: list[At] = []
        self.fresh: set[int] = set()

    def now(self, found: Json) -> Json:
        """*found* as the working copy holds it now: copied or completed."""
        while (later := self.copies.get(id(found), found)) is not found:
            found = later
        return found

    def current(self, at: At) -> At:
        self.draft.ensure_open()
        anchor = at.anchor
        if isinstance(anchor, _Anchor):
            try:
                prefix = self.found(anchor)
            except _Stale:
                raise _stale(at.place.path) from None
            if at.place.path.steps[: anchor.depth] != prefix:
                at = _rebased(at, anchor.depth, prefix)
        if at.stored and isinstance(self.json_at(at.place.path), Absent):
            raise _stale(at.place.path)
        if at.defaults and not isinstance(at.default, Absent):
            self.check_defaulted(at)
        return at

    def made_key(self, at: At, path: Path) -> _Made:
        anchor = at.anchor if isinstance(at.anchor, _Anchor) else None
        if anchor is None:
            return None, path.steps
        anchor.item = self.now(anchor.item)
        return id(anchor.item), path.steps[anchor.depth :]

    def check_defaulted(self, at: At) -> None:
        made = self.made.get(self.made_key(at, at.defaults[0][0]))
        if made is None:
            return
        found = self.json_at(at.place.path)
        real = made[1].get(id(at.default))
        if isinstance(found, Absent) or (real is not None and found is not real):
            raise _stale(at.place.path)

    def created(self, at: At, path: Path, default: Json | None) -> None:
        anchor = at.anchor if isinstance(at.anchor, _Anchor) else None
        found: dict[int, Json] = {}
        if default is not None:
            _paired(default, cast("Json", self.locator.value_at(path)), found)
        key = self.made_key(at, path)
        self.made[key] = (None if anchor is None else anchor.item, found)

    def found(self, anchor: _Anchor) -> tuple[Step, ...]:
        if anchor.version == self.version:
            if anchor.path is None:
                raise _Stale
            return anchor.path
        anchor.version, anchor.path = self.version, None
        anchor.item = self.now(anchor.item)
        if anchor.parent is None:
            base, holder = (), self.locator.value
        else:
            base, holder = self.found(anchor.parent), anchor.parent.item
        for step in anchor.holder:
            key = step.wire if isinstance(step, FieldStep) else str(step.key)
            if not is_dict(holder) or key not in holder:
                raise _Stale
            holder = holder[key]
        anchor.path = (*base, *anchor.holder, self.step(anchor, holder))
        return anchor.path

    def step(self, anchor: _Anchor, holder: Json) -> Step:
        if anchor.key is not None:
            if not is_dict(holder) or holder.get(str(anchor.key)) is not anchor.item:
                raise _Stale
            return EntryStep(anchor.key)
        index = (
            self.locator.position(holder, anchor.item, anchor.hint)
            if is_list(holder)
            else None
        )
        if index is None or not is_list(holder):
            raise _Stale
        anchor.hint = index
        return self.locator.keys(anchor.place, holder).step(holder, index)

    def anchor(self, parent: At, child: At, item: Json, index: int) -> At:
        if not (is_dict(item) or is_list(item)):
            return child
        above = parent.anchor if isinstance(parent.anchor, _Anchor) else None
        holder = parent.place.path.steps[0 if above is None else above.depth :]
        steps = [s for s in holder if isinstance(s, FieldStep | EntryStep)]
        if len(steps) != len(holder):
            return child
        last = child.place.path.steps[-1]
        key = last.key if isinstance(last, EntryStep) else None
        path = child.place.path.steps
        made = _Anchor(
            parent=above,
            holder=tuple(steps),
            place=parent.place,
            profile=parent.profile,
            item=item,
            key=key,
            path=path,
            depth=len(path),
            hint=index,
            version=self.version,
        )
        return replace(child, anchor=made)

    def index_of(self, items: list[Json], item: Json, hint: int) -> int | None:
        self.draft.ensure_open()
        return self.locator.position(items, self.now(item), hint)

    def json_at(self, path: Path) -> Value:
        self.draft.ensure_open()
        found = self.read.get(path, self)
        if found is self:
            found = self.read[path] = self.locator.value_at(path)
        return cast("Value", found)

    def keys(self, place: Place, path: Path) -> ListKeys:
        items = self.json_at(path)
        if is_list(items):
            return self.locator.keys(place, items)
        return ListKeys(place, [], self.unit.scope)

    def working(self) -> Json:
        return self.locator.value

    def stored_at(self, path: Path) -> Value:
        """The stored value the working value at *path* was copied from."""
        if not self.touched:
            return self.stored.value_at(path)
        steps: list[Step] = []
        for depth, step in enumerate(path.steps):
            if not isinstance(step, ItemStep | AtStep):
                steps.append(step)
                continue
            found = self.locator.value_at(Path(path.steps[: depth + 1]))
            if isinstance(found, Absent):
                steps.append(step)
                continue
            origin = self.origins.get(id(found))
            held = self.stored.value_at(Path(tuple(steps)))
            if origin is None or origin[0] is not found or not is_list(held):
                return ABSENT
            index = self.stored.position(held, origin[1], 0)
            if index is None:
                return ABSENT
            steps.append(AtStep(index))
        return self.stored.value_at(Path(tuple(steps)))

    def change(self, at: At, edit: Edit) -> None:
        if not self.touched:
            copied = copy_json(self.raw, self.copies)
            _origins(self.raw, copied, self.origins)
            self.locator = Locator(self.unit.root, copied, self.unit.scope)
            self.touched = True
        self.version += 1
        self.read.clear()
        done: list[Set] = []
        try:
            for path, default in at.defaults:
                if isinstance(self.locator.value_at(path), Absent):
                    made = Set(path, ABSENT, default)
                    self.locator.change(made)
                    done.append(made)
            self.locator.change(edit)
        except BaseException:
            for made in reversed(done):
                self.locator.change(Set(made.path, made.after, ABSENT))
            raise
        for made in done:
            self.created(at, made.path, cast("Json", made.after))
        if isinstance(edit, Set) and isinstance(edit.before, Absent):
            self.in_stored_order(edit.path)
            self.created(at, edit.path, None)

    def in_stored_order(self, path: Path) -> None:
        """Put a key added back where the stored JSON holds it."""
        holder = Path(path.steps[:-1])
        found, stored = self.locator.value_at(holder), self.stored_at(holder)
        if not (is_dict(found) and is_dict(stored)) or found is stored:
            return
        order = {key: i for i, key in enumerate(stored)}
        ranked = sorted(found.items(), key=lambda kv: order.get(kv[0], len(order)))
        if [k for k, _ in ranked] != list(found):
            found.clear()
            found.update(ranked)

    def write(self, at: At, op: Write) -> object:
        self.fresh.clear()
        anchors: list[_Anchor] = []
        anchor = at.anchor if isinstance(at.anchor, _Anchor) else None
        while anchor is not None:
            if anchor.key is None:
                anchors.append(anchor)
            anchor = anchor.parent
        listed = isinstance(at.place.node, List)
        kept = [self.held(a, made=i == 0 and not listed) for i, a in enumerate(anchors)]
        found = self.written(at, op)
        for anchor, copied in zip(anchors, kept, strict=True):
            if copied is not None:
                self.reread(at, anchor, copied)
        return found

    def held(self, anchor: _Anchor, *, made: bool) -> Json | None:
        """A copy of the item at *anchor* if the write may read it whole."""
        try:
            prefix = self.found(anchor)
        except _Stale:
            return None
        item = self.json_at(Path(prefix))
        if not is_dict(item):
            return None
        origin = self.origins.get(id(item))
        stored = not self.touched or (origin is not None and origin[0] is item)
        if not stored:
            return copy_json(item) if made else None
        step = cast("ItemStep | AtStep", prefix[-1])
        here = item_place(replace(anchor.place, path=Path(prefix[:-1])), step)
        scope = self.unit.scope
        whole = choices.declared(here, scope) or family_change_of(here, scope)
        return copy_json(item) if whole else None

    def reread(self, at: At, anchor: _Anchor, kept: Json) -> None:
        """Read the item at *anchor* whole where the reading of its document would."""
        if not self.touched:
            return
        try:
            prefix = self.found(anchor)
        except _Stale:
            return
        item = self.json_at(Path(prefix))
        if not is_dict(item) or id(item) in self.fresh:
            return
        place = replace(anchor.place, path=Path(prefix[:-1]))
        step = cast("ItemStep | AtStep", prefix[-1])
        here = item_place(place, step)
        quiet = replace(at, defaults=())
        try:
            read, held = self.read_whole(quiet, (place, step), anchor, (item, kept))
        except DocumentError:
            now = cast("Json", self.json_at(here.path))
            for edit in diff_at(here, now, kept, self.unit.scope, "exact"):
                self.change(quiet, edit)
            raise
        if read is not None and held is not None:
            self.origins[id(item)] = (item, held)

    def read_whole(
        self,
        at: At,
        where: tuple[Place, ItemStep | AtStep],
        anchor: _Anchor,
        items: tuple[Json, Json],
    ) -> tuple[Json | None, Json | None]:
        """The item read whole, and the stored item it is judged against."""
        (place, step), (item, kept) = where, items
        here = item_place(place, step)
        origin = self.origins.get(id(item))
        if origin is not None and origin[0] is item:
            self.family_moved(at, here, kept, origin[1])
            read, held = self.chosen_read(place, step, anchor, item), origin[1]
        else:
            read, held = self.made_read(place, step, anchor, item)
        if read is not None:
            for edit in diff_at(here, item, read, self.unit.scope, "exact"):
                self.change(at, edit)
        if held is not None:
            self.refuse_broken(here, self.json_at(here.path), held)
        return read, held

    def family_moved(self, at: At, here: Place, kept: Json, stored: Json) -> None:
        """Move the item's keys earlier lines left as stored to the family set now."""
        scope, obj, item = self.unit.scope, here.node, self.json_at(here.path)
        if not isinstance(obj, Object) or not is_dict(item) or not is_dict(kept):
            return
        was, family = held_family(here, scope, kept), held_family(here, scope, item)
        if family is None or family == was:
            return
        moved, _ = family_changed(
            here,
            scope,
            item,
            (was, family),
            lambda steps: (
                not same_json(held_at(obj, kept, steps), held_at(obj, stored, steps))
            ),
        )
        for edit in diff_at(here, item, moved, scope, "exact"):
            self.change(at, edit)

    def refuse_broken(self, here: Place, item: Value, stored: Json) -> None:
        """Refuse a rule the item breaks now that the stored item did not."""
        if not is_dict(item):
            return
        found = item_violations(here, item, stored, self.unit.scope)
        if found:
            broken = found[0]
            data: dict[str, Json] = {"rule": broken.rule, **broken.data}
            raise DocumentError(broken.path, "rule_broken", data)

    def chosen_read(
        self, place: Place, step: ItemStep | AtStep, anchor: _Anchor, item: Json
    ) -> Json | None:
        """A stored item as read whole, where it states a choice or a family move."""
        scope, here = self.unit.scope, item_place(place, step)
        if not choices.declared(here, scope) and family_change_of(here, scope) is None:
            return None
        stored = self.stored_at(here.path)
        if not is_dict(stored):
            return None
        stated = written_value(here, stored, item, scope)
        if not isinstance(stated, Fields) or not (
            choices.chosen_of(here, scope, stated)
            or choices.moved_family(here, scope, stated, stored)
        ):
            return None
        above = profile_counterpart(place, anchor.profile(), AtStep(0), item, scope)
        return read_item(here, stated, stored, above, self.ctx)

    def made_read(
        self, place: Place, step: ItemStep | AtStep, anchor: _Anchor, item: Json
    ) -> tuple[Json | None, Json | None]:
        """A draft-made item, read over the stored item it pairs with, or as added."""
        scope, here = self.unit.scope, item_place(place, step)
        depth = len(here.path.steps)
        if not same_json(strip_owned(here, item, scope), item) or any(
            pin.steps[:depth] == here.path.steps for pin in self.pinned()
        ):
            return None, None
        return self.whole(place, step, item, anchor.profile())

    def whole(
        self, place: Place, step: ItemStep | AtStep, item: Json, profile: Value
    ) -> tuple[Json, Json | None]:
        """A made item read over the one stored item it pairs with, or as added."""
        match = self.stored_match(place, item)
        if match is not None and pairs_alone(place, match[1], item, self.unit.scope):
            return self.as_stored(place, profile, item), match[1]
        return read_added(place, step, item, profile, self.ctx), None

    def written(self, at: At, op: Write) -> object:  # noqa: C901, PLR0911, PLR0912 (one branch per write kind)
        self.draft.ensure_open()
        args, options = op.args, op.options
        match op.what:
            case "set_attr":
                return self.set_attr(at, cast("str", args[0]), args[1])
            case "delete_attr":
                return self.delete_attr(at, cast("str", args[0]))
            case "append":
                return self.add(at, args[0], None)
            case "insert":
                return self.insert(at, cast("int", args[0]), args[1])
            case "extend":
                return self.extend(at, cast("list[object]", args[0]))
            case "add_item":
                return self.add_item(at, args[0], options)
            case "move_item":
                return self.move_item(at, cast("str | int", args[0]), options)
            case "remove_item" | "delete_at" | "pop":
                return self.remove_item(at, op)
            case "remove_value":
                return self.remove_value(at, args[0])
            case "replace_at":
                return self.replace_at(at, args[0], args[1])
            case "clear" | "clear_entries":
                return self.clear(at)
            case "set_entry":
                return self.set_entry(at, cast("str | int", args[0]), args[1])
            case "delete_entry" | "pop_entry":
                return self.delete_entry(at, op)
            case "update":
                entries = cast("dict[str | int, object]", dict(*args, **options))  # pyright: ignore[reportUnknownArgumentType] (dict() takes what a dict's update takes)
                return self.update(at, entries)
            case "setdefault":
                return self.setdefault(at, cast("str | int", args[0]), *args[1:])
            case "sort" | "reverse":
                raise TypeError(f"{op.what}: order items with items(xs).move(...)")
            case "set_local":
                return self.set_local(at, args[0])
            case "localize":
                return self.localize(at)
            case "inherit":
                return self.inherit(at)
            case "add_segment":
                return self.add_segment(at, cast("str", args[0]))

    def guard(self, at: At, place: Place | None) -> None:
        if at.locked is not None:
            raise DocumentError(*at.locked)
        refusal = None if place is None else refused_at(place, at.scope)
        if place is not None and refusal is not None:
            raise DocumentError(place.path, refusal)

    def set_attr(self, at: At, name: str, value: object) -> None:
        obj = cast("Object", at.place.node)
        field = _written(at, name)
        place = field_at(at, field)
        found = node_at(value)
        if (
            found is not None
            and found.source is self
            and found.place.path == place.path
        ):
            return
        self.guard(at, place)
        if inherits_here(field, at.scope):
            self.assign(self.owned_at(at, field), value)
            return
        after = _dumped(
            place.path, lambda v: field_json(obj, field, v, at.scope.layer), value
        )
        if is_secret(field):
            after = referenced(after, self.draft.secrets)
        self.set_field(at, place, self.json_at(place.path), after)

    def delete_attr(self, at: At, name: str) -> None:
        field = _written(at, name)
        place = field_at(at, field)
        self.guard(at, place)
        if inherits_here(field, at.scope):
            self.inherit(self.owned_at(at, field))
            return
        _ = removal(place, at.scope)
        before = self.json_at(place.path)
        if not isinstance(before, Absent):
            self.set_field(at, place, before, ABSENT)

    def set_field(self, at: At, place: Place, before: Value, after: Value) -> None:
        """*after* at *place* as read back, or the new item a key change makes."""
        anchor = self.keyed(at, place)
        if anchor is None:
            now = self.read_back(at, place, after)
            self.refuse_deprecated(at, place.path, now)
            if not (isinstance(before, Absent) and isinstance(now, Absent)):
                self.change(at, Set(place.path, before, now))
            return
        old = copy_json(self.now(anchor.item))
        self.change(at, Set(place.path, before, after))
        try:
            self.refuse_rename(at, anchor)
            renamed = self.renamed(at, anchor, old)
            now = after if renamed else self.read_back(at, place, after)
        except BaseException:
            self.change(at, Set(self.below(anchor, place.path), after, before))
            raise
        if not _same(now, after):
            self.change(at, Set(self.below(anchor, place.path), after, now))

    def refuse_deprecated(self, at: At, path: Path, value: Value) -> None:
        anchor = at.anchor if isinstance(at.anchor, _Anchor) else None
        while anchor is not None:
            if anchor.key is None:
                found = Path(self.found(anchor))
                item = Place(found, cast("List", anchor.place.node).item, None)
                stored = self.stored_at(found)
                choices.deprecated_set(item, at.scope, path, value, stored)
            anchor = anchor.parent

    def below(self, anchor: _Anchor, path: Path) -> Path:
        return Path((*self.found(anchor), *path.steps[anchor.depth :]))

    def keyed(self, at: At, place: Place) -> "_Anchor | None":
        """The list item *place* is a key or ID field of, if any."""
        anchor = at.anchor if isinstance(at.anchor, _Anchor) else None
        if anchor is None or anchor.key is not None or anchor.path is None:
            return None
        list_place, item = anchor.place, self.now(anchor.item)
        head = place.path.steps[anchor.depth : anchor.depth + 1]
        chains = [*(key_fields(list_place) or ()), *alt_fields(list_place, item)]
        if not head or head[0] not in {FieldStep(c[0].wire) for c in chains}:
            return None
        return anchor

    def refuse_rename(self, at: At, anchor: _Anchor) -> None:
        items = self.json_at(Path(self.found(anchor)[:-1]))
        item = self.now(anchor.item)
        if not is_list(items):
            return
        index = self.locator.position(items, item, anchor.hint)
        if index is not None:
            keys = self.locator.keys(anchor.place, items)
            _refuse_held(anchor.place, at.scope, item, (items, keys), index)

    def renamed(self, at: At, anchor: _Anchor, old: Json) -> bool:
        list_place, scope = anchor.place, at.scope
        prefix = self.found(anchor)
        items = self.json_at(Path(prefix[:-1]))
        item = self.now(anchor.item)
        index = self.locator.position(cast("list[Json]", items), item, anchor.hint)
        if not is_list(items) or index is None:
            return False
        if key_of(list_place, old, scope) == key_of(list_place, item, scope) and alt_of(
            list_place, old, scope
        ) == alt_of(list_place, item, scope):
            return False
        if pairs_alone(list_place, old, item, scope):
            return False
        key = key_of(list_place, item, scope)
        step = AtStep(index) if key is None else ItemStep(key)
        body = strip_owned(item_place(list_place, step), item, scope)
        new, held = self.whole(list_place, step, body, anchor.profile())
        self.change(at, Replace(Path(prefix), item, new))
        placed = cast("list[Json]", self.json_at(Path(prefix[:-1])))[index]
        _paired(item, placed, self.copies)
        self.replaced.append(item)  # keeps its id in copies from being reused
        if held is not None:
            self.origins[id(placed)] = (placed, held)
        self.fresh.add(id(placed))
        return True

    def read_back(self, at: At, place: Place, after: Value) -> Value:
        """*after* at the field *place* as its document reads over the stored JSON."""
        step = FieldStep(cast("Field", place.field).wire)
        exact = self.in_exact_object(at, place, after)
        if exact is not None:
            return exact[0]
        profile = profile_counterpart(at.place, at.profile(), step, None, at.scope)
        return self.stated(at.place, place, after, profile, pinned=False)

    def in_exact_object(
        self, at: At, place: Place, after: Value
    ) -> tuple[Value] | None:
        """*after* as the exact statement of the object holding the field reads it."""
        parent = at.place
        stored, working = self.stored_at(parent.path), self.json_at(parent.path)
        if parent.field is None or not is_dict(stored) or not is_dict(working):
            return None
        wire = cast("Field", place.field).wire
        if not any(k != wire and k not in working for k in stored):
            return None
        held = {k: v for k, v in working.items() if k != wire}
        if not isinstance(after, Absent):
            held[wire] = after
        stated = written_value(parent, stored, held, self.unit.scope)
        if isinstance(stated, Absent) or not is_exact(stated):
            return None
        read = read_field(parent, stated, stored, at.profile(), self.ctx)
        return (read.get(wire, ABSENT) if is_dict(read) else ABSENT,)

    def stated(
        self, parent: Place, place: Place, after: Value, profile: Value, *, pinned: bool
    ) -> Value:
        stored = self.stored_at(place.path)
        found = written_field(parent, place, stored, after, self.unit.scope)
        if not isinstance(found, Absent):
            stored = read_field(place, found, stored, profile, self.ctx, pinned=pinned)
        return stored if isinstance(stored, Absent) else copy_json(stored)

    def owned_at(self, at: At, field: Field) -> At:
        above, scope = at.profile, at.scope
        return replace(
            at,
            place=field_at(at, field),
            owner=cast("Object", at.place.node),
            holder=above,
            profile=lambda: counterpart(
                at.place, above(), FieldStep(field.wire), None, scope
            ),
            default=ABSENT,
            stored=False,
        )

    def slot(self, at: At) -> _Owned:
        field = cast("Field", at.place.field)
        return _Owned(at, field, self.json_at(at.place.path), at.profile())

    def members(self, at: At) -> tuple[Group | None, _Owned, list[_Owned]]:
        """The owned place, its group and the group's members, itself among them."""
        mine = self.slot(at)
        obj = cast("Object", at.owner)
        group = group_of(obj, mine.field)
        if group is None:
            return None, mine, [mine]
        parent = Path(at.place.path.steps[:-1])
        holder = replace(at, place=Place(parent, obj, None), default=ABSENT)
        found: list[_Owned] = []
        for attr in group.members:
            field = obj.field(attr)
            if field is mine.field:
                found.append(mine)
                continue
            place = field_at(holder, field)
            profile = counterpart(
                holder.place, at.holder(), FieldStep(field.wire), None, at.scope
            )
            there = replace(at, place=place, profile=lambda p=profile: p)
            found.append(_Owned(there, field, self.json_at(place.path), profile))
        return group, mine, found

    def intent(self, at: At) -> None:
        if at.scope.layer != "edge" or not inherits_here(
            cast("Field", at.place.field), at.scope
        ):
            raise DocumentError(at.place.path, "layer")
        self.guard(at, at.place)

    def localized(self, slot: _Owned, group: Group | None) -> Json:
        place, scope = slot.at.place, slot.at.scope
        if group is not None:
            return group_copy(place, slot.old, slot.profile, scope, group)
        base = localize_base(place, slot.old, slot.profile, scope)
        if isinstance(base, Absent) or base is None:
            raise _no_pin(place.path)
        return make_local(slot.field, base)

    def group_local(
        self, group: Group | None, mine: _Owned, members: list[_Owned], new: Value
    ) -> list[tuple[_Owned, Value]]:
        """*mine* changed to *new*, with the members the group rule makes local."""
        if group is None:
            return [] if isinstance(new, Absent) else [(mine, new)]
        anchor = next(m for m in members if m.field.attr == group.anchor)
        copied = not is_local(anchor.field, anchor.old)
        if copied:
            _ = self.localized(anchor, group)
        found: list[tuple[_Owned, Value]] = []
        for m in members:
            if m is mine and not isinstance(new, Absent):
                found.append((m, new))
            elif copied and m is not mine and not is_local(m.field, m.old):
                found.append((m, self.localized(m, group)))
        return found

    def owned_changes(
        self, changes: list[tuple[_Owned, Value]], *, pinned: bool
    ) -> None:
        done: list[tuple[_Owned, Value]] = []
        try:
            for slot, given in changes:
                new = self.read_owned(slot, given, pinned=pinned)
                if _same(slot.old, new):
                    continue
                self.change(slot.at, Set(slot.at.place.path, slot.old, new))
                done.append((slot, new))
        except BaseException:
            for slot, new in reversed(done):
                self.change(slot.at, Set(slot.at.place.path, new, slot.old))
            raise

    def read_owned(self, slot: _Owned, new: Value, *, pinned: bool) -> Value:
        """*new* at an owned place as the document stating it reads back."""
        at = slot.at
        parent = Place(Path(at.place.path.steps[:-1]), cast("Object", at.owner), None)
        profile = (
            slot.profile
            if isinstance(slot.profile, Absent)
            else copy_json(slot.profile)
        )
        return self.stated(parent, at.place, new, profile, pinned=pinned)

    def pin(self, slots: list[_Owned]) -> None:
        self.pins.extend(slot.at for slot in slots)

    def set_local(self, at: At, value: object) -> None:
        self.intent(at)
        obj, field = cast("Object", at.owner), cast("Field", at.place.field)
        dumped = _dumped(
            at.place.path, lambda v: field_json(obj, field, v, at.scope.layer), value
        )
        if dumped is None:
            raise _no_pin(at.place.path)
        group, mine, members = self.members(at)
        changes = self.group_local(group, mine, members, make_local(field, dumped))
        self.owned_changes(changes, pinned=True)
        self.pin([slot for slot, _ in changes])

    def localize(self, at: At) -> None:
        self.intent(at)
        group, mine, members = self.members(at)
        local = is_local(mine.field, mine.old)
        new = ABSENT if local else self.localized(mine, group)
        changes = self.group_local(group, mine, members, new)
        self.owned_changes(changes, pinned=True)
        self.pin([*(slot for slot, _ in changes), mine])

    def inherit(self, at: At) -> None:
        self.intent(at)
        group, _, members = self.members(at)
        local = is_local if group is not None else runs_local
        changes: list[tuple[_Owned, Value]] = [
            (m, inherit(m.field, m.old, m.profile))
            for m in members
            if local(m.field, m.old)
        ]
        self.owned_changes(changes, pinned=False)
        gone = {m.at.place.path for m in members}
        self.pins = [p for p in self.pins if self.now_at(p) not in gone]

    def assign(self, at: At, value: object) -> None:
        obj, field = cast("Object", at.owner), cast("Field", at.place.field)
        if value is None and null_reads_as(field, at.scope) == "inherit":
            return self.inherit(at)
        dumped = _dumped(
            at.place.path, lambda v: field_json(obj, field, v, at.scope.layer), value
        )
        group, mine, members = self.members(at)
        new = make_local(field, dumped)
        if is_local(field, mine.old):
            if differs(at.place, cast("Json", mine.old), new, at.scope):
                self.owned_changes([(mine, new)], pinned=group is not None)
            return None
        if runs_as(at.place, mine.old, mine.profile, new, at.scope):
            return None
        changes = self.group_local(group, mine, members, new)
        self.owned_changes(changes, pinned=group is not None)
        return None

    def now_at(self, at: At) -> Path | None:
        try:
            return self.current(at).place.path
        except DocumentError:
            return None

    def pinned(self) -> tuple[Path, ...]:
        """The paths of the pins whose places are still there and still local."""
        found: dict[Path, None] = {}
        for at in self.pins:
            path, field = self.now_at(at), at.place.field
            if (
                path is not None
                and field is not None
                and is_local(field, self.json_at(path))
            ):
                found[path] = None
        return tuple(found)

    def add_segment(self, at: At, name: str) -> None:
        self.guard(at, None)
        held_by = at.profile()
        profile = held_by if is_list(held_by) else []
        keys = ListKeys(at.place, profile, at.scope)
        found = keys.selection(profile, name).positions
        if not found:
            raise DocumentError(at.place.path.child(selector_step(name)), "no_item")
        held = profile[found[0]]
        descriptor = held.get("segment") if is_dict(held) else None
        entry = self.completed(at, {"segment": copy_json(descriptor)})
        self.refuse_held(at, entry, list_keys(at))
        _ = self.added(at, len(list_keys(at)[0]), entry)

    def completed(self, at: At, item: Json) -> Json:
        key = key_of(at.place, item, at.scope)
        step = AtStep(len(list_keys(at)[0])) if key is None else ItemStep(key)
        return read_added(at.place, step, item, at.profile(), self.ctx)

    def new_item(self, at: At, value: object) -> Json:
        """*value* as an item of *at*'s list, completed as a document reads it."""
        return self.completed(at, self.item(at, value))

    def item(self, at: At, value: object) -> Json:
        item = cast("List", at.place.node).item
        return _dumped(at.place.path, lambda v: item_json(item, v), value)

    def refuse_held(
        self, at: At, item: Json, held_by: tuple[list[Json], ListKeys], skip: int = -1
    ) -> None:
        _refuse_held(at.place, at.scope, item, held_by, skip)

    def stored_match(self, place: Place, item: Json) -> tuple[Place, Json] | None:
        """The one stored item of the list at *place* holding *item*'s key or ID."""
        scope, stored = self.unit.scope, self.stored_at(place.path)
        alt, key = alt_of(place, item, scope), key_of(place, item, scope)
        if not is_list(stored) or (alt is None and key is None):
            return None
        keys = self.stored.keys(place, stored)
        found = () if alt is None else keys.holding(stored, alt, by_alt=True)
        if not found and key is not None:
            found = keys.holding(stored, key)
        if len(found) != 1:
            return None
        return item_place(place, keys.step(stored, found[0])), stored[found[0]]

    def as_stored(self, place: Place, profile: Value, item: Json) -> Json:
        """*item* as its document reads where the stored list holds it by key or ID."""
        match = self.stored_match(place, item)
        if match is None:
            return item
        here, held = match
        scope = self.unit.scope
        stated = written_value(here, held, item, scope)
        if isinstance(stated, Absent):
            return copy_json(held)
        above = profile_counterpart(place, profile, AtStep(0), item, scope)
        return copy_json(read_item(here, stated, held, above, self.ctx))

    def position(self, at: At, selector: str | int) -> int:
        found = cast("ListNode", node(at)).position(selector)
        if found is None:
            step = (
                AtStep(selector)
                if isinstance(selector, int)
                else selector_step(selector)
            )
            raise DocumentError(at.place.path.child(step), "no_item")
        return found

    def added(self, at: At, index: int, item: Json) -> int:
        return self.placed(at, index, self.as_stored(at.place, at.profile(), item))

    def placed(self, at: At, index: int, item: Json) -> int:
        items, keys = list_keys(at)
        after = None if index == 0 else keys.step(items, index - 1)
        self.change(at, Add(at.place.path, item, after))
        return index

    def add(self, at: At, value: object, index: int | None) -> int:
        self.guard(at, None)
        item = self.new_item(at, value)
        self.refuse_held(at, item, list_keys(at))
        return self.added(at, len(list_keys(at)[0]) if index is None else index, item)

    def insert(self, at: At, index: int, value: object) -> int:
        count = len(list_keys(at)[0])
        at_index = max(0, index + count) if index < 0 else min(index, count)
        return self.add(at, value, at_index)

    def extend(self, at: At, values: list[object]) -> None:
        self.guard(at, None)
        made = [self.new_item(at, value) for value in values]
        batch = (made, ListKeys(at.place, made, at.scope))
        for i, item in enumerate(made):
            self.refuse_held(at, item, list_keys(at))
            self.refuse_held(at, item, batch, skip=i)
        stored = [self.as_stored(at.place, at.profile(), item) for item in made]
        for item in stored:
            _ = self.placed(at, len(list_keys(at)[0]), item)

    def add_item(self, at: At, value: object, options: Mapping[str, object]) -> int:
        before = cast("str | None", options.get("before"))
        after = cast("str | None", options.get("after"))
        first = options.get("first") is True
        _one_anchor(before, after, first)
        self.guard(at, None)
        item = self.new_item(at, value)
        self.refuse_held(at, item, list_keys(at))
        if first:
            return self.added(at, 0, item)
        if before is not None:
            return self.added(at, self.position(at, before), item)
        if after is not None:
            return self.added(at, self.position(at, after) + 1, item)
        return self.added(at, len(list_keys(at)[0]), item)

    def move_item(
        self, at: At, selector: str | int, options: Mapping[str, object]
    ) -> None:
        before = cast("str | None", options.get("before"))
        after = cast("str | None", options.get("after"))
        first, last = options.get("first") is True, options.get("last") is True
        _one_anchor(before, after, first, last)
        self.guard(at, None)
        source = self.position(at, selector)
        items, keys = list_keys(at)
        if before is not None:
            behind = self.position(at, before) - 1
        elif after is not None:
            behind = self.position(at, after)
        else:
            behind = -1 if first else len(items) - 1
        if behind in {source, source - 1}:
            return
        path = at.place.path.child(keys.step(items, source))
        self.change(at, Move(path, None if behind < 0 else keys.step(items, behind)))

    def remove_item(self, at: At, op: Write) -> object:
        selector = cast("str | int", op.args[0] if op.args else -1)
        if op.what != "remove_item" and not isinstance(selector, int):
            raise TypeError(f"{op.what} takes a position")
        self.guard(at, None)
        index = self.position(at, selector)
        kept = (
            _copy(cast("ListNode", node(at)).item_at(index))
            if op.what == "pop"
            else None
        )
        items, keys = list_keys(at)
        step = keys.step(items, index)
        self.change(at, Remove(at.place.path.child(step), items[index]))
        return kept

    def remove_value(self, at: At, value: object) -> None:
        self.guard(at, None)
        item = self.item(at, value)
        items = list_keys(at)[0]
        found = next((i for i, held in enumerate(items) if same_json(held, item)), None)
        if found is None:
            raise DocumentError(at.place.path, "no_item")
        _ = self.remove_item(at, Write("delete_at", (found,)))

    def replace_at(self, at: At, index: object, value: object) -> None:
        if not isinstance(index, int):
            raise TypeError("a list item is replaced by its position")
        self.guard(at, None)
        position = self.position(at, index)
        items, keys = list_keys(at)
        path = at.place.path.child(keys.step(items, position))
        found = node_at(value)
        if found is not None and found.source is self and found.place.path == path:
            return
        item = self.new_item(at, value)
        self.refuse_held(at, item, (items, keys), skip=position)
        self.change(
            at,
            Replace(
                path, items[position], self.as_stored(at.place, at.profile(), item)
            ),
        )

    def clear(self, at: At) -> None:
        self.guard(at, None)
        found, _ = held(at)
        if is_list(found) and found:
            self.change(at, Set(at.place.path, found, []))
        elif is_dict(found) and found:
            self.change(at, Set(at.place.path, found, {}))

    def entry(self, at: At, key: str | int, value: object) -> tuple[Path, Json]:
        node_of = cast("Map", at.place.node)
        path = entry_place(at.place, key).path
        if value is None and node_of.value_nullable:
            return path, None
        return path, _dumped(path, lambda v: item_json(node_of.value, v), value)

    def set_entry(self, at: At, key: str | int, value: object) -> None:
        path = entry_place(at.place, key).path
        found = node_at(value)
        if found is not None and found.source is self and found.place.path == path:
            return
        self.guard(at, None)
        path, after = self.entry(at, key, value)
        self.change(at, Set(path, self.json_at(path), after))

    def delete_entry(self, at: At, op: Write) -> object:
        key = cast("str | int", op.args[0])
        self.guard(at, None)
        entries, _ = held(at)
        if not is_dict(entries) or str(key) not in entries:
            if op.what == "pop_entry" and len(op.args) > 1:
                return op.args[1]
            raise KeyError(key)
        kept = _copy(cast("MapNode", node(at))[key]) if op.what == "pop_entry" else None
        path = entry_place(at.place, key).path
        self.change(at, Set(path, entries[str(key)], ABSENT))
        return kept

    def update(self, at: At, entries: dict[str | int, object]) -> None:
        self.guard(at, None)
        made = [self.entry(at, key, value) for key, value in entries.items()]
        for path, after in made:
            self.change(at, Set(path, self.json_at(path), after))

    def setdefault(self, at: At, key: str | int, *default: object) -> object:
        entries, _ = held(at)
        if not is_dict(entries) or str(key) not in entries:
            self.set_entry(at, key, default[0] if default else None)
        return cast("MapNode", node(at))[key]


@final
class Draft:
    __slots__ = ("_ctx", "_documents", "_edits", "_pins", "_units", "closed", "secrets")

    def __init__(
        self, ctx: Context | None = None, *, secrets: HeldSecrets | None = None
    ) -> None:
        self._ctx: Context = Context() if ctx is None else ctx
        self.secrets: HeldSecrets = HeldSecrets() if secrets is None else secrets
        self.closed: bool = False
        self._units: dict[UnitKey, _Unit] = {}
        self._edits: dict[UnitKey, tuple[Edit, ...]] | None = None
        self._pins: dict[UnitKey, tuple[Path, ...]] = {}
        self._documents: dict[UnitKey, Json] = {}

    def unit[M: BaseModel](
        self,
        key: UnitKey,
        cls: type[M],
        raw: Json,
        *,
        profile: Json | None = None,
        ctx: Context | None = None,
    ) -> M:
        """Register a unit's stored JSON and give its root node."""
        self.ensure_open()
        if key in self._units:
            raise ValueError(f"{key} is already in this draft")
        made = unit_of(cls, layer=key.layer, profile=profile)
        check_written(made.root)
        if made.scope.module not in {None, key.module}:
            raise ValueError(f"{cls.__name__} is the {made.scope.module} module")
        given = self._ctx if ctx is None else ctx
        unit = self._units[key] = _Unit(self, made, raw, given)
        return cast("M", node(made.at(unit)))

    def profile[M: BaseModel](self, key: UnitKey, cls: type[M]) -> M:
        """The profile an edge unit was given, as *cls*; a write raises ``layer``."""
        self.ensure_open()
        match self._units[key].unit.profile():
            case Absent():
                raise ValueError(f"{key} was given no profile")
            case held:
                return profile_view(cls, held, self.ensure_open)

    def ensure_open(self) -> None:
        """Raise ``DraftClosed`` once the draft's block has ended."""
        if self.closed:
            raise DraftClosed

    def _ended(self) -> dict[UnitKey, tuple[Edit, ...]]:
        if self._edits is None:
            raise RuntimeError("a draft's edits are known once its block ends")
        return self._edits

    def edits(self) -> Mapping[UnitKey, tuple[Edit, ...]]:
        return MappingProxyType(self._ended())

    def pins(self) -> Mapping[UnitKey, tuple[Path, ...]]:
        _ = self._ended()
        return MappingProxyType(self._pins)

    def as_document(self, key: UnitKey) -> Json:
        edits = self._ended()
        if key not in self._units:
            raise KeyError(key)
        if key not in edits and key not in self._pins:
            return {}
        if key not in self._documents:
            unit = self._units[key]
            root, scope = unit.unit.root, unit.unit.scope
            self._documents[key] = document(
                root, edits.get(key, ()), unit.raw, scope, pins=self._pins.get(key, ())
            )
        return copy_json(self._documents[key])

    def working(self, key: UnitKey) -> Json:
        """The unit's JSON as the draft holds it, which its document reads back to."""
        _ = self._ended()
        return copy_json(self._units[key].working())

    def documents(self) -> Mapping[UnitKey, Json]:
        keys = dict.fromkeys((*self._ended(), *self._pins))
        return MappingProxyType({key: self.as_document(key) for key in keys})

    def end(self, *, keep: bool) -> None:
        """Close the draft; with *keep*, give each touched unit its edits."""
        pins = (
            {key: unit.pinned() for key, unit in self._units.items() if unit.pins}
            if keep
            else {}
        )
        self.closed = True
        self._edits = {}
        if not keep:
            return
        self._pins = {key: found for key, found in pins.items() if found}
        found: dict[UnitKey, tuple[Edit, ...]] = {}
        for key, unit in self._units.items():
            if unit.touched:
                made = diff(unit.unit.root, unit.raw, unit.working(), unit.unit.scope)
                if made:
                    found[key] = made
        self._edits = found


@contextlib.contextmanager
def edit(
    ctx: Context | None = None, *, secrets: HeldSecrets | None = None
) -> Generator[Draft]:
    draft = Draft(ctx, secrets=secrets)
    try:
        yield draft
    except BaseException:
        draft.end(keep=False)
        raise
    draft.end(keep=True)


@contextlib.contextmanager
def edit_one[M: BaseModel](
    cls: type[M],
    raw: Json,
    *,
    layer: Layer | None = None,
    profile: Json | None = None,
    ctx: Context | None = None,
) -> Generator[tuple[M, Draft]]:
    root = schema_of(cls)
    key = UnitKey(module_of(root) or root.cls.__name__, layer)
    with edit(ctx) as draft:
        yield draft.unit(key, cls, raw, profile=profile), draft
