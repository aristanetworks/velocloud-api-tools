import functools
from collections.abc import Callable, Hashable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Literal, cast

from pyvelo.engine.diff import Add, Edit, Locator, Move, Remove, Set, apply
from pyvelo.engine.json import Absent, Json, copy_json, is_dict, is_list
from pyvelo.engine.order import Job, components
from pyvelo.engine.pairing import key_of
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path, Step
from pyvelo.engine.places import Layer, Place, Scope, variant
from pyvelo.engine.schema import MODULE_ROOTS, List, Object, schema_of
from pyvelo.engine.text import KeyValue

type Folded = tuple[tuple[str, object], ...]
type _Change = Literal[
    "creates",
    "deletes",
    "stops_pointing",
    "starts_pointing",
    "needs_before",
    "needs_at_write",
]


@dataclass(frozen=True, slots=True)
class Footprint[F: Hashable]:
    creates: tuple[tuple[F, Path], ...]
    points_at: tuple[tuple[F, Path], ...]
    needs_before: tuple[tuple[F, Path], ...]
    needs_at_write: tuple[tuple[F, Path], ...] = ()


@dataclass(frozen=True, slots=True)
class Pointer:
    target: str
    place: Folded
    path: Path = field(compare=False, hash=False)


@dataclass(frozen=True, slots=True)
class EditJob[E, F: Hashable]:
    edit: E
    path: Path
    job: Job[F, Pointer]
    extra: tuple[Edit, ...] = ()


@dataclass(frozen=True, slots=True)
class Unplaced[F: Hashable]:
    module: str
    change: str
    fact: F
    path: Path


@dataclass(frozen=True, slots=True)
class ModuleJobs[E, F: Hashable]:
    jobs: tuple[EditJob[E, F], ...]
    unplaced: tuple[Unplaced[F], ...]


@dataclass(frozen=True, slots=True)
class Ends:
    start: Json
    end: Json


def fold_key(key: KeyValue) -> object:
    if isinstance(key, str):
        return key.lower()
    if isinstance(key, tuple):
        return tuple(k.lower() if isinstance(k, str) else k for k in key)
    return key


def _fold_step(step: Step) -> tuple[str, object]:
    match step:
        case FieldStep(wire=wire):
            return ("f", wire)
        case ItemStep(key=key):
            return ("i", fold_key(key))
        case AtStep(index=index):
            return ("a", index)
        case EntryStep(key=key):
            return ("e", key)


def fold(path: Path) -> Folded:
    return tuple(_fold_step(step) for step in path.steps)


def record_of(unit: Json) -> dict[str, Json]:
    return dict(unit) if is_dict(unit) else {}


def data_of(unit: Json) -> Json:
    return unit.get("data") if is_dict(unit) else None


@functools.cache
def root_of(module: str) -> Object:
    return schema_of(MODULE_ROOTS[module])


def scope_of(module: str, layer: Layer) -> Scope:
    return Scope(layer, module)


def added[U: Hashable](
    found: Sequence[tuple[U, Path]],
    other: Sequence[tuple[U, Path]],
    *,
    by_place: bool = True,
) -> list[tuple[U, Path]]:
    """What *found* holds that *other* lacks, by value at a folded place or by value."""

    def keyed(value: U, path: Path) -> object:
        return (value, fold(path)) if by_place else value

    known = {keyed(value, path) for value, path in other}
    return [(value, path) for value, path in found if keyed(value, path) not in known]


def ends_of(
    pending: Mapping[str, tuple[Edit, ...]],
    units: Mapping[str, Json],
    modules: Sequence[str],
    layer: Layer,
) -> dict[str, Ends]:
    found: dict[str, Ends] = {}
    for module in modules:
        start = data_of(units.get(module))
        end = apply(root_of(module), pending[module], start, scope_of(module, layer))
        found[module] = Ends(start, end)
    return found


def pointers_of[F: Hashable](
    units: Mapping[str, Json], marks: Callable[[str, Json], Footprint[F]]
) -> dict[F, tuple[Pointer, ...]]:
    found: dict[F, dict[Pointer, None]] = {}
    for module, unit in units.items():
        if module not in MODULE_ROOTS:
            continue
        for fact, path in marks(module, data_of(unit)).points_at:
            pointer = Pointer(module, fold(path), path)
            _ = found.setdefault(fact, {}).setdefault(pointer, None)
    return {fact: tuple(held) for fact, held in found.items()}


@dataclass(slots=True, eq=False)
class _Work[F: Hashable]:
    order: tuple[int, ...]
    module: str
    edit: Edit
    path: Path
    needs: list[tuple[F, Path]] = field(default_factory=list)
    at_write: list[tuple[F, Path]] = field(default_factory=list)
    creates: set[F] = field(default_factory=set)
    deletes: set[F] = field(default_factory=set)
    item_deletes: dict[F, None] = field(default_factory=dict)
    stops: set[tuple[F, Pointer]] = field(default_factory=set)
    starts: list[tuple[F, Pointer]] = field(default_factory=list)
    also: Path | None = None

    @property
    def folded(self) -> Folded:
        return fold(self.path)

    def attribute(self, change: _Change, fact: F, path: Path, *, in_item: bool) -> None:
        match change:
            case "creates":
                self.creates.add(fact)
            case "deletes":
                if in_item:
                    self.item_deletes[fact] = None
                else:
                    self.deletes.add(fact)
            case "stops_pointing":
                self.stops.add((fact, Pointer(self.module, fold(path), path)))
            case "starts_pointing":
                self.starts.append((fact, Pointer(self.module, fold(path), path)))
            case "needs_before":
                self.needs.append((fact, path))
            case "needs_at_write":
                self.at_write.append((fact, path))


def _overlaid(item: Json, rest: Sequence[Step], value: Json) -> Json:
    if not rest:
        return value
    step = rest[0]
    if not is_dict(item) or not isinstance(step, FieldStep):
        return item
    return {**item, step.wire: _overlaid(item.get(step.wire), rest[1:], value)}


type _Shifts[F: Hashable] = Mapping[Folded, list[tuple[int, _Work[F]]]]


def _covering[F: Hashable](
    index: Mapping[Folded, list[_Work[F]]], shifts: _Shifts[F], folded: Folded
) -> list[_Work[F]]:
    for end in range(len(folded), -1, -1):
        found = index.get(folded[:end])
        if found:
            return found
        if end and folded[end - 1][0] == "a":
            at = cast("int", folded[end - 1][1])
            found = [w for low, w in shifts.get(folded[: end - 1], ()) if low <= at]
            if found:
                return found
    return []


def _shifted_from(edit: Edit) -> int | None:
    """The first position a positional removal or move can shift, if it is one."""
    last = edit.path.steps[-1] if edit.path.steps else None
    if not isinstance(last, AtStep):
        return None
    if isinstance(edit, Remove):
        return last.index
    if isinstance(edit, Move):
        if isinstance(edit.after, AtStep):
            return min(last.index, edit.after.index + 1)
        return 0
    return None


def _item_prefixes(path: Folded) -> Iterator[Folded]:
    for end in range(len(path), 0, -1):
        if path[end - 1][0] in {"i", "e", "a"}:
            yield path[:end]


@dataclass(slots=True)
class _Coverage[F: Hashable]:
    paths: dict[Folded, list[_Work[F]]] = field(default_factory=dict)
    shifts: dict[Folded, list[tuple[int, _Work[F]]]] = field(default_factory=dict)
    items: dict[Folded, list[_Work[F]]] = field(default_factory=dict)

    def add(self, work: _Work[F]) -> None:
        primary = work.folded
        self.paths.setdefault(primary, []).append(work)
        if work.also is not None:
            self.paths.setdefault(fold(work.also), []).append(work)
        if (low := _shifted_from(work.edit)) is not None:
            self.shifts.setdefault(primary[:-1], []).append((low, work))
        for holder in _item_prefixes(primary):
            self.items.setdefault(holder, []).append(work)

    def in_item(self, path: Folded) -> Sequence[_Work[F]]:
        for holder in _item_prefixes(path):
            if (inside := self.items.get(holder)) is not None:
                return inside
            if len(holder) < len(path):
                break
        return ()


@dataclass(slots=True)
class _Module:
    name: str
    start: Json
    end: Json
    layer: Layer
    lists: dict[Path, Place | None] = field(default_factory=dict)
    indexes: dict[tuple[bool, Path], dict[object, int]] = field(default_factory=dict)
    locator: Locator | None = None
    start_locator: Locator | None = None
    start_lists: dict[Path, Place | None] = field(default_factory=dict)

    def start_place(self, path: Path) -> Place | None:
        if path not in self.start_lists:
            if self.start_locator is None:
                root, scope = root_of(self.name), self.scope
                self.start_locator = Locator(root, self.start, scope)
            self.start_lists[path] = self.start_locator.place_at(path)
        return self.start_lists[path]

    def stored(self, path: Path) -> bool:
        return self.start_place(path) is not None

    def renamed(self, edit: Edit) -> Path | None:
        """The item's path at its new key, where *edit* sets a field of its key."""
        if not isinstance(edit, Set) or isinstance(edit.after, Absent):
            return None
        steps = edit.path.steps
        at = max(
            (d for d, s in enumerate(steps) if isinstance(s, ItemStep)), default=-1
        )
        old, rest = (steps[at] if at >= 0 else None), steps[at + 1 :]
        if not isinstance(old, ItemStep) or not rest:
            return None
        list_path = Path(steps[:at])
        items = self.held(steps[:at], 0, self.start)
        place = self.start_place(list_path)
        chosen = None if place is None or not is_list(items) else variant(place, items)
        found = (
            None
            if chosen is None
            or not is_list(items)
            or not all(isinstance(step, FieldStep) for step in rest)
            else self.found_in(list_path, items, old.key, end=False)
        )
        if chosen is None or found is None or not is_list(items):
            return None
        new = key_of(chosen, _overlaid(items[found], rest, edit.after), self.scope)
        if new is None or fold_key(new) == fold_key(old.key):
            return None
        return list_path.child(ItemStep(new))

    @property
    def scope(self) -> Scope:
        return scope_of(self.name, self.layer)

    def effective(self, edit: Edit) -> Path:
        if not isinstance(edit, Add):
            return edit.path
        place = self.place(edit.path)
        if place is None:
            return edit.path
        chosen = variant(place, [edit.item])
        if chosen is None or not isinstance(chosen.node, List):
            return edit.path
        key = key_of(chosen, edit.item, self.scope)
        return edit.path if key is None else edit.path.child(ItemStep(key))

    def place(self, list_path: Path) -> Place | None:
        if list_path not in self.lists:
            if self.locator is None:
                root, scope = root_of(self.name), self.scope
                self.locator = Locator(root, self.end, scope)
            self.lists[list_path] = self.locator.place_at(list_path)
        return self.lists[list_path]

    def keyed(
        self, list_path: Path, items: list[Json], *, end: bool = True
    ) -> list[tuple[int, KeyValue]]:
        place = self.place(list_path) if end else self.start_place(list_path)
        chosen = None if place is None else variant(place, items)
        if chosen is None:
            return []
        scope = self.scope
        return [
            (index, found)
            for index, item in enumerate(items)
            if (found := key_of(chosen, item, scope)) is not None
        ]

    def find(self, list_path: Path, items: list[Json], key: KeyValue) -> int | None:
        wanted = fold_key(key)
        for index, found in self.keyed(list_path, items):
            if fold_key(found) == wanted:
                return index
        return None

    def found_in(
        self, list_path: Path, items: list[Json], key: KeyValue, *, end: bool
    ) -> int | None:
        if (end, list_path) not in self.indexes:
            self.indexes[end, list_path] = {
                fold_key(found): index
                for index, found in reversed(self.keyed(list_path, items, end=end))
            }
        return self.indexes[end, list_path].get(fold_key(key))

    def held(self, steps: Sequence[Step], start: int, value: Json) -> Json:
        holder = value
        end = value is self.end
        stored = not end and value is self.start
        for depth in range(start, len(steps)):
            step = steps[depth]
            if isinstance(step, FieldStep) and is_dict(holder):
                holder = holder.get(step.wire)
            elif isinstance(step, ItemStep) and is_list(holder):
                at = Path(tuple(steps[:depth]))
                found = (
                    self.found_in(at, holder, step.key, end=end)
                    if end or stored
                    else self.find(at, holder, step.key)
                )
                holder = None if found is None else holder[found]
            else:
                return None
        return holder

    def split[F: Hashable](
        self, work: _Work[F], source: Path, made: int
    ) -> _Work[F] | None:
        edit = cast("Add", work.edit)
        base = len(work.path.steps)
        steps = source.steps
        last = steps[-1]
        if len(steps) <= base + 1 or not isinstance(last, ItemStep):
            return None
        list_path = Path(steps[:-1])
        item = copy_json(edit.item)
        inside = self.held(steps[:-1], 0, self.end)
        holder = self.held(steps[:-1], base, item)
        if not is_list(holder) or not is_list(inside):
            return None
        at = self.find(list_path, holder, last.key)
        where = self.found_in(list_path, inside, last.key, end=True)
        if at is None or where is None:
            return None
        carved = holder.pop(at)
        anchor: ItemStep | None = None
        place = self.place(list_path)
        chosen = None if place is None else variant(place, inside)
        if where > 0 and chosen is not None:
            before = key_of(chosen, inside[where - 1], self.scope)
            anchor = None if before is None else ItemStep(before)
        work.edit = Add(edit.path, item, edit.after)
        added_item = Add(list_path, carved, anchor)
        return _Work((*work.order, made), self.name, added_item, source)


@dataclass(slots=True)
class _Analysis[F: Hashable]:
    modules: dict[str, _Module]
    footprints: dict[str, tuple[Footprint[F], Footprint[F]]]
    exists: Callable[[F], bool]
    others: Sequence[Job[F, Pointer]]
    works: list[_Work[F]] = field(default_factory=list)
    unplaced: list[Unplaced[F]] = field(default_factory=list)
    in_items: list[tuple[Sequence[_Work[F]], _Change, F, Path]] = field(
        default_factory=list
    )

    def analyse(self) -> None:
        self.unplaced = []
        self.in_items = []
        for work in self.works:
            work.needs, work.at_write = [], []
            work.creates, work.deletes = set(), set()
            work.item_deletes = {}
            work.stops, work.starts = set(), []
        for name in self.modules:
            coverage: _Coverage[F] = _Coverage()
            for work in self.works:
                if work.module == name:
                    coverage.add(work)
            self.attribute(name, coverage)

    def covered(
        self,
        name: str,
        coverage: _Coverage[F],
        change: _Change,
        found: list[tuple[F, Path]],
    ) -> Iterator[tuple[_Work[F], F, Path]]:
        for fact, path in found:
            folded = fold(path)
            if covering := _covering(coverage.paths, coverage.shifts, folded):
                for work in covering:
                    yield work, fact, path
            elif inside := coverage.in_item(folded):
                self.in_items.append((inside, change, fact, path))
            else:
                self.unplaced.append(Unplaced(name, change, fact, path))

    def attribute(self, name: str, coverage: _Coverage[F]) -> None:
        before, after = self.footprints[name]

        def each(change: _Change, found: list[tuple[F, Path]]) -> None:
            for work, fact, path in self.covered(name, coverage, change, found):
                work.attribute(change, fact, path, in_item=False)

        each("creates", added(after.creates, before.creates, by_place=False))
        each("deletes", added(before.creates, after.creates, by_place=False))
        each("stops_pointing", added(before.points_at, after.points_at))
        each("starts_pointing", added(after.points_at, before.points_at))
        each("needs_before", added(after.needs_before, before.needs_before))
        each("needs_at_write", added(after.needs_at_write, before.needs_at_write))

    def attach_items(self) -> None:
        # Carving and ownership of pointers use direct coverage. Jobs also get
        # the item fallbacks resolved during the final coverage analysis.
        for inside, change, fact, path in self.in_items:
            for work in inside:
                work.attribute(change, fact, path, in_item=True)

    def carve(self) -> bool:
        first = len(self.others)
        needs: list[list[tuple[F, Path | None]]] = [
            [(fact, None) for fact in job.needs_before if not self.exists(fact)]
            for job in self.others
        ]
        needs.extend(
            [(fact, path) for fact, path in work.needs if not self.exists(fact)]
            for work in self.works
        )
        providers: dict[F, list[int]] = {}
        for node, made in enumerate(
            [job.creates for job in self.others] + [w.creates for w in self.works]
        ):
            for fact in made:
                providers.setdefault(fact, []).append(node)
        joined = components(
            range(len(needs)),
            lambda at: [p for fact, _ in needs[at] for p in providers.get(fact, ())],
        )
        carved: dict[int, list[_Work[F]]] = {}
        for at, work in enumerate(self.works, start=first):
            if not isinstance(work.edit, Add):
                continue
            for fact, path in needs[at]:
                makers = providers.get(fact, ())
                if path is None or not any(joined[p] == joined[at] for p in makers):
                    continue
                made = len(carved.get(at, ()))
                found = self.modules[work.module].split(work, path, made)
                if found is not None:
                    carved.setdefault(at, []).append(found)
        if not carved:
            return False
        self.works = [
            done
            for at, work in enumerate(self.works, start=first)
            for done in (work, *carved.get(at, ()))
        ]
        return True

    def anchors(self) -> dict[int, _Work[F]]:
        adding: dict[tuple[str, Folded], _Work[F]] = {}
        for work in self.works:
            if isinstance(work.edit, Add):
                _ = adding.setdefault((work.module, work.folded), work)
        found: dict[int, _Work[F]] = {}
        for work in self.works:
            edit = work.edit
            if not isinstance(edit, Add | Move) or not isinstance(edit.after, ItemStep):
                continue
            listed = edit.path if isinstance(edit, Add) else Path(edit.path.steps[:-1])
            target = listed.child(edit.after)
            anchor = adding.get((work.module, fold(target)))
            if anchor is not None and not self.modules[work.module].stored(target):
                found[id(work)] = anchor
        return found

    def own_pointers(self) -> None:
        held: dict[tuple[str, F], list[tuple[Pointer, _Work[F] | None]]] = {}
        for name in self.modules:
            before, _ = self.footprints[name]
            for fact, path in before.points_at:
                pointer = Pointer(name, fold(path), path)
                held.setdefault((name, fact), []).append((pointer, None))
        for work in self.works:
            for fact, pointer in work.starts:
                held.setdefault((work.module, fact), []).append((pointer, work))
        for work in self.works:
            folded = work.folded
            for fact in work.deletes:
                for pointer, owner in held.get((work.module, fact), ()):
                    if owner is not work and pointer.place[: len(folded)] == folded:
                        work.stops.add((fact, pointer))


def module_jobs[F: Hashable](  # noqa: PLR0913 (the adapter's inputs, each from its own layer)
    pending: Mapping[str, tuple[Edit, ...]],
    ends: Mapping[str, Ends],
    *,
    marks: Callable[[str, Json], Footprint[F]],
    exists: Callable[[F], bool],
    ordered: Callable[[F], tuple[object, ...]],
    others: Sequence[Job[F, Pointer]],
    layer: Layer,
) -> ModuleJobs[Edit, F]:
    """A job per edit in *ends*, numbered after *others*; changes no edit covers."""
    modules = {
        name: _Module(name, at.start, at.end, layer) for name, at in ends.items()
    }
    footprints = {
        name: (marks(name, at.start), marks(name, at.end)) for name, at in ends.items()
    }
    analysis = _Analysis(modules, footprints, exists, others)
    for position, (name, module) in enumerate(modules.items()):
        for index, edit in enumerate(pending[name]):
            path = module.effective(edit)
            work = _Work((position, index), name, edit, path)
            work.also = module.renamed(edit)
            analysis.works.append(work)
    analysis.analyse()
    while analysis.carve():
        analysis.analyse()
    analysis.own_pointers()
    analysis.attach_items()
    anchors = analysis.anchors()
    works = sorted(analysis.works, key=lambda w: w.order)
    number = {id(work): at for at, work in enumerate(works, start=len(others))}
    jobs = tuple(
        EditJob(
            work.edit,
            work.path,
            Job(
                work.module,
                needs_before=tuple(dict.fromkeys(fact for fact, _ in work.needs)),
                needs_at_write=tuple(dict.fromkeys(f for f, _ in work.at_write)),
                creates=frozenset(work.creates),
                deletes=(
                    *sorted(work.deletes, key=ordered),
                    *(fact for fact in work.item_deletes if fact not in work.deletes),
                ),
                stops_pointing=frozenset(work.stops),
                starts_pointing=tuple(dict.fromkeys(work.starts)),
                after=frozenset(
                    {number[id(anchors[id(work)])]} if id(work) in anchors else ()
                ),
            ),
        )
        for work in works
    )
    return ModuleJobs(jobs, tuple(analysis.unplaced))
