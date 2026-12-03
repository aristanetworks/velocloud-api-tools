import functools
from collections.abc import (
    Callable,
    Collection,
    Iterable,
    Iterator,
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field
from typing import Final, Literal, cast

from pyvelo.engine.annotations import Requires
from pyvelo.engine.contracts import (
    CALL_ORDER,
    PROPAGATION,
    CallStep,
    ModuleStep,
    placeholder,
    role_call,
)
from pyvelo.engine.diff import Add, Edit, Locator, Move, apply, place_at
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import Finding
from pyvelo.engine.json import Absent, Json, copy_json, is_dict, is_list, whole
from pyvelo.engine.pairing import ListKeys, key_of
from pyvelo.engine.paths import (
    AtStep,
    EntryStep,
    FieldStep,
    ItemStep,
    Path,
    PathError,
    render,
)
from pyvelo.engine.paths import (
    Step as PathStep,
)
from pyvelo.engine.places import (
    Place,
    Scope,
    entry_place,
    field_place,
    item_place,
    root_place,
    tuple_place,
    variant,
)
from pyvelo.engine.requires import (
    DEVICE_SETTINGS,
    NOTHING,
    Bindings,
    Presence,
    Target,
    Template,
    Unbound,
    named,
    parse_template,
)
from pyvelo.engine.roles import ROLES, RoleEdit, RoleKey, role_places
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    Field,
    List,
    Map,
    Node,
    Object,
    Tuple,
    Union,
    schema_of,
)
from pyvelo.engine.segments import SEGMENTS, segment_id
from pyvelo.engine.text import KeyValue
from pyvelo.engine.validate import located

type Step = ModuleStep | CallStep
type Mark = tuple[str | int | None, ...]
type _Folded = tuple[tuple[str, object], ...]
type _Source = tuple[str, _Folded]

ROLE_UNIT: Final = "hub_roles"
_ANSWER_PARTS: Final = 6
_USED_BY_RULES: Final = ("hub", "backhaul")
_ORDER: Final = tuple(MODULE_ROOTS)


@dataclass(frozen=True, slots=True)
class SimState:
    """Units are module records (``id``, ``version``, ``data``, ``refs``)."""

    units: Mapping[str, Json]
    roles: Mapping[RoleKey, Json]
    facts: Facts


@dataclass(frozen=True, slots=True)
class Plan:
    rounds: tuple[tuple[Step, ...], ...]
    findings: tuple[Finding, ...]


@dataclass(frozen=True, slots=True)
class Requirement:
    path: Path
    template: Template
    bindings: Bindings


def _children(node: Node) -> tuple[Node, ...]:
    match node:
        case List():
            return (node.item,)
        case Map():
            return (node.value,)
        case Tuple():
            return node.items
        case Union():
            return node.variants
        case _:
            return ()


def _below(node: Node, seen: frozenset[type]) -> bool:
    if isinstance(node, Object):
        if node.cls in seen:
            return False
        inner = seen | {node.cls}
        return any(
            f.annotation(Requires) is not None or _below(f.node, inner)
            for f in node.fields
        )
    return any(_below(n, seen) for n in _children(node))


@functools.cache
def _reaches(node: Node) -> bool:
    return _below(node, frozenset())


@functools.cache
def _relevant(node: Object) -> tuple[Field, ...]:
    return tuple(
        f for f in node.fields if f.annotation(Requires) is not None or _reaches(f.node)
    )


@functools.cache
def _template(text: str) -> Template:
    return parse_template(text)


@functools.cache
def _root(module: str) -> Object:
    return schema_of(MODULE_ROOTS[module])


def _scope(module: str) -> Scope:
    return Scope("profile", module)


@dataclass(slots=True)
class _Walk:
    scope: Scope
    config: int | None
    found: list[Requirement] = field(default_factory=list[Requirement])

    def value(self, place: Place, value: Json, path: Path, segment: int | None) -> None:
        if not _reaches(place.node):
            return
        chosen = variant(place, value)
        if chosen is None:
            return
        node = chosen.node
        if isinstance(node, Object) and is_dict(value):
            self.fields(chosen, node, value, (path, segment))
        elif isinstance(node, List) and is_list(value):
            self.items(chosen, value, path, segment)
        elif isinstance(node, Map) and is_dict(value):
            for key, item in value.items():
                at = path.child(EntryStep(key))
                self.value(entry_place(chosen, key), item, at, segment)
        elif isinstance(node, Tuple) and is_list(value):
            for index, item in enumerate(value[: len(node.items)]):
                at = path.child(AtStep(index))
                self.value(tuple_place(chosen, index), item, at, segment)

    def fields(
        self,
        place: Place,
        node: Object,
        value: dict[str, Json],
        at: tuple[Path, int | None],
    ) -> None:
        path, segment = at
        for found in _relevant(node):
            held = found.held_value(value)
            if isinstance(held, Absent):
                continue
            here = field_place(place, found)
            below = path.child(FieldStep(found.wire))
            marked = found.annotation(Requires)
            if marked is not None:
                self.mark(marked, here, held, (below, segment))
            self.value(here, held, below, segment)

    def items(
        self, place: Place, value: list[Json], path: Path, segment: int | None
    ) -> None:
        keys = ListKeys(place, value, self.scope)
        top = path == Path((FieldStep(SEGMENTS),))
        for index, item in enumerate(value):
            at = path.child(keys.step(value, index))
            held = whole(segment_id(item)) if top else segment
            self.value(item_place(place, AtStep(index)), item, at, held)

    def mark(
        self, marked: Requires, place: Place, held: Json, at: tuple[Path, int | None]
    ) -> None:
        path, segment = at
        template = _template(marked.template)
        chosen = variant(place, held)
        if chosen is not None and isinstance(chosen.node, List) and is_list(held):
            keys = ListKeys(chosen, held, self.scope)
            for index, item in enumerate(held):
                bound = Bindings(
                    key_of(chosen, item, self.scope), None, segment, self.config
                )
                step = keys.step(held, index)
                self.found.append(Requirement(path.child(step), template, bound))
            return
        bound = Bindings(None, held, segment, self.config)
        self.found.append(Requirement(path, template, bound))


def requirements(
    module: str, data: Json, configuration_id: int | None
) -> tuple[Requirement, ...]:
    if module not in MODULE_ROOTS:
        return ()
    root = _root(module)
    walk = _Walk(_scope(module), configuration_id)
    walk.value(root_place(root), data, Path(()), None)
    return tuple(walk.found)


def _fold_key(key: KeyValue) -> object:
    if isinstance(key, str):
        return key.lower()
    if isinstance(key, tuple):
        return tuple(k.lower() if isinstance(k, str) else k for k in key)
    return key


def _fold_step(step: PathStep) -> tuple[str, object]:
    match step:
        case FieldStep(wire=wire):
            return ("f", wire)
        case ItemStep(key=key):
            return ("i", _fold_key(key))
        case AtStep(index=index):
            return ("a", index)
        case EntryStep(key=key):
            return ("e", key)


def _fold(path: Path) -> _Folded:
    return tuple(_fold_step(step) for step in path.steps)


def _role_path(key: RoleKey) -> Path:
    return Path((ItemStep((key.hub, key.configuration_id, key.segment_id, key.role)),))


def _role_mark(key: RoleKey) -> Mark:
    return ("hub_roles", key.hub, key.configuration_id, key.segment_id, key.role)


def _shown_mark(mark: Mark) -> str:
    kind, *rest = mark
    if kind == "segments":
        return f"configurations[{rest[0]}].device_settings.segments[{rest[1]}]"
    name = {"set": rest[0], "listed": "hub_lists"}.get(str(kind), kind)
    shown = rest[1:] if kind == "set" else rest
    return f"{name}[{', '.join(str(r) for r in shown)}]"


@dataclass(slots=True, eq=False)
class _Work:
    order: tuple[int, ...]
    unit: str
    edit: Edit | RoleEdit
    path: Path
    needs: list[tuple[Mark, Path]] = field(default_factory=list[tuple[Mark, Path]])
    provides: set[Mark] = field(default_factory=set[Mark])
    removes: set[Mark] = field(default_factory=set[Mark])
    releases: set[tuple[Mark, _Source]] = field(
        default_factory=set[tuple[Mark, _Source]]
    )

    @property
    def folded(self) -> _Folded:
        return _fold(self.path)


@dataclass(frozen=True, slots=True)
class _Marks:
    provided: tuple[tuple[Mark, Path], ...]
    referred: tuple[tuple[Mark, Path], ...]
    needed: tuple[tuple[Mark, Path], ...]
    unbound: tuple[tuple[Path, str, str], ...] = ()


def _segment_items(
    data: Json, scope: Scope, root: Object
) -> Iterator[tuple[int, Path]]:
    held = data.get(SEGMENTS) if is_dict(data) else None
    found = root.by_wire_or_key.get(SEGMENTS)
    if not is_list(held) or found is None:
        return
    place = variant(field_place(root_place(root), found), held)
    if place is None or not isinstance(place.node, List):
        return
    keys = ListKeys(place, held, scope)
    for index, item in enumerate(held):
        number = whole(segment_id(item))
        if number is not None:
            yield number, Path((FieldStep(SEGMENTS), keys.step(held, index)))


def _marks(module: str, data: Json, config: int | None, facts: Facts) -> _Marks:
    root, scope = _root(module), _scope(module)
    provided: list[tuple[Mark, Path]] = []
    referred: list[tuple[Mark, Path]] = []
    needed: list[tuple[Mark, Path]] = []
    unbound: list[tuple[Path, str, str]] = []
    sets, refers = located(root, data, scope)
    provided.extend((("set", *at.set, at.member), at.path) for at in sets)
    referred.extend((("set", *at.set, at.member), at.path) for at in refers)
    for found in requirements(module, data, config):
        target = named(found.template, found.bindings, facts)
        if isinstance(target, Unbound):
            unbound.append((found.path, found.template.text, target.binding))
        elif target != NOTHING:
            referred.append((target, found.path))
            needed.append((target, found.path))
    if module == DEVICE_SETTINGS and config is not None:
        provided.extend(
            (("segments", config, number), path)
            for number, path in _segment_items(data, scope, root)
        )
        for key, path in role_places(root, data, config).items():
            provided.append((("listed", *_role_mark(key)[1:]), path))
            if key.role == "hub":
                needed.append((_role_mark(key), path))
    return _Marks(tuple(provided), tuple(referred), tuple(needed), tuple(unbound))


def _by_mark(mark: Mark, _path: Path) -> object:
    return mark


def _by_place(mark: Mark, path: Path) -> object:
    return (mark, _fold(path))


def _without(
    found: Sequence[tuple[Mark, Path]],
    other: Sequence[tuple[Mark, Path]],
    keyed: Callable[[Mark, Path], object],
) -> list[tuple[Mark, Path]]:
    known = {keyed(mark, path) for mark, path in other}
    return [(mark, path) for mark, path in found if keyed(mark, path) not in known]


def _covering(index: Mapping[_Folded, list[_Work]], path: Path) -> list[_Work]:
    folded = _fold(path)
    for end in range(len(folded), -1, -1):
        found = index.get(folded[:end])
        if found:
            return found
    return []


def _effective(
    module: str, edit: Edit, end: Json, places: dict[Path, Place | None]
) -> Path:
    if not isinstance(edit, Add):
        return edit.path
    if edit.path not in places:
        places[edit.path] = place_at(_root(module), end, edit.path, _scope(module))
    place = places[edit.path]
    if place is None:
        return edit.path
    chosen = variant(place, [edit.item])
    if chosen is None or not isinstance(chosen.node, List):
        return edit.path
    key = key_of(chosen, edit.item, _scope(module))
    return edit.path if key is None else edit.path.child(ItemStep(key))


def _record(unit: Json) -> dict[str, Json]:
    return dict(unit) if is_dict(unit) else {}


def _data(unit: Json) -> Json:
    return unit.get("data") if is_dict(unit) else None


def _configuration(state: SimState, roles: Sequence[RoleEdit]) -> int | None:
    order = _read_order(state.units)
    for module in sorted(state.units, key=order.__getitem__):
        found = whole(_record(state.units[module]).get("configurationId"))
        if found is not None:
            return found
    keys = sorted((*state.roles, *(edit.key for edit in roles)))
    return keys[0].configuration_id if keys else None


def _read_order(units: Mapping[str, Json]) -> dict[str, tuple[int, int, str]]:
    read = list(units)
    return {
        module: (
            module != DEVICE_SETTINGS,
            read.index(module) if module in read else len(read) + _ORDER.index(module),
            module,
        )
        for module in (*read, *_ORDER)
    }


def _released(key: RoleKey) -> tuple[RoleKey, ...]:
    if key.role != "hub":
        return ()
    return tuple(
        RoleKey(key.hub, key.configuration_id, key.segment_id, role)
        for row in PROPAGATION
        if row.effect == "released" and row.cause == f"{ROLE_UNIT}:disable:hub"
        for role in row.targets
        if role in ROLES
    )


def _hub_marks(mark: Mark) -> tuple[Mark, ...]:
    if mark[0] != ROLE_UNIT or mark[-1] not in _USED_BY_RULES:
        return (mark,)
    return tuple((*mark[:-1], role) for role in _USED_BY_RULES)


def _unbound_answer(value: Json) -> RoleKey | None:
    held = value.get("_placeholder") if is_dict(value) else None
    if (
        not is_list(held)
        or len(held) != _ANSWER_PARTS
        or held[:2] != ["answer", ROLE_UNIT]
    ):
        return None
    _, _, hub, config, segment, role = held
    if not isinstance(hub, str) or role not in ROLES:
        return None
    if whole(config) is None or whole(segment) is None:
        return None
    return RoleKey(hub, cast("int", config), cast("int", segment), role)


class _Waiting(Exception):  # noqa: N818 (a row whose answer is not given yet)
    pass


def _bound(
    value: Json, answered: Mapping[RoleKey, int], waiting: frozenset[RoleKey]
) -> Json:
    key = _unbound_answer(value)
    if key is not None:
        if key in answered:
            return placeholder(
                "answer",
                answered[key],
                ROLE_UNIT,
                key.hub,
                key.configuration_id,
                key.segment_id,
                key.role,
            )
        if key in waiting:
            raise _Waiting
        return value
    if is_dict(value):
        return {k: _bound(v, answered, waiting) for k, v in value.items()}
    if is_list(value):
        return [_bound(v, answered, waiting) for v in value]
    return value


def _refs(
    refs: Json, answered: Mapping[RoleKey, int], waiting: frozenset[RoleKey]
) -> dict[str, Json] | None:
    if not is_dict(refs):
        return None
    sent: dict[str, Json] = {}
    for name, rows in refs.items():
        if not is_list(rows):
            try:
                sent[name] = _bound(rows, answered, waiting)
            except _Waiting:
                sent[name] = None
            continue
        kept: list[Json] = []
        for row in rows:
            try:
                kept.append(_bound(row, answered, waiting))
            except _Waiting:
                continue
        sent[name] = kept
    return sent


class _Scheduler:
    def __init__(
        self,
        pending: Mapping[str, tuple[Edit, ...]],
        roles: Sequence[RoleEdit],
        state: SimState,
    ) -> None:
        self.state: SimState = state
        self.config: int | None = _configuration(state, roles)
        self.start: dict[str, Json] = {}
        self.end: dict[str, Json] = {}
        self.work: list[_Work] = []
        self.order: dict[str, tuple[int, int, str]] = _read_order(state.units)
        self.known: dict[Mark, bool] = {}
        self.presence: Presence = Presence(state, self.config)
        self.places: dict[tuple[str, Path], Place | None] = {}
        self.locators: dict[str, Locator] = {}
        self.indexes: dict[tuple[str, Path], dict[object, int]] = {}
        self.unbound: list[Finding] = []
        modules = sorted(
            (m for m in pending if m in MODULE_ROOTS), key=self.order.__getitem__
        )
        for position, module in enumerate(modules):
            start = _data(state.units.get(module))
            edits = pending[module]
            self.start[module] = start
            self.end[module] = apply(_root(module), edits, start, _scope(module))
            places: dict[Path, Place | None] = {}
            for index, edit in enumerate(edits):
                path = _effective(module, edit, self.end[module], places)
                self.work.append(_Work((1, position, index), module, edit, path))
        for index, edit in enumerate(sorted(roles, key=lambda e: e.key)):
            self.work.append(_Work((0, index), ROLE_UNIT, edit, _role_path(edit.key)))
        self.analyse()
        while self.carve():
            self.analyse()
        self.positions: tuple[dict[RoleKey, int], dict[RoleKey, int]] = (
            self.listed(self.start),
            self.listed(self.end),
        )

    def listed(self, side: Mapping[str, Json]) -> dict[RoleKey, int]:
        if DEVICE_SETTINGS not in side or self.config is None:
            return {}
        found = role_places(_root(DEVICE_SETTINGS), side[DEVICE_SETTINGS], self.config)
        return {key: index for index, key in enumerate(found)}

    def marks(self, module: str, data: Json) -> _Marks:
        return _marks(module, data, self.config, self.state.facts)

    def analyse(self) -> None:
        self.unbound = []
        for work in self.work:
            work.needs, work.provides, work.removes, work.releases = (
                [],
                set(),
                set(),
                set(),
            )
        for module in self.start:
            self.analyse_unit(module)
        for work in self.work:
            if not isinstance(work.edit, RoleEdit):
                continue
            key = work.edit.key
            if work.edit.after is not None:
                work.provides.add(_role_mark(key))
                segment: Mark = ("segments", key.configuration_id, key.segment_id)
                work.needs.append((segment, Path(())))
                continue
            for gone in (key, *_released(key)):
                work.removes.add(_role_mark(gone))
                source = (ROLE_UNIT, _fold(_role_path(gone)))
                work.releases.add((("listed", *_role_mark(gone)[1:]), source))

    def index(self, module: str) -> dict[_Folded, list[_Work]]:
        index: dict[_Folded, list[_Work]] = {}
        for work in self.work:
            if work.unit == module:
                index.setdefault(work.folded, []).append(work)
        return index

    def analyse_unit(self, module: str) -> None:
        index = self.index(module)
        before = self.marks(module, self.start[module])
        after = self.marks(module, self.end[module])
        for mark, path in _without(after.provided, before.provided, _by_mark):
            for work in _covering(index, path):
                work.provides.add(mark)
        for mark, path in _without(before.provided, after.provided, _by_mark):
            for work in _covering(index, path):
                work.removes.add(mark)
        for mark, path in _without(before.referred, after.referred, _by_place):
            for work in _covering(index, path):
                work.releases.add((mark, (module, _fold(path))))
        for mark, path in _without(after.needed, before.needed, _by_place):
            for work in _covering(index, path):
                work.needs.append((mark, path))
        self.unbound_in(module, index, before, after)

    def unbound_in(
        self,
        module: str,
        index: Mapping[_Folded, list[_Work]],
        before: _Marks,
        after: _Marks,
    ) -> None:
        held = {(_fold(path), text, name) for path, text, name in before.unbound}
        for path, text, name in after.unbound:
            if (_fold(path), text, name) not in held and _covering(index, path):
                data: dict[str, Json] = {"template": text, "unbound": name}
                self.unbound.append(
                    Finding(
                        Path((FieldStep(module),)),
                        path,
                        "requirement_unbound",
                        "refusal",
                        data,
                    )
                )

    def providers(self) -> dict[Mark, list[_Work]]:
        found: dict[Mark, list[_Work]] = {}
        for work in self.work:
            for mark in work.provides:
                found.setdefault(mark, []).append(work)
        return found

    def present(self, mark: Mark) -> bool:
        if mark not in self.known:
            self.known[mark] = self.presence(cast("Target", mark))
        return self.known[mark]

    def unmet(self, work: _Work) -> list[tuple[Mark, Path]]:
        return [(mark, path) for mark, path in work.needs if not self.present(mark)]

    def carve(self) -> bool:
        providers = self.providers()
        unmet = {id(w): self.unmet(w) for w in self.work}
        joined = _Components(
            lambda w: [p for mark, _ in unmet[id(w)] for p in providers.get(mark, ())]
        ).of(self.work)
        carved: dict[int, list[_Work]] = {}
        for work in self.work:
            if not isinstance(work.edit, Add):
                continue
            for mark, path in unmet[id(work)]:
                makers = providers.get(mark, ())
                if not any(joined[id(p)] == joined[id(work)] for p in makers):
                    continue
                added = self.split(work, path, len(carved.get(id(work), ())))
                if added is not None:
                    carved.setdefault(id(work), []).append(added)
        if not carved:
            return False
        self.work = [
            done for work in self.work for done in (work, *carved.get(id(work), ()))
        ]
        return True

    def held(
        self, module: str, steps: Sequence[PathStep], start: int, value: Json
    ) -> Json:
        holder = value
        end = value is self.end[module]
        for depth in range(start, len(steps)):
            step = steps[depth]
            if isinstance(step, FieldStep) and is_dict(holder):
                holder = holder.get(step.wire)
            elif isinstance(step, ItemStep) and is_list(holder):
                at = Path(tuple(steps[:depth]))
                found = (
                    self.found_in_end(module, at, holder, step.key)
                    if end
                    else self.find(module, at, holder, step.key)
                )
                holder = None if found is None else holder[found]
            else:
                return None
        return holder

    def split(self, work: _Work, source: Path, made: int) -> _Work | None:
        edit = cast("Add", work.edit)
        base = len(work.path.steps)
        steps = source.steps
        last = steps[-1]
        if len(steps) <= base + 1 or not isinstance(last, ItemStep):
            return None
        module = work.unit
        list_path = Path(steps[:-1])
        item = copy_json(edit.item)
        inside = self.held(module, steps[:-1], 0, self.end[module])
        holder = self.held(module, steps[:-1], base, item)
        if not is_list(holder) or not is_list(inside):
            return None
        at = self.find(module, list_path, holder, last.key)
        where = self.found_in_end(module, list_path, inside, last.key)
        if at is None or where is None:
            return None
        carved = holder.pop(at)
        anchor: ItemStep | None = None
        place = self.place(module, list_path)
        chosen = None if place is None else variant(place, inside)
        if where > 0 and chosen is not None:
            before = key_of(chosen, inside[where - 1], _scope(module))
            anchor = None if before is None else ItemStep(before)
        work.edit = Add(edit.path, item, edit.after)
        added = Add(list_path, carved, anchor)
        return _Work((*work.order, made), module, added, source)

    def place(self, module: str, list_path: Path) -> Place | None:
        at = (module, list_path)
        if at not in self.places:
            if module not in self.locators:
                end = self.end[module]
                self.locators[module] = Locator(_root(module), end, _scope(module))
            self.places[at] = self.locators[module].place_at(list_path)
        return self.places[at]

    def find(
        self, module: str, list_path: Path, items: list[Json], key: KeyValue
    ) -> int | None:
        wanted = _fold_key(key)
        for index, found in self.keyed(module, list_path, items):
            if _fold_key(found) == wanted:
                return index
        return None

    def found_in_end(
        self, module: str, list_path: Path, items: list[Json], key: KeyValue
    ) -> int | None:
        at = (module, list_path)
        if at not in self.indexes:
            self.indexes[at] = {
                _fold_key(found): index
                for index, found in reversed(self.keyed(module, list_path, items))
            }
        return self.indexes[at].get(_fold_key(key))

    def keyed(
        self, module: str, list_path: Path, items: list[Json]
    ) -> list[tuple[int, KeyValue]]:
        place = self.place(module, list_path)
        chosen = None if place is None else variant(place, items)
        if chosen is None:
            return []
        scope = _scope(module)
        return [
            (index, found)
            for index, item in enumerate(items)
            if (found := key_of(chosen, item, scope)) is not None
        ]


def _spread(found: set[int], more: Callable[[int], Iterable[int]]) -> set[int]:
    todo = list(found)
    while todo:
        for other in more(todo.pop()):
            if other not in found:
                found.add(other)
                todo.append(other)
    return found


@dataclass(slots=True)
class _Components:
    """Strongly connected components of the works, by Tarjan's algorithm."""

    edges: Callable[[_Work], list[_Work]]
    number: dict[int, int] = field(default_factory=dict[int, int])
    low: dict[int, int] = field(default_factory=dict[int, int])
    joined: dict[int, int] = field(default_factory=dict[int, int])
    stack: list[_Work] = field(default_factory=list[_Work])
    held: set[int] = field(default_factory=set[int])
    todo: list[tuple[_Work, Iterator[_Work]]] = field(
        default_factory=list[tuple[_Work, Iterator[_Work]]]
    )

    def of(self, works: Sequence[_Work]) -> dict[int, int]:
        for root in works:
            if id(root) not in self.number:
                self.visit(root)
                self.walk()
        return self.joined

    def visit(self, work: _Work) -> None:
        self.number[id(work)] = self.low[id(work)] = len(self.number)
        self.stack.append(work)
        self.held.add(id(work))
        self.todo.append((work, iter(self.edges(work))))

    def walk(self) -> None:
        while self.todo:
            work, rest = self.todo[-1]
            after = next(rest, None)
            if after is None:
                self.leave(work)
            elif id(after) not in self.number:
                self.visit(after)
            elif id(after) in self.held:
                self.low[id(work)] = min(self.low[id(work)], self.number[id(after)])

    def leave(self, work: _Work) -> None:
        _ = self.todo.pop()
        if self.todo:
            parent = id(self.todo[-1][0])
            self.low[parent] = min(self.low[parent], self.low[id(work)])
        if self.low[id(work)] != self.number[id(work)]:
            return
        while True:
            done = self.stack.pop()
            self.held.discard(id(done))
            self.joined[id(done)] = self.number[id(work)]
            if done is work:
                return


def schedule(
    pending: Mapping[str, tuple[Edit, ...]],
    roles: Sequence[RoleEdit],
    state: SimState,
    *,
    enterprise_id: int | None = None,
    touched: Collection[str] = (),
) -> Plan:
    """The rounds of *pending* and *roles*, with every *touched* unit written."""
    planned = _Scheduler(pending, roles, state)
    if planned.unbound:
        return Plan((), tuple(planned.unbound))
    return _Run(planned, enterprise_id, tuple(touched)).plan()


@dataclass(frozen=True, slots=True)
class _Blocker:
    kind: Literal["requires", "referred_by", "needed_by"]
    mark: Mark
    source: _Source | None = None
    path: Path | None = None


@dataclass(slots=True)
class _Run:
    planned: _Scheduler
    enterprise_id: int | None
    touched: tuple[str, ...] = ()
    written: set[str] = field(default_factory=set[str])
    units: dict[str, Json] = field(default_factory=dict[str, Json])
    roles: dict[RoleKey, Json] = field(default_factory=dict[RoleKey, Json])
    left: list[_Work] = field(default_factory=list[_Work])
    steps: int = 0
    inserted: dict[str, int] = field(default_factory=dict[str, int])
    stale: dict[str, int] = field(default_factory=dict[str, int])
    answered: dict[RoleKey, int] = field(default_factory=dict[RoleKey, int])
    cache: dict[str, tuple[Json, _Marks]] = field(
        default_factory=dict[str, tuple[Json, _Marks]]
    )
    referred: dict[Mark, list[tuple[_Source, Path]]] = field(
        default_factory=dict[Mark, list[tuple[_Source, Path]]]
    )
    needers: dict[Mark, list[_Work]] = field(default_factory=dict[Mark, list[_Work]])
    blocked: dict[int, list[_Blocker]] = field(
        default_factory=dict[int, list[_Blocker]]
    )
    adding: dict[tuple[str, _Folded], _Work] = field(
        default_factory=dict[tuple[str, _Folded], _Work]
    )
    releasing: dict[tuple[Mark, _Source], list[_Work]] = field(
        default_factory=dict[tuple[Mark, _Source], list[_Work]]
    )
    findings: list[Finding] = field(default_factory=list[Finding])
    known: dict[Mark, bool] = field(default_factory=dict[Mark, bool])
    presence: Presence = field(init=False)
    anchors: dict[int, _Work | None] = field(default_factory=dict[int, _Work | None])
    locators: dict[str, Locator] = field(default_factory=dict[str, Locator])

    def __post_init__(self) -> None:
        self.units = dict(self.planned.state.units)
        self.roles = dict(self.planned.state.roles)
        self.left = list(self.planned.work)
        self.presence = Presence(self.state, self.planned.config)

    @property
    def state(self) -> SimState:
        return SimState(self.units, self.roles, self.planned.state.facts)

    def marks(self, module: str) -> _Marks:
        data = _data(self.units.get(module))
        held = self.cache.get(module)
        if held is not None and held[0] is data:
            return held[1]
        found = self.planned.marks(module, data)
        self.cache[module] = (data, found)
        return found

    def present(self, mark: Mark) -> bool:
        if mark not in self.known:
            self.known[mark] = self.presence(cast("Target", mark))
        return self.known[mark]

    def blockers(self, work: _Work) -> list[_Blocker]:
        found: list[_Blocker] = []
        seen: set[_Blocker] = set()
        for mark, _ in work.needs:
            if not self.present(mark):
                found.append(_Blocker("requires", mark))
        folded = work.folded
        for mark in sorted(work.removes, key=repr):
            for held in _hub_marks(mark):
                for source, path in self.referred.get(held, ()):
                    unit, at = source
                    if unit == work.unit and at[: len(folded)] == folded:
                        continue
                    blocker = _Blocker("referred_by", held, source, path)
                    if blocker not in seen:
                        seen.add(blocker)
                        found.append(blocker)
            for other in self.needers.get(mark, ()):
                if other is not work:
                    source = (other.unit, other.folded)
                    found.append(_Blocker("needed_by", mark, source, other.path))
        return found

    def releasers(self, blocker: _Blocker) -> list[_Work]:
        if blocker.kind != "referred_by" or blocker.source is None:
            return []
        return self.releasing.get((blocker.mark, blocker.source), [])

    def round(self) -> None:
        self.known, self.anchors, self.locators = {}, {}, {}
        self.presence = Presence(self.state, self.planned.config)
        self.referred = {}
        for module in self.units:
            if module not in MODULE_ROOTS:
                continue
            for mark, path in self.marks(module).referred:
                source = (module, _fold(path))
                self.referred.setdefault(mark, []).append((source, path))
        for key in sorted(self.roles):
            mark: Mark = ("listed", *_role_mark(key)[1:])
            path = _role_path(key)
            self.referred.setdefault(mark, []).append(((ROLE_UNIT, _fold(path)), path))
        self.releasing = {}
        for work in self.left:
            for released in work.releases:
                self.releasing.setdefault(released, []).append(work)
        self.adding = {
            (w.unit, w.folded): w
            for w in reversed(self.left)
            if isinstance(w.edit, Add)
        }
        self.needers = {}
        for work in self.left:
            for mark, _ in work.needs:
                self.needers.setdefault(mark, []).append(work)
        self.blocked = {id(w): self.blockers(w) for w in self.left}

    def plan(self) -> Plan:
        rounds: list[tuple[Step, ...]] = []
        while self.left:
            self.round()
            ready = self.settle()
            sending = self.choose(ready, self.waited(ready))
            if not sending:
                return Plan(tuple(rounds), (*self.findings, *self.cycle(ready)))
            rounds.append(self.send(sending))
            sent = {id(w) for w in sending}
            self.left = [w for w in self.left if id(w) not in sent]
        last = sorted(
            (m for m in set(self.touched) - self.written if m in self.units),
            key=self.planned.order.__getitem__,
        )
        if last:
            rounds.append(tuple(self.write(m, [], frozenset()) for m in last))
        return Plan(tuple(rounds), tuple(self.findings))

    def companions(self, work: _Work) -> list[_Work] | None:
        """The edits of its own unit that must go with *work*, or None if none can."""
        needed: list[_Work] = []
        for blocker in self.blocked[id(work)]:
            same = [r for r in self.releasers(blocker) if r.unit == work.unit]
            if not same:
                return None
            needed.extend(same)
        return needed

    def settle(self) -> list[_Work]:
        ready = [w for w in self.left if self.companions(w) is not None]
        ids = {id(w) for w in ready}
        held: dict[tuple[int, int], int] = {}
        supports: dict[int, list[tuple[int, int]]] = {}
        dropped: set[int] = set()
        for work in ready:
            for index, blocker in enumerate(self.blocked[id(work)]):
                by = {id(r) for r in self.releasers(blocker)} & ids
                held[id(work), index] = len(by)
                for releaser in by:
                    supports.setdefault(releaser, []).append((id(work), index))
                if not by:
                    dropped.add(id(work))

        def unsupported(gone: int) -> list[int]:
            fallen: list[int] = []
            for at in supports.get(gone, ()):
                held[at] -= 1
                if held[at] == 0:
                    fallen.append(at[0])
            return fallen

        dropped = _spread(dropped, unsupported)
        return [w for w in ready if id(w) not in dropped]

    def waited(self, ready: list[_Work]) -> set[int]:
        providers = self.planned.providers()
        chosen = {id(w) for w in ready}
        waited: set[int] = set()
        for work in self.left:
            if id(work) in chosen:
                continue
            for blocker in self.blocked[id(work)]:
                if blocker.kind == "requires":
                    waited.update(id(p) for p in providers.get(blocker.mark, ()))
                waited.update(id(r) for r in self.releasers(blocker))
        return waited

    def choose(self, ready: list[_Work], waited: set[int]) -> list[_Work]:
        chosen: list[_Work] = []
        by_unit: dict[str, list[_Work]] = {}
        for work in self.left:
            by_unit.setdefault(work.unit, []).append(work)
        ids = {id(w) for w in ready}
        for unit, works in by_unit.items():
            here = [w for w in works if id(w) in ids]
            if unit == ROLE_UNIT or len(here) == len(works):
                chosen.extend(here)
                continue
            picked = self.closed(here, {id(w) for w in here if id(w) in waited})
            chosen.extend(w for w in here if id(w) in picked)
        return sorted(chosen, key=lambda w: w.order)

    def closed(self, here: list[_Work], picked: set[int]) -> set[int]:
        ids = {id(w) for w in here}
        goes_with: dict[int, list[_Work]] = {}
        needed_by: dict[int, list[int]] = {}
        cannot: set[int] = set()
        for work in here:
            anchor = self.anchor(work)
            if anchor is not None and id(anchor) not in ids:
                cannot.add(id(work))
            goes_with[id(work)] = [
                other
                for other in (*(self.companions(work) or ()), anchor)
                if other is not None and id(other) in ids
            ]
            for other in goes_with[id(work)]:
                needed_by.setdefault(id(other), []).append(id(work))
        _ = _spread(cannot, lambda i: needed_by.get(i, ()))
        return _spread(
            {i for i in picked if i not in cannot},
            lambda i: [id(other) for other in goes_with[i]],
        )

    def anchor(self, work: _Work) -> _Work | None:
        if id(work) not in self.anchors:
            self.anchors[id(work)] = self.find_anchor(work)
        return self.anchors[id(work)]

    def find_anchor(self, work: _Work) -> _Work | None:
        edit = work.edit
        if not isinstance(edit, Add | Move) or not isinstance(edit.after, ItemStep):
            return None
        list_path = edit.path if isinstance(edit, Add) else Path(edit.path.steps[:-1])
        target = list_path.child(edit.after)
        if work.unit not in self.locators:
            data = _data(self.units.get(work.unit))
            self.locators[work.unit] = Locator(
                _root(work.unit), data, _scope(work.unit)
            )
        if self.locators[work.unit].place_at(target):
            return None
        return self.adding.get((work.unit, _fold(target)))

    def send(self, sending: list[_Work]) -> tuple[Step, ...]:
        steps: list[Step] = []
        module_id = self.unit_id(DEVICE_SETTINGS)
        calls = [w for w in sending if isinstance(w.edit, RoleEdit)]
        for work in sorted(calls, key=self.call_order):
            edit = cast("RoleEdit", work.edit)
            call = role_call(edit, module_id, self.enterprise_id)
            if call is None:
                about: dict[str, Json] = {"hub": edit.key.hub, "role": edit.key.role}
                unit = Path((FieldStep(ROLE_UNIT),))
                self.findings.append(
                    Finding(unit, work.path, "role_kind_unknown", "refusal", about)
                )
                continue
            if call.enable:
                self.roles[edit.key] = edit.after
                self.answered[edit.key] = self.steps
            else:
                for gone in (edit.key, *_released(edit.key)):
                    _ = self.roles.pop(gone, None)
            steps.append(call)
            self.staled(ROLE_UNIT)
            self.steps += 1
        sent = {id(w) for w in sending}
        waiting = frozenset(
            w.edit.key
            for w in self.left
            if isinstance(w.edit, RoleEdit)
            and w.edit.after is not None
            and id(w) not in sent
        )
        modules = sorted(
            {w.unit for w in sending if not isinstance(w.edit, RoleEdit)},
            key=self.planned.order.__getitem__,
        )
        for module in modules:
            edits = [
                w.edit
                for w in sending
                if w.unit == module and not isinstance(w.edit, RoleEdit)
            ]
            steps.append(self.write(module, edits, waiting))
        return tuple(steps)

    def write(
        self, module: str, edits: Sequence[Edit], waiting: frozenset[RoleKey]
    ) -> ModuleStep:
        record = _record(self.units.get(module))
        data = apply(_root(module), edits, record.get("data"), _scope(module))
        known = self.unit_id(module)
        since = self.stale.get(module)
        insert = known is None
        version = (
            None
            if insert
            else record.get("version")
            if since is None
            else placeholder("version", since)
        )
        refs = _refs(record.get("refs"), self.answered, waiting)
        self.units[module] = {**record, "data": data}
        self.written.add(module)
        if insert:
            self.inserted[module] = self.steps
        self.stale[module] = self.steps
        self.staled(module)
        self.steps += 1
        return ModuleStep(module, known, version, data, refs, insert)

    def unit_id(self, module: str) -> Json:
        known = whole(_record(self.units.get(module)).get("id"))
        if known is None and module in self.inserted:
            return placeholder("answer", self.inserted[module], "id")
        return known

    def staled(self, cause: str) -> None:
        for row in PROPAGATION:
            if row.effect == "stale" and row.cause == cause:
                self.stale.update(dict.fromkeys(row.targets, self.steps))

    def call_order(self, work: _Work) -> tuple[int, int, RoleKey]:
        edit = cast("RoleEdit", work.edit)
        enable = edit.after is not None
        kind = CALL_ORDER.index((enable, edit.key.role))
        places = self.planned.positions[enable]
        return (kind, places.get(edit.key, len(places)), edit.key)

    def cycle(self, ready: list[_Work]) -> tuple[Finding, ...]:
        ids = {id(w) for w in ready}
        findings: list[Finding] = []
        for work in sorted(self.left, key=lambda w: w.order):
            if id(work) in ids:
                continue
            waits: list[Json] = []
            for blocker in self.blocked[id(work)]:
                if blocker.kind == "requires":
                    shown: Json = {"requires": _shown_mark(blocker.mark)}
                else:
                    unit = "" if blocker.source is None else blocker.source[0]
                    where = _shown(unit, blocker.path, blocker.mark)
                    shown = {blocker.kind: {"unit": unit, "path": where}}
                if shown not in waits:
                    waits.append(shown)
            findings.append(
                Finding(
                    Path((FieldStep(work.unit),)),
                    work.path,
                    "cycle",
                    "refusal",
                    {"waits_on": waits},
                )
            )
        return tuple(findings)


def _shown(unit: str, path: Path | None, mark: Mark) -> str:
    if unit not in MODULE_ROOTS or path is None:
        return _shown_mark(("hub_roles", *mark[1:]) if mark[0] == "listed" else mark)
    try:
        return render(path, _root(unit))
    except PathError:
        return repr(path)
