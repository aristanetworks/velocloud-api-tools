import heapq
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from dataclasses import replace as replaced
from itertools import groupby
from typing import Final, cast

from pyvelo.engine.contracts import (
    CallStep,
    CreateStep,
    ModuleStep,
    ObjectStep,
    placeholder,
    role_call,
)
from pyvelo.engine.derive import without_row_values
from pyvelo.engine.diff import Edit, apply
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import Finding
from pyvelo.engine.jobs import (
    EditJob,
    Ends,
    Pointer,
    Unplaced,
    record_of,
    root_of,
    scope_of,
)
from pyvelo.engine.json import Json, is_dict, is_list, whole
from pyvelo.engine.minted import NO_MINTED, Minted
from pyvelo.engine.order import (
    Missing,
    Rounds,
    StillNeeded,
    StillPointedAt,
    Stuck,
    Wait,
)
from pyvelo.engine.paths import FieldStep, Path, PathError, render
from pyvelo.engine.places import Layer
from pyvelo.engine.requires import (
    DEVICE_SETTINGS,
    Fact,
    HaOff,
    HubListed,
    RoleEnabled,
    Unassigned,
    Unbound,
    changes,
    read_order,
    role_modules,
    shown,
)
from pyvelo.engine.roles import ROLE_UNIT, ROLES, RoleEdit, RoleKey, role_places
from pyvelo.engine.schema import MODULE_ROOTS
from pyvelo.engine.segment_ids import entry_segment
from pyvelo.engine.segments import segment_numbers

type Step = ModuleStep | CallStep
type SaveStep = ModuleStep | CallStep | ObjectStep | CreateStep
type Reread = Callable[[Mapping[str, Json]], Mapping[Fact, Sequence[Pointer]]]

_ANSWER_PARTS: Final = 6


@dataclass(frozen=True, slots=True)
class Target:
    module: str
    layer: Layer
    configuration_id: int | None


@dataclass(frozen=True, slots=True)
class Exclusive:
    key: tuple[str | int, ...]
    steps: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class Emitted[S: SaveStep = Step]:
    rounds: tuple[tuple[S, ...], ...]
    findings: tuple[Finding, ...]
    must_precede: tuple[tuple[tuple[int, int], ...], ...]
    exclusive: tuple[tuple[Exclusive, ...], ...]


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


def _listed(ends: Ends | None, config: int | None, *, end: bool) -> dict[RoleKey, int]:
    if ends is None or config is None:
        return {}
    data = ends.end if end else ends.start
    found = role_places(root_of(DEVICE_SETTINGS), data, config)
    return {key: index for index, key in enumerate(found)}


def _stage_hub_list(entry: Json, waiting: set[int]) -> Json:
    number = entry_segment(entry)
    if number not in waiting or not is_dict(entry):
        return entry
    vpn = entry.get("vpn")
    hubs = vpn.get("edgeToEdgeHub") if is_dict(vpn) else None
    if not is_dict(vpn) or not is_dict(hubs) or hubs.get("vpnHubs"):
        return entry
    return {**entry, "vpn": {**vpn, "edgeToEdgeHub": {**hubs, "enabled": False}}}


def _where(module: str, path: Path, fact: Fact) -> str:
    if module not in MODULE_ROOTS:
        return shown(RoleEnabled(fact.key) if isinstance(fact, HubListed) else fact)
    try:
        return render(path, root_of(module))
    except PathError:
        return repr(path)


def unbound_refusals(unbound: Sequence[tuple[str, Unbound]]) -> tuple[Finding, ...]:
    return tuple(
        Finding(
            Path((FieldStep(module),)),
            found.path,
            "requirement_unbound",
            "refusal",
            {"template": found.template, "unbound": found.binding},
        )
        for module, found in unbound
    )


def unassigned_refusals(
    unassigned: Sequence[tuple[str, Unassigned]], facts: Facts
) -> tuple[Finding, ...]:
    found: list[Finding] = []
    for module, each in unassigned:
        edge = facts.edges.get(each.hub)
        segment = facts.segments.get(each.segment)
        data: dict[str, Json] = {
            "hub": each.hub,
            "name": None if edge is None else edge.name,
            "segment_id": each.segment,
            "segment": None if segment is None else segment.name,
            "hub_profile": each.profile,
        }
        found.append(
            Finding(
                Path((FieldStep(module),)),
                each.path,
                "hub_segment_unassigned",
                "refusal",
                data,
            )
        )
    return tuple(found)


def unplaced_refusals(unplaced: Sequence[Unplaced[Fact]]) -> tuple[Finding, ...]:
    return tuple(
        Finding(
            Path((FieldStep(found.module),)),
            found.path,
            "reference_unordered",
            "refusal",
            {"change": found.change, "fact": shown(found.fact)},
        )
        for found in dict.fromkeys(unplaced)
    )


type _Tie = tuple[int, int, int, str, int, int, str]


@dataclass(frozen=True, slots=True)
class _Item:
    target: str
    tie: _Tie
    lock: tuple[str | int, ...]
    jobs: tuple[int, ...]
    call: CallStep | None = None
    edits: tuple[Edit, ...] = ()
    object: ObjectStep | CreateStep | None = None
    staging: bool = False


def _sequence(ties: Sequence[_Tie], pairs: Collection[tuple[int, int]]) -> list[int]:
    after: dict[int, list[int]] = {}
    count = [0] * len(ties)
    for earlier, later in pairs:
        after.setdefault(earlier, []).append(later)
        count[later] += 1
    ready = [(tie, i) for i, tie in enumerate(ties) if count[i] == 0]
    heapq.heapify(ready)
    found: list[int] = []
    while ready:
        _, index = heapq.heappop(ready)
        found.append(index)
        for later in after.get(index, ()):
            count[later] -= 1
            if count[later] == 0:
                heapq.heappush(ready, (ties[later], later))
    if len(found) != len(ties):
        raise ValueError("the steps of a round must precede each other in a cycle")
    return found


def _last(
    changed: Sequence[int], after: Mapping[int, Sequence[int]], count: int
) -> tuple[int, ...]:
    marked = set(changed)
    followed = [False] * count
    for at in reversed(range(count)):
        followed[at] = any(n in marked or followed[n] for n in after.get(at, ()))
    return tuple(at for at in changed if not followed[at])


@dataclass(slots=True)
class _Emitter:
    jobs: Sequence[EditJob[Edit | RoleEdit, Fact]]
    enterprise_id: int | None
    order: dict[str, tuple[int, int, str]]
    positions: tuple[dict[RoleKey, int], dict[RoleKey, int]]
    units: dict[str, Json]
    orders: Mapping[int, Sequence[int]]
    layer: Layer
    targets: Mapping[str, Target]
    objects: Mapping[str, ObjectStep | CreateStep]
    starts: Mapping[str, Json]
    minted: Minted = NO_MINTED
    left: set[int] = field(default_factory=set[int])
    written: set[str] = field(default_factory=set[str])
    steps: int = 0
    inserted: dict[str, int] = field(default_factory=dict[str, int])
    made: dict[str, int] = field(default_factory=dict[str, int])
    since: dict[str, tuple[int, ...]] = field(
        default_factory=dict[str, tuple[int, ...]]
    )
    answered: dict[RoleKey, int] = field(default_factory=dict[RoleKey, int])
    findings: list[Finding] = field(default_factory=list[Finding])
    must_precede: list[tuple[tuple[int, int], ...]] = field(
        default_factory=list[tuple[tuple[int, int], ...]]
    )
    exclusive: list[tuple[Exclusive, ...]] = field(
        default_factory=list[tuple[Exclusive, ...]]
    )

    def call_tie(self, key: RoleKey, *, enable: bool) -> _Tie:
        places = self.positions[enable]
        at = places.get(key, len(places))
        return (0, enable, at, key.hub, key.configuration_id, key.segment_id, key.role)

    def target(self, name: str) -> Target:
        return self.targets.get(name) or Target(name, self.layer, None)

    def changes(self, name: str) -> frozenset[str]:
        held = self.targets.get(name)
        if held is None or held.module == name:
            return changes(name)
        prefix = name[: len(name) - len(held.module)]
        return frozenset(prefix + module for module in changes(held.module))

    def module_id(self, config: int) -> Json:
        for name, held in self.targets.items():
            if held.module == DEVICE_SETTINGS and held.configuration_id == config:
                return self.unit_id(name)
        return self.unit_id(DEVICE_SETTINGS)

    def object_item(self, name: str, jobs: Sequence[int]) -> _Item:
        tie: _Tie = (1, 2, 0, name, 0, 0, "")
        return _Item(name, tie, (name,), tuple(jobs), object=self.objects[name])

    def write_item(self, module: str, jobs: Sequence[int]) -> _Item:
        if module in self.objects:
            return self.object_item(module, jobs)
        first, read, name = self.order[module]
        edits = tuple(
            edit
            for i in jobs
            for edit in (cast("Edit", self.jobs[i].edit), *self.jobs[i].extra)
        )
        staging = any(
            isinstance(fact, HaOff) for i in jobs for fact in self.jobs[i].job.creates
        )
        return _Item(
            module,
            (1, first, read, name, 0, 0, ""),
            (module,),
            tuple(jobs),
            edits=edits,
            staging=staging,
        )

    def send(self, sending: Sequence[int]) -> tuple[SaveStep, ...]:
        items: list[_Item] = []
        calls: list[tuple[_Tie, int, RoleEdit]] = []
        for index in sending:
            edit = self.jobs[index].edit
            if isinstance(edit, RoleEdit):
                tie = self.call_tie(edit.key, enable=edit.after is not None)
                calls.append((tie, index, edit))
        lock = role_modules()
        for tie, index, edit in sorted(calls):
            module_id = self.module_id(edit.key.configuration_id)
            call = role_call(edit, module_id, self.enterprise_id)
            if call is None:
                about: dict[str, Json] = {"hub": edit.key.hub, "role": edit.key.role}
                unit = Path((FieldStep(ROLE_UNIT),))
                path = self.jobs[index].path
                self.findings.append(
                    Finding(unit, path, "role_kind_unknown", "refusal", about)
                )
                continue
            key = edit.key
            place = (*lock, key.hub, key.configuration_id, key.segment_id)
            items.append(_Item(ROLE_UNIT, tie, place, (index,), call))
        self.left.difference_update(sending)
        waiting = frozenset(
            edit.key
            for i in self.left
            if isinstance(edit := self.jobs[i].edit, RoleEdit)
            and edit.after is not None
        )
        edited: dict[str, list[int]] = {}
        for index in sending:
            if not isinstance(self.jobs[index].edit, RoleEdit):
                edited.setdefault(self.jobs[index].job.target, []).append(index)
        items.extend(self.write_item(module, jobs) for module, jobs in edited.items())
        return self.round(items, waiting)

    def pairs(self, items: Sequence[_Item]) -> set[tuple[int, int]]:
        found: set[tuple[int, int]] = set()
        written = {item.target: i for i, item in enumerate(items) if item.call is None}
        creators: dict[tuple[str, Fact], list[int]] = {}
        for i, item in enumerate(items):
            for target in self.changes(item.target):
                later = written.get(target)
                if later is not None and later != i:
                    found.add((i, later))
            for job in item.jobs:
                for fact in self.jobs[job].job.creates:
                    creators.setdefault((item.target, fact), []).append(i)
        for i, item in enumerate(items):
            for job in item.jobs:
                for fact in self.jobs[job].job.needs_at_write:
                    found.update(
                        (j, i) for j in creators.get((item.target, fact), ()) if j != i
                    )
        return found

    def round(
        self, items: Sequence[_Item], waiting: frozenset[RoleKey]
    ) -> tuple[SaveStep, ...]:
        pairs = self.pairs(items)
        sequence = _sequence([item.tie for item in items], pairs)
        chosen = self.orders.get(len(self.must_precede))
        if chosen is not None:
            sequence = [sequence[k] for k in chosen]
        at = {item: place for place, item in enumerate(sequence)}
        after: dict[int, list[int]] = {}
        for earlier, later in pairs:
            after.setdefault(at[earlier], []).append(at[later])
        count = len(sequence)
        begin = self.steps
        fresh: dict[str, list[int]] = {}
        steps: list[SaveStep] = []
        for place, index in enumerate(sequence):
            item = items[index]
            step = self.made_step(item)
            if step is None:
                changed = fresh.get(item.target)
                since = (
                    tuple(begin + c for c in _last(changed, after, count))
                    if changed
                    else self.since.get(item.target)
                )
                step = self.bound(
                    self.write(
                        item.target, item.edits, waiting, since, staging=item.staging
                    )
                )
                fresh[item.target] = []
            for target in self.changes(item.target):
                fresh.setdefault(target, []).append(place)
            steps.append(step)
            self.steps += 1
        for target, changed in fresh.items():
            self.since[target] = tuple(begin + c for c in _last(changed, after, count))
        self.must_precede.append(tuple(sorted((at[i], at[j]) for i, j in pairs)))
        locks: dict[tuple[str | int, ...], list[int]] = {}
        for place, index in enumerate(sequence):
            locks.setdefault(items[index].lock, []).append(place)
        self.exclusive.append(
            tuple(Exclusive(lock, tuple(held)) for lock, held in locks.items())
        )
        return tuple(steps)

    def made_step(self, item: _Item) -> SaveStep | None:
        if item.call is not None:
            call = self.bound(item.call)
            if call.enable:
                self.answered[call.key] = self.steps
            return call
        if item.object is not None:
            made = self.bound(item.object)
            if made.op in {"insert", "create"}:
                self.made[made.unit] = self.steps
            return made
        return None

    def bound[S: SaveStep](self, step: S) -> S:
        if not self.minted.logical:
            return step
        made = self.made
        match step:
            case ModuleStep():
                refs = self.minted.bound(step.refs, made)
                return replaced(
                    step,
                    data=self.minted.bound(step.data, made),
                    refs=cast("dict[str, Json] | None", refs),
                )
            case ObjectStep():
                return replaced(step, row=self.minted.bound(step.row, made))
            case CreateStep():
                return replaced(step, params=self.minted.bound(step.params, made))
            case CallStep():
                return replaced(step, params=self.minted.bound_call(step.params, made))

    def write(
        self,
        module: str,
        edits: Sequence[Edit],
        waiting: frozenset[RoleKey],
        since: tuple[int, ...] | None,
        *,
        staging: bool = False,
    ) -> ModuleStep:
        record = record_of(self.units.get(module))
        target = self.target(module)
        root = root_of(target.module)
        data = apply(
            root, edits, record.get("data"), scope_of(target.module, target.layer)
        )
        known = self.unit_id(module)
        insert = known is None
        version = (
            None
            if insert
            else record.get("version")
            if not since
            else placeholder("version", *since)
        )
        refs = _refs(
            record.get("initialRefs" if staging else "refs"), self.answered, waiting
        )
        self.units[module] = {**record, "data": data}
        self.written.add(module)
        if insert:
            self.inserted[module] = self.steps
        sent = (
            without_row_values(root, data, target.layer, before=self.starts.get(module))
            if module in self.targets
            else data
        )
        if (
            target.module == DEVICE_SETTINGS
            and target.layer == "profile"
            and is_dict(sent)
        ):
            segments = sent.get("segments")
            config = target.configuration_id
            if config is None:
                config = whole(record.get("configurationId"))
            pending = {
                key.segment_id
                for key in waiting
                if key.configuration_id == config and key.role == "hub"
            } - segment_numbers(self.starts.get(module))
            if pending and is_list(segments):
                staged = dict(sent)
                staged["segments"] = [
                    _stage_hub_list(entry, pending) for entry in segments
                ]
                sent = staged
        return ModuleStep(
            target.module,
            known,
            version,
            sent,
            refs,
            insert,
            target.configuration_id,
            ha_disable=staging,
        )

    def unit_id(self, module: str) -> Json:
        known = whole(record_of(self.units.get(module)).get("id"))
        if known is None and module in self.inserted:
            return placeholder("answer", self.inserted[module], "id")
        return known

    def last(self, touched: Collection[str]) -> tuple[SaveStep, ...]:
        modules = [m for m in set(touched) - self.written if m in self.units]
        if not modules:
            return ()
        return self.round([self.write_item(m, ()) for m in modules], frozenset())

    def waited(self, wait: Wait[Fact, Pointer]) -> Json:
        match wait:
            case Missing(fact=fact):
                return {"requires": shown(fact)}
            case StillPointedAt(fact=fact, pointer=pointer):
                module = self.target(pointer.target).module
                where = _where(module, pointer.path, fact)
                return {"referred_by": {"unit": pointer.target, "path": where}}
            case StillNeeded(fact=fact, job=job):
                other = self.jobs[job]
                module = self.target(other.job.target).module
                where = _where(module, other.path, fact)
                return {"needed_by": {"unit": other.job.target, "path": where}}

    def cycle(
        self, stuck: Stuck[Fact, Pointer], reread: Reread | None
    ) -> list[Finding]:
        now = None if reread is None else reread(self.units)
        made = frozenset(f for j in self.jobs for f in j.job.creates)
        found: list[Finding] = []
        for index in sorted(stuck.waits):
            stuck_job = self.jobs[index]
            lacking: list[Json] = []
            for wait in stuck.waits[index]:
                if isinstance(wait, Missing) and wait.fact not in made:
                    shown_fact = shown(wait.fact)
                    if shown_fact not in lacking:
                        lacking.append(shown_fact)
            if lacking:
                found.append(
                    Finding(
                        Path((FieldStep(stuck_job.job.target),)),
                        stuck_job.path,
                        "reference_unknown",
                        "refusal",
                        {"requires": lacking},
                    )
                )
                continue
            waits: list[Json] = []
            for wait in _in_data_order(stuck.waits[index], now):
                shown_wait = self.waited(wait)
                if shown_wait not in waits:
                    waits.append(shown_wait)
            found.append(
                Finding(
                    Path((FieldStep(stuck_job.job.target),)),
                    stuck_job.path,
                    "cycle",
                    "refusal",
                    {"waits_on": waits},
                )
            )
        return found


def _read_order(
    units: Mapping[str, Json], targets: Mapping[str, Target]
) -> dict[str, tuple[int, int, str]]:
    found = read_order(units)
    for at, name in enumerate(units):
        held = targets.get(name)
        if held is not None and held.module != name:
            found[name] = (held.module != DEVICE_SETTINGS, at, name)
    return found


def _positions(
    ends: Mapping[str, Ends], config: int | None, targets: Mapping[str, Target]
) -> tuple[dict[RoleKey, int], dict[RoleKey, int]]:
    if not targets:
        held = ends.get(DEVICE_SETTINGS)
        return _listed(held, config, end=False), _listed(held, config, end=True)
    before: dict[RoleKey, int] = {}
    after: dict[RoleKey, int] = {}
    for name, target in targets.items():
        if target.module != DEVICE_SETTINGS or name not in ends:
            continue
        own = config if target.configuration_id is None else target.configuration_id
        before.update(_listed(ends[name], own, end=False))
        after.update(_listed(ends[name], own, end=True))
    return before, after


def _in_data_order(
    waits: Sequence[Wait[Fact, Pointer]],
    now: Mapping[Fact, Sequence[Pointer]] | None,
) -> list[Wait[Fact, Pointer]]:
    if now is None:
        return list(waits)
    found: list[Wait[Fact, Pointer]] = []
    for (fact, pointed), group in groupby(
        waits, key=lambda w: (w.fact, isinstance(w, StillPointedAt))
    ):
        held = list(group)
        if pointed:
            ranks = {p: r for r, p in reversed(list(enumerate(now.get(fact, ()))))}
            held.sort(
                key=lambda w: ranks.get(
                    cast("StillPointedAt[Fact, Pointer]", w).pointer, len(ranks)
                )
            )
        found.extend(held)
    return found


def emit(  # noqa: PLR0913 (what the steps are made from)
    result: Rounds | Stuck[Fact, Pointer],
    jobs: Sequence[EditJob[Edit | RoleEdit, Fact]],
    units: Mapping[str, Json],
    *,
    ends: Mapping[str, Ends],
    config: int | None,
    enterprise_id: int | None,
    touched: Collection[str],
    reread: Reread | None = None,
    orders: Mapping[int, Sequence[int]] | None = None,
    layer: Layer,
    targets: Mapping[str, Target] | None = None,
) -> Emitted:
    """The steps of each round, or the rounds sent and why the rest are stuck."""
    found = emit_save(
        result,
        jobs,
        units,
        ends=ends,
        config=config,
        enterprise_id=enterprise_id,
        touched=touched,
        reread=reread,
        orders=orders,
        layer=layer,
        targets=targets,
    )
    return cast("Emitted", found)


def emit_save(  # noqa: PLR0913 (what the steps are made from)
    result: Rounds | Stuck[Fact, Pointer],
    jobs: Sequence[EditJob[Edit | RoleEdit, Fact]],
    units: Mapping[str, Json],
    *,
    ends: Mapping[str, Ends],
    config: int | None,
    enterprise_id: int | None,
    touched: Collection[str],
    reread: Reread | None = None,
    orders: Mapping[int, Sequence[int]] | None = None,
    layer: Layer,
    targets: Mapping[str, Target] | None = None,
    objects: Mapping[str, ObjectStep | CreateStep] | None = None,
    minted: Minted = NO_MINTED,
) -> Emitted[SaveStep]:
    """As ``emit``, with an ``ObjectStep`` for each object unit's jobs in a round."""
    found = targets or {}
    emitter = _Emitter(
        jobs,
        enterprise_id,
        _read_order(units, found),
        _positions(ends, config, found),
        dict(units),
        orders or {},
        layer,
        found,
        objects or {},
        {name: record_of(unit).get("data") for name, unit in units.items()},
        minted,
        set(range(len(jobs))),
    )
    rounds = [emitter.send(sent) for sent in result.rounds]
    if isinstance(result, Stuck):
        # A stuck job's pointers are listed in the order the data now holds them.
        again = reread if result.rounds else None
        stuck = emitter.cycle(result, again)
        findings = (*emitter.findings, *stuck)
    else:
        last = emitter.last(touched)
        if last:
            rounds.append(last)
        findings = tuple(emitter.findings)
    return Emitted(
        tuple(rounds),
        findings,
        tuple(emitter.must_precede),
        tuple(emitter.exclusive),
    )
