from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from itertools import groupby
from typing import Final, cast

from pyvelo.engine.contracts import (
    CALL_ORDER,
    PROPAGATION,
    CallStep,
    ModuleStep,
    placeholder,
    role_call,
)
from pyvelo.engine.diff import Edit, apply
from pyvelo.engine.findings import Finding
from pyvelo.engine.jobs import EditJob, Ends, Pointer, record_of, root_of, scope_of
from pyvelo.engine.json import Json, is_dict, is_list, whole
from pyvelo.engine.order import (
    Missing,
    Rounds,
    StillNeeded,
    StillPointedAt,
    Stuck,
    Wait,
)
from pyvelo.engine.paths import FieldStep, Path, PathError, render
from pyvelo.engine.requires import (
    DEVICE_SETTINGS,
    Fact,
    HubListed,
    RoleEnabled,
    Unbound,
    read_order,
    shown,
)
from pyvelo.engine.roles import ROLE_UNIT, ROLES, RoleEdit, RoleKey, role_places
from pyvelo.engine.schema import MODULE_ROOTS

type Step = ModuleStep | CallStep
type Reread = Callable[[Mapping[str, Json]], Mapping[Fact, Sequence[Pointer]]]

_ANSWER_PARTS: Final = 6


@dataclass(frozen=True, slots=True)
class Emitted:
    rounds: tuple[tuple[Step, ...], ...]
    findings: tuple[Finding, ...]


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


def _where(target: str, path: Path, fact: Fact) -> str:
    if target not in MODULE_ROOTS:
        return shown(RoleEnabled(fact.key) if isinstance(fact, HubListed) else fact)
    try:
        return render(path, root_of(target))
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


@dataclass(slots=True)
class _Emitter:
    jobs: Sequence[EditJob[Edit | RoleEdit, Fact]]
    enterprise_id: int | None
    order: dict[str, tuple[int, int, str]]
    positions: tuple[dict[RoleKey, int], dict[RoleKey, int]]
    units: dict[str, Json]
    left: set[int] = field(default_factory=set[int])
    written: set[str] = field(default_factory=set[str])
    steps: int = 0
    inserted: dict[str, int] = field(default_factory=dict[str, int])
    stale: dict[str, int] = field(default_factory=dict[str, int])
    answered: dict[RoleKey, int] = field(default_factory=dict[RoleKey, int])
    findings: list[Finding] = field(default_factory=list[Finding])

    def send(self, sending: Sequence[int]) -> tuple[Step, ...]:
        steps: list[Step] = []
        module_id = self.unit_id(DEVICE_SETTINGS)
        calls = [i for i in sending if isinstance(self.jobs[i].edit, RoleEdit)]
        for index in sorted(calls, key=self.call_order):
            sent = self.jobs[index]
            edit = cast("RoleEdit", sent.edit)
            call = role_call(edit, module_id, self.enterprise_id)
            if call is None:
                about: dict[str, Json] = {"hub": edit.key.hub, "role": edit.key.role}
                unit = Path((FieldStep(ROLE_UNIT),))
                self.findings.append(
                    Finding(unit, sent.path, "role_kind_unknown", "refusal", about)
                )
                continue
            if call.enable:
                self.answered[edit.key] = self.steps
            steps.append(call)
            self.staled(ROLE_UNIT)
            self.steps += 1
        self.left.difference_update(sending)
        waiting = frozenset(
            edit.key
            for i in self.left
            if isinstance(edit := self.jobs[i].edit, RoleEdit)
            and edit.after is not None
        )
        edits: dict[str, list[Edit]] = {}
        for index in sending:
            edit = self.jobs[index].edit
            if not isinstance(edit, RoleEdit):
                edits.setdefault(self.jobs[index].job.target, []).append(edit)
        modules = sorted(edits, key=self.order.__getitem__)
        steps.extend(self.write(module, edits[module], waiting) for module in modules)
        return tuple(steps)

    def write(
        self, module: str, edits: Sequence[Edit], waiting: frozenset[RoleKey]
    ) -> ModuleStep:
        record = record_of(self.units.get(module))
        data = apply(root_of(module), edits, record.get("data"), scope_of(module))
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
        known = whole(record_of(self.units.get(module)).get("id"))
        if known is None and module in self.inserted:
            return placeholder("answer", self.inserted[module], "id")
        return known

    def staled(self, cause: str) -> None:
        for row in PROPAGATION:
            if row.effect == "stale" and row.cause == cause:
                self.stale.update(dict.fromkeys(row.targets, self.steps))

    def call_order(self, index: int) -> tuple[int, int, RoleKey]:
        edit = cast("RoleEdit", self.jobs[index].edit)
        enable = edit.after is not None
        kind = CALL_ORDER.index((enable, edit.key.role))
        places = self.positions[enable]
        return (kind, places.get(edit.key, len(places)), edit.key)

    def last(self, touched: Collection[str]) -> tuple[Step, ...]:
        modules = sorted(
            (m for m in set(touched) - self.written if m in self.units),
            key=self.order.__getitem__,
        )
        return tuple(self.write(m, [], frozenset()) for m in modules)

    def waited(self, wait: Wait[Fact, Pointer]) -> Json:
        match wait:
            case Missing(fact=fact):
                return {"requires": shown(fact)}
            case StillPointedAt(fact=fact, pointer=pointer):
                where = _where(pointer.target, pointer.path, fact)
                return {"referred_by": {"unit": pointer.target, "path": where}}
            case StillNeeded(fact=fact, job=job):
                other = self.jobs[job]
                where = _where(other.job.target, other.path, fact)
                return {"needed_by": {"unit": other.job.target, "path": where}}

    def cycle(
        self, stuck: Stuck[Fact, Pointer], reread: Reread | None
    ) -> list[Finding]:
        now = None if reread is None else reread(self.units)
        found: list[Finding] = []
        for index in sorted(stuck.waits):
            waits: list[Json] = []
            for wait in _in_data_order(stuck.waits[index], now):
                shown_wait = self.waited(wait)
                if shown_wait not in waits:
                    waits.append(shown_wait)
            stuck_job = self.jobs[index]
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
) -> Emitted:
    """The steps of each round, or the rounds sent and why the rest are stuck."""
    held = ends.get(DEVICE_SETTINGS)
    emitter = _Emitter(
        jobs,
        enterprise_id,
        read_order(units),
        (_listed(held, config, end=False), _listed(held, config, end=True)),
        dict(units),
        set(range(len(jobs))),
    )
    rounds = [emitter.send(sent) for sent in result.rounds]
    if isinstance(result, Stuck):
        # A stuck job's pointers are listed in the order the data now holds them.
        again = reread if result.rounds else None
        stuck = emitter.cycle(result, again)
        return Emitted(tuple(rounds), (*emitter.findings, *stuck))
    last = emitter.last(touched)
    if last:
        rounds.append(last)
    return Emitted(tuple(rounds), tuple(emitter.findings))
