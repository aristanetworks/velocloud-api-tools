"""One save over several configurations and enterprise objects, ordered together."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Literal

from pyvelo.engine.configuration import Prepared, Unit, prepare_configuration
from pyvelo.engine.creates import (
    GLOBAL_SEGMENT,
    NO_CREATES,
    CreatePlan,
    address_of,
    create_jobs,
    create_pointers,
    create_step,
    created_names,
)
from pyvelo.engine.diff import Edit
from pyvelo.engine.emit import (
    SaveStep,
    Target,
    emit_save,
    unbound_refusals,
    unplaced_refusals,
)
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import Finding, refusals
from pyvelo.engine.jobs import EditJob, Pointer
from pyvelo.engine.json import Json, is_dict
from pyvelo.engine.minted import Minted, is_minted, mint
from pyvelo.engine.objects import (
    ObjectPlan,
    break_name_cycles,
    object_jobs,
    stored_rows,
    unit_step,
)
from pyvelo.engine.order import Start, order
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.records import Context
from pyvelo.engine.requires import (
    EdgeKnown,
    Exists,
    Fact,
    HubListed,
    Jobs,
    RoleEnabled,
    SegmentOn,
    SetMember,
    StoredRows,
    jobs_of,
)
from pyvelo.engine.roles import ROLE_UNIT, RoleEdit, RoleKey
from pyvelo.engine.schedule import Plan, SimState
from pyvelo.engine.schema import MODULE_ROOTS, SEGMENT_MODULES

_NO_ROLES: Mapping[RoleKey, Json] = MappingProxyType({})


@dataclass(frozen=True, slots=True)
class ConfigurationPart:
    kind: Literal["edge", "profile"]
    configuration_id: int
    units: Mapping[str, Unit]
    documents: Mapping[str, Json]
    profile: Mapping[str, Json] | None = None
    before: Mapping[str, Json] | None = None
    stored_roles: Mapping[RoleKey, Json] = _NO_ROLES
    name: str | None = None


def _address(configuration_id: int) -> str:
    return f"configurations[{configuration_id}]"


def _addressed(found: Finding, address: str | None) -> Finding:
    steps = found.unit.steps
    head = steps[0] if steps else None
    if address is None or not isinstance(head, FieldStep):
        return found
    if head.wire not in MODULE_ROOTS:
        return found
    unit = Path((FieldStep(f"{address}.{head.wire}"), *steps[1:]))
    return replace(found, unit=unit)


def _configuration_of(fact: Fact) -> int | None:
    match fact:
        case SegmentOn(configuration=config):
            return config
        case RoleEnabled(key=key) | HubListed(key=key):
            return key.configuration_id
        case SetMember(configuration=config):
            return config
        case _:
            return None


def _router(
    made: Sequence[tuple[int, Jobs]], other: Callable[[Fact], bool]
) -> Callable[[Fact], bool]:
    by_config: dict[int | None, Callable[[Fact], bool]] = {
        config: jobs.start.exists for config, jobs in made
    }
    rest = made[0][1].start.exists if len(made) == 1 else other

    def exists(fact: Fact) -> bool:
        return by_config.get(_configuration_of(fact), rest)(fact)

    return exists


def _names(rows: StoredRows | None) -> dict[str, frozenset[str]]:
    return {
        kind: frozenset(
            name
            for row in held
            if is_dict(row) and isinstance(name := row.get("name"), str)
        )
        for kind, held in (rows or {}).items()
    }


def _shifted(
    job: EditJob[Edit | RoleEdit, Fact], offset: int
) -> EditJob[Edit | RoleEdit, Fact]:
    if not job.job.after:
        return job
    after = frozenset(at + offset for at in job.job.after)
    return EditJob(job.edit, job.path, replace(job.job, after=after))


@dataclass(slots=True)
class _Joined:
    jobs: list[EditJob[Edit | RoleEdit, Fact]]
    pointers: dict[Fact, tuple[Pointer, ...]]
    units: dict[str, Json]
    targets: dict[str, Target]
    touched: list[str]

    def add(
        self, address: str | None, part: ConfigurationPart, ready: Prepared, made: Jobs
    ) -> None:
        offset = len(self.jobs)
        self.jobs.extend(_shifted(job, offset) for job in made.jobs)
        for fact, held in made.start.pointers.items():
            self.pointers[fact] = (*self.pointers.get(fact, ()), *held)
        config = None if address is None else part.configuration_id
        for module, unit in ready.state.units.items():
            name = module if address is None else f"{address}.{module}"
            self.units[name] = unit
            self.targets[name] = Target(module, ready.state.layer, config)
        self.touched.extend(
            module if address is None else f"{address}.{module}"
            for module in ready.touched
        )


def _prepared(
    parts: Sequence[ConfigurationPart],
    facts: Facts,
    ctx: Context,
    in_use: Literal["refuse", "warn"],
    address: Callable[[int], str | None],
) -> tuple[list[tuple[ConfigurationPart, Prepared]], list[Finding]]:
    found: list[tuple[ConfigurationPart, Prepared]] = []
    findings: list[Finding] = []
    for part in parts:
        made = prepare_configuration(
            part.kind,
            part.configuration_id,
            part.units,
            part.documents,
            facts,
            ctx,
            profile=part.profile,
            before=part.before,
            stored_roles=part.stored_roles,
            in_use=in_use,
        )
        at = address(part.configuration_id)
        findings.extend(_addressed(f, at) for f in made.findings)
        if not isinstance(made, Plan):
            found.append((part, made))
    return found, findings


def _segments_created(
    parts: Sequence[ConfigurationPart],
    objects: ObjectPlan,
    address: Callable[[int], str | None],
) -> list[Finding]:
    created = {
        name.casefold(): name
        for unit in objects.units.values()
        if unit.kind == "segments"
        and unit.stored is None
        and is_dict(unit.end)
        and isinstance(name := unit.end.get("name"), str)
    }
    found: list[Finding] = []
    if not created:
        return found
    for part in parts:
        at = address(part.configuration_id)
        for module in SEGMENT_MODULES:
            document = part.documents.get(module)
            held = document.get("segments") if is_dict(document) else None
            if not is_dict(held):
                continue
            for key in held:
                name = created.get(key.casefold())
                if name is None:
                    continue
                unit = module if at is None else f"{at}.{module}"
                path = Path((FieldStep("segments"), ItemStep(key)))
                about: dict[str, Json] = {"segment": name}
                found.append(
                    Finding(
                        Path((FieldStep(unit),)),
                        path,
                        "segment_created_in_this_save",
                        "refusal",
                        about,
                    )
                )
    return found


def _written_created(
    parts: Sequence[ConfigurationPart], creates: CreatePlan
) -> list[Finding]:
    made = created_names(creates)
    found: list[Finding] = []
    for part in parts:
        if part.name is None or part.name not in made[part.kind]:
            continue
        about: dict[str, Json] = {"kind": part.kind, "name": part.name}
        unit = Path((FieldStep(address_of(part.kind, part.name)),))
        found.append(
            Finding(unit, Path(()), "created_configuration_written", "refusal", about)
        )
    return found


def _hub_waits_for_edge(
    job: EditJob[Edit | RoleEdit, Fact], minted: frozenset[str]
) -> EditJob[Edit | RoleEdit, Fact]:
    edit = job.edit
    if not isinstance(edit, RoleEdit) or edit.after is None:
        return job
    if edit.key.hub not in minted:
        return job
    needs = (*job.job.needs_before, EdgeKnown(edit.key.hub))
    return EditJob(edit, job.path, replace(job.job, needs_before=needs))


def _without_minted_item(path: Path) -> Path:
    last = path.steps[-1] if path.steps else None
    if isinstance(last, ItemStep) and isinstance(last.key, str) and is_minted(last.key):
        return Path(path.steps[:-1])
    return path


def _segments_on_created(
    jobs: Sequence[EditJob[Edit | RoleEdit, Fact]], minted: Minted, facts: Facts
) -> list[Finding]:
    found: list[Finding] = []
    for each in jobs:
        for fact in (*each.job.needs_before, *each.job.needs_at_write):
            if not isinstance(fact, SegmentOn) or fact.segment == GLOBAL_SEGMENT:
                continue
            unit = minted.object_ids.get(fact.configuration)
            if unit is None:
                continue
            held = facts.segments.get(fact.segment)
            about: dict[str, Json] = {
                "profile": minted.named[unit][1],
                "segment": fact.segment if held is None else held.name,
            }
            found.append(
                Finding(
                    Path((FieldStep(each.job.target),)),
                    _without_minted_item(each.path),
                    "segment_on_created_profile",
                    "refusal",
                    about,
                )
            )
    return found


def _minted_context(
    minted: Minted, facts: Facts, ctx: Context
) -> tuple[Facts, Context]:
    if not minted.logical and not minted.renamed:
        return facts, ctx
    names = None if ctx.names is None else minted.names(ctx.names)
    return minted.facts(facts), replace(ctx, names=names)


def _reread(
    made: Sequence[Jobs],
) -> Callable[[Mapping[str, Json]], Mapping[Fact, Sequence[Pointer]]]:
    def reread(units: Mapping[str, Json]) -> Mapping[Fact, Sequence[Pointer]]:
        found: dict[Fact, tuple[Pointer, ...]] = {}
        for jobs in made:
            for fact, held in jobs.pointers(units).items():
                found[fact] = (*found.get(fact, ()), *held)
        return found

    return reread


def plan_save(  # noqa: PLR0913 (the parts, the objects, what they are read against and how)
    parts: Sequence[ConfigurationPart],
    objects: ObjectPlan,
    facts: Facts,
    ctx: Context,
    *,
    in_use: Literal["refuse", "warn"] = "refuse",
    enterprise_id: int | None = None,
    creates: CreatePlan | None = None,
) -> Plan[SaveStep]:
    """The rounds that take every part and object to its documents, or the refusals."""
    records = creates or NO_CREATES
    qualified = len(parts) > 1 or bool(objects.units) or bool(records.units)

    def address(config: int) -> str | None:
        return _address(config) if qualified else None

    early = [*records.findings, *_written_created(parts, records)]
    early.extend(_segments_created(parts, objects, address))
    if refusals(early):
        return Plan((), (*objects.findings, *early))
    minted = mint(objects, records)
    facts, ctx = _minted_context(minted, facts, ctx)
    prepared, findings = _prepared(parts, facts, ctx, in_use, address)
    findings = [*objects.findings, *early, *findings]
    if refusals(findings):
        return Plan((), tuple(findings))
    rows = stored_rows(objects)
    made = [
        (
            part.configuration_id,
            jobs_of(
                ready.pending,
                ready.roles,
                ready.state,
                objects=rows,
                address=address(part.configuration_id),
            ),
        )
        for part, ready in prepared
    ]
    unbound = [found for _, jobs in made for found in jobs.unbound]
    if unbound:
        return Plan((), (*findings, *unbound_refusals(unbound)))
    unplaced = [found for _, jobs in made for found in jobs.unplaced]
    if unplaced:
        return Plan((), (*findings, *unplaced_refusals(unplaced)))
    joined = _Joined([], {}, {}, {}, [])
    for (part, ready), (_, jobs) in zip(prepared, made, strict=True):
        joined.add(address(part.configuration_id), part, ready, jobs)
    new_edges = frozenset(
        logical for logical, unit in minted.logical.items() if unit.startswith("edges[")
    )
    if new_edges:
        joined.jobs[:] = [_hub_waits_for_edge(j, new_edges) for j in joined.jobs]
        held = _segments_on_created(joined.jobs, minted, facts)
        if held:
            return Plan((), (*findings, *held))
    broken = break_name_cycles(objects)
    logical_of = minted.logical_of()
    joined.jobs.extend(
        EditJob(j.edit, j.path, j.job)
        for j in object_jobs(broken, _names(rows), logical_of)
    )
    joined.jobs.extend(
        EditJob(j.edit, j.path, j.job)
        for j in create_jobs(
            records, logical_of, {u: n for n, u in minted.object_ids.items()}
        )
    )
    for fact, held in create_pointers(records).items():
        joined.pointers[fact] = (*joined.pointers.get(fact, ()), *held)
    roles = {k: v for _, r in prepared for k, v in r.state.roles.items()}
    rest = Exists(SimState({}, roles, facts, "profile"), None, objects=rows)
    start = Start(
        _router(made, rest) if made else rest,
        joined.pointers,
        frozenset({ROLE_UNIT}),
    )
    emitted = emit_save(
        order([each.job for each in joined.jobs], start),
        joined.jobs,
        joined.units,
        ends={name: ends for _, jobs in made for name, ends in jobs.ends.items()},
        config=made[0][1].config if len(made) == 1 else None,
        enterprise_id=enterprise_id,
        touched=joined.touched,
        reread=_reread([jobs for _, jobs in made]),
        layer=prepared[0][0].kind if prepared else "profile",
        targets=joined.targets,
        objects={
            **{
                name: unit_step(unit)
                for name, unit in broken.units.items()
                if unit.edits
            },
            **{name: create_step(unit) for name, unit in records.units.items()},
        },
        minted=minted,
    )
    return Plan(
        emitted.rounds,
        (*findings, *emitted.findings),
        emitted.must_precede,
        emitted.exclusive,
    )
