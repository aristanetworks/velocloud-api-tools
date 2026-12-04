"""Edges and profiles a save creates or deletes, and the facts that order them."""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Literal

from pyvelo.engine.contracts import CreateStep, read_edits
from pyvelo.engine.diff import Add, Edit, Locator, Remove, Set
from pyvelo.engine.facts import Answer, answer_of
from pyvelo.engine.findings import Finding, of_error
from pyvelo.engine.jobs import EditJob, Pointer, fold
from pyvelo.engine.json import Absent, Json, copy_json, is_dict, is_list
from pyvelo.engine.order import Job
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.records import Context, DocumentError
from pyvelo.engine.requires import EdgeKnown, Fact, ProfileKnown, SegmentOn
from pyvelo.engine.schema import CREATES_ROOT, LicenseIdentity, schema_of

type CreateKind = Literal["profile", "edge"]

COLLECTIONS: Final[Mapping[CreateKind, str]] = MappingProxyType(
    {"profile": "profiles", "edge": "edges"}
)
ROOT: Final = schema_of(CREATES_ROOT)
_SENT_ONLY: Final = frozenset({"profile"})
GLOBAL_SEGMENT: Final = 0


@dataclass(frozen=True, slots=True)
class CreateUnit:
    kind: CreateKind
    address: str
    stored: Json | None
    end: Json | None


@dataclass(frozen=True, slots=True)
class CreatePlan:
    units: Mapping[str, CreateUnit]
    findings: tuple[Finding, ...]
    stored: Json = None


NO_CREATES: Final = CreatePlan(MappingProxyType({}), ())


def address_of(kind: CreateKind, name: str) -> str:
    return f"{COLLECTIONS[kind]}[{name}]"


def _item_path(kind: CreateKind, name: str) -> Path:
    return Path((FieldStep(COLLECTIONS[kind]), ItemStep(name)))


def _rows(stored: Json, kind: CreateKind) -> dict[str, dict[str, Json]]:
    held = stored.get(COLLECTIONS[kind]) if is_dict(stored) else None
    if not is_list(held):
        return {}
    return {
        name: row
        for row in held
        if is_dict(row) and isinstance(name := row.get("name"), str)
    }


def _completed(stored: Json) -> dict[str, Json]:
    held = stored if is_dict(stored) else {}
    out = dict(held)
    for wire in COLLECTIONS.values():
        rows = held.get(wire)
        out[wire] = copy_json(rows) if is_list(rows) else []
    return out


def _refused(address: str, path: Path, rule: str, data: dict[str, Json]) -> Finding:
    return Finding(Path((FieldStep(address),)), path, rule, "refusal", data)


def _touched(edit: Edit) -> tuple[CreateKind, str] | None:
    steps = edit.path.steps
    head = steps[0] if steps else None
    kind: CreateKind | None = next(
        (k for k, wire in COLLECTIONS.items() if FieldStep(wire) == head), None
    )
    if kind is None:
        return None
    if isinstance(edit, Add) and len(steps) == 1:
        name = edit.item.get("name") if is_dict(edit.item) else None
        return (kind, name) if isinstance(name, str) else None
    item = steps[1] if len(steps) > 1 else None
    if isinstance(item, ItemStep) and isinstance(item.key, str):
        return kind, item.key
    return None


def _record_change(kind: CreateKind, name: str, edit: Edit) -> Finding:
    steps = edit.path.steps[2:]
    field = steps[0]
    data: dict[str, Json] = {
        "field": field.wire if isinstance(field, FieldStep) else None
    }
    if isinstance(edit, Set):
        data["stored"] = None if isinstance(edit.before, Absent) else edit.before
        data["document"] = None if isinstance(edit.after, Absent) else edit.after
    return _refused(address_of(kind, name), Path(steps), "record_change", data)


@dataclass(slots=True)
class _Reading:
    stored: dict[str, Json]
    end: Json
    ctx: Context
    findings: list[Finding]

    def created(self, kind: CreateKind) -> frozenset[str]:
        return frozenset(_rows(self.end, kind)) - frozenset(_rows(self.stored, kind))

    def profile_id(self, edge: str, profile: Json) -> Json | Finding:
        path = Path((FieldStep("profile"),))
        data: dict[str, Json] = {"kind": "profile", "name": profile}
        refused = _refused(address_of("edge", edge), path, "names", data)
        if not isinstance(profile, str):
            return refused
        held = _rows(self.stored, "profile").get(profile)
        if held is not None and isinstance(found := held.get("id"), int):
            return found
        if profile in self.created("profile"):
            return answer_of(Answer(address_of("profile", profile), "id"))
        return refused

    def license_id(self, edge: str, license_sku: Json) -> Json | Finding:
        names = self.ctx.names
        data: dict[str, Json] = {"kind": "license", "sku": license_sku}
        path = Path((FieldStep("license"),))
        refused = _refused(address_of("edge", edge), path, "names", data)
        if names is None or not isinstance(license_sku, str):
            return refused
        try:
            held = names.identities(LicenseIdentity)
        except LookupError:
            return refused
        found = [lic.id for lic in held if lic.sku == license_sku]
        return found[0] if len(found) == 1 else refused

    def created_end(self, kind: CreateKind, row: dict[str, Json]) -> Json | None:
        name = row.get("name")
        if not isinstance(name, str):
            return None
        out: dict[str, Json] = {"name": name}
        if kind == "edge":
            profile = self.profile_id(name, row.get("profile"))
            license_id = self.license_id(name, row.get("license"))
            if isinstance(profile, Finding) or isinstance(license_id, Finding):
                found = (profile, license_id)
                self.findings.extend(f for f in found if isinstance(f, Finding))
                return None
            out = {
                "profile": row.get("profile"),
                "configurationId": profile,
                "name": name,
                "modelNumber": row.get("model"),
                "edgeLicenseId": license_id,
            }
            if row.get("site") is not None:
                out["site"] = row["site"]
        if row.get("description") is not None:
            out["description"] = row["description"]
        return out


def _model_refusals(
    units: Mapping[str, CreateUnit],
    models: Mapping[str, frozenset[str]],
    template: frozenset[str] | None,
    created: frozenset[str],
) -> list[Finding]:
    found: list[Finding] = []
    for unit in units.values():
        if unit.kind != "edge" or unit.stored is not None:
            continue
        profile = _held(unit.end, "profile") or ""
        model = _held(unit.end, "modelNumber") or ""
        held = template if profile in created else models.get(profile)
        if held is not None and model in held:
            continue
        data: dict[str, Json] = {
            "edge": _name(unit),
            "model": model,
            "profile": profile,
        }
        path = Path((FieldStep("model"),))
        found.append(_refused(unit.address, path, "edge_model_not_on_profile", data))
    return found


def plan_creates(
    stored: Json,
    document: Json,
    ctx: Context,
    *,
    models: Mapping[str, frozenset[str]] | None = None,
    template: frozenset[str] | None = None,
) -> CreatePlan:
    """The edges and profiles *document* creates or deletes, or why it cannot.

    With *models*, the model sections each stored profile's device settings hold
    (*template* for a profile this save clones), a new edge of a model its profile
    lacks is refused.
    """
    held = _completed(stored)
    try:
        edits = read_edits(ROOT, held, document, ctx, None)
    except DocumentError as error:
        return CreatePlan(MappingProxyType({}), (of_error(Path(()), error),), held)
    locator = Locator(ROOT, copy_json(held), ctx.scope)
    touched: dict[tuple[CreateKind, str], list[Edit]] = {}
    for edit in edits:
        locator.change(edit)
        found = _touched(edit)
        if found is not None:
            touched.setdefault(found, []).append(edit)
    reading = _Reading(held, locator.value, ctx, [])
    units: dict[str, CreateUnit] = {}
    for (kind, name), mine in touched.items():
        was = _rows(held, kind).get(name)
        now = _rows(reading.end, kind).get(name)
        address = address_of(kind, name)
        if was is not None and now is not None:
            reading.findings.extend(_record_change(kind, name, e) for e in mine)
        elif was is not None:
            units[address] = CreateUnit(kind, address, was, None)
        elif now is not None:
            end = reading.created_end(kind, now)
            if end is not None:
                units[address] = CreateUnit(kind, address, None, end)
    if models is not None:
        created = reading.created("profile")
        reading.findings.extend(_model_refusals(units, models, template, created))
    return CreatePlan(MappingProxyType(units), tuple(reading.findings), held)


def _name(unit: CreateUnit) -> str:
    held = unit.end if unit.end is not None else unit.stored
    found = held.get("name") if is_dict(held) else None
    return found if isinstance(found, str) else ""


def _held(value: Json, key: str) -> str | None:
    found = value.get(key) if is_dict(value) else None
    return found if isinstance(found, str) else None


def _pointer(unit: CreateUnit) -> Pointer:
    path = _item_path(unit.kind, _name(unit))
    return Pointer(unit.address, fold(path), path)


def _created_profiles(plan: CreatePlan) -> frozenset[str]:
    return frozenset(
        _name(unit)
        for unit in plan.units.values()
        if unit.kind == "profile" and unit.stored is None
    )


def _job(
    unit: CreateUnit,
    created: frozenset[str],
    logical: Mapping[str, str],
    ids: Mapping[str, int],
) -> Job[Fact, Pointer]:
    if unit.kind == "profile":
        known = ProfileKnown(_name(unit))
        if unit.end is None:
            return Job(unit.address, deletes=(known,))
        made = SegmentOn(ids[unit.address], GLOBAL_SEGMENT)
        return Job(unit.address, creates=frozenset({known, made}))
    if unit.end is None:
        stored = _held(unit.stored, "logicalId")
        profile = _held(unit.stored, "profile")
        return Job(
            unit.address,
            deletes=(EdgeKnown(stored.lower()),) if stored else (),
            stops_pointing=frozenset(
                {(ProfileKnown(profile), _pointer(unit))} if profile else ()
            ),
        )
    profile = _held(unit.end, "profile") or ""
    return Job(
        unit.address,
        needs_before=(ProfileKnown(profile),) if profile in created else (),
        creates=frozenset({EdgeKnown(logical[unit.address].lower())}),
        starts_pointing=((ProfileKnown(profile), _pointer(unit)),),
    )


def _edit(unit: CreateUnit) -> Edit:
    path = _item_path(unit.kind, _name(unit))
    if unit.end is None:
        return Remove(path, unit.stored)
    return Add(path, unit.end, None)


def create_jobs(
    plan: CreatePlan, logical: Mapping[str, str], ids: Mapping[str, int]
) -> tuple[EditJob[Edit, Fact], ...]:
    """One job per create or delete; an edge waits for a profile this save creates."""
    created = _created_profiles(plan)
    return tuple(
        EditJob(
            _edit(unit),
            _item_path(unit.kind, _name(unit)),
            _job(unit, created, logical, ids),
        )
        for unit in plan.units.values()
    )


def create_pointers(plan: CreatePlan) -> dict[Fact, tuple[Pointer, ...]]:
    """Each stored edge pointing at its profile, so the profile's delete waits."""
    found: dict[Fact, tuple[Pointer, ...]] = {}
    for name, row in _rows(plan.stored, "edge").items():
        profile = _held(row, "profile")
        if profile is None:
            continue
        unit = CreateUnit("edge", address_of("edge", name), row, None)
        fact = ProfileKnown(profile)
        found[fact] = (*found.get(fact, ()), _pointer(unit))
    return found


def create_step(unit: CreateUnit) -> CreateStep:
    """The unit's create or delete request."""
    if unit.end is None:
        held = unit.stored.get("id") if is_dict(unit.stored) else None
        return CreateStep(unit.kind, unit.address, "delete", {"id": held})
    end = unit.end if is_dict(unit.end) else {}
    params = {k: v for k, v in end.items() if k not in _SENT_ONLY}
    return CreateStep(unit.kind, unit.address, "create", params)


def created_names(plan: CreatePlan) -> Mapping[CreateKind, frozenset[str]]:
    """The names of the edges and profiles the plan creates, by kind."""
    return {
        kind: frozenset(
            _name(unit)
            for unit in plan.units.values()
            if unit.kind == kind and unit.stored is None
        )
        for kind in COLLECTIONS
    }
