import shutil
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Final

import pytest
from config_strategies import Drawn
from lab_stages import snapshot
from pyvelo.manage import bindings
from pyvelo.manage.bindings.base import Source
from pyvelo.manage.bindings.vpn_get import shown_roles
from pyvelo.manage.defaults import with_defaults
from pyvelo.manage.flatten import Flat
from pyvelo.manage.life import Life
from pyvelo.manage.lifecycle import Facts, Guard, Line, Read, life_of, possible
from pyvelo.manage.load import Documents, document_files, load_documents
from pyvelo.manage.model import Edge, Profile, Resource, ResourceKey, Target
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.edge import EdgeSegment
from pyvelo.manage.model.edge_overrides import EdgeInterface
from pyvelo.manage.model.profile import Segment, Vpn
from pyvelo.manage.operations.change import SetDeviceSecretsOff
from pyvelo.manage.operations.create import (
    CreateAddressGroup,
    CreateProfile,
    ProvisionEdge,
)
from pyvelo.manage.operations.roles import (
    DisableBackhaul,
    EnableBackhaul,
    EnableHub,
    HubRole,
)
from pyvelo.manage.ownership import Kind
from pyvelo.manage.plan import Plan
from pyvelo.manage.read import Observation, Seen, observed_flats, read_snapshot
from pyvelo.manage.referrers import Foreign
from pyvelo.manage.safety import ScheduleRefused, check_steps, schedule_inputs
from pyvelo.manage.schedule import Schedule, schedule
from pyvelo.manage.schedule_io import plan_from
from pyvelo.manage.steps import Call, Step, Write, render_step
from pyvelo.manage.validate import check

HUB_AND_SPOKES: Final = Path(__file__).parents[1] / "manage" / "hub_and_spokes"
GROUP: Final = ResourceKey("AddressGroup", "ut1-dc-servers")
HUB: Final = ResourceKey("Profile", "ut1-hub")
SPOKE: Final = ResourceKey("Profile", "ut1-spoke")
HUB_1: Final = ResourceKey("Edge", "ut1-hub-1")
SPOKE_1: Final = ResourceKey("Edge", "ut1-spoke-1")
SPOKE_2: Final = ResourceKey("Edge", "ut1-spoke-2")
SPOKE_X: Final = ResourceKey("Profile", "ut1-spoke-x")
_TEMPLATE_STAGES: Final = (
    ("02-hub-profile-created", HUB),
    ("04-hub-edge-provisioned", HUB_1),
    ("07-spoke-profile-created", SPOKE),
)


def hub_objects_of(value: Resource) -> dict[tuple[str, str], bool]:
    if not isinstance(value, Profile):
        return {}
    return {
        (name, hub): hub in segment.vpn.backhaul
        for name, segment in value.segments.items()
        if segment.vpn is not None
        for hub in (*segment.vpn.hubs, *segment.vpn.backhaul)
    }


def _observation(
    key: ResourceKey, value: Resource, hubs: Mapping[tuple[str, str], bool]
) -> Observation:
    vlans = value.vlans if isinstance(value, Profile) else {}
    return Observation(
        value, {}, shown_roles(key, hubs), outlive_profile=frozenset(vlans)
    )


def observed(docs: Documents) -> dict[ResourceKey, Observation]:
    return {
        key: _observation(key, value, hub_objects_of(value))
        for key, value in with_defaults(docs, {}).resources()
    }


def load(root: Path) -> Documents:
    return check(load_documents(root))


def solo_example() -> tuple[Target, Drawn]:
    docs = load(HUB_AND_SPOKES)
    hub = docs.profiles["ut1-hub"]
    segment = hub.segments[GLOBAL_SEGMENT].model_copy(
        update={"vpn": Vpn(hubs=("solo-1",))}
    )
    profile = hub.model_copy(
        update={"name": "solo", "segments": {GLOBAL_SEGMENT: segment}}
    )
    edge = docs.edges["ut1-hub-1"].model_copy(
        update={"name": "solo-1", "profile": "solo", "segments": {}}
    )
    return docs.target, Drawn(
        profile=profile, edges=(edge,), address_groups=(), service_groups=()
    )


def copy_hub_and_spokes(tmp_path: Path) -> Path:
    root = tmp_path / "hub_and_spokes"
    _ = shutil.copytree(HUB_AND_SPOKES, root)
    return root


def edit(root: Path, file: str | PurePosixPath, old: str, new: str) -> None:
    path = root / file
    text = path.read_text()
    assert text.count(old) == 1, f"{old!r} in {file}"
    _ = path.write_text(text.replace(old, new))


def write(root: Path, file: str, text: str) -> None:
    path = root / file
    path.parent.mkdir(parents=True, exist_ok=True)
    _ = path.write_text(text)


def drop(root: Path, file: str | PurePosixPath) -> None:
    (root / file).unlink()


def renamed(files: Path, old: ResourceKey, new: ResourceKey) -> None:
    source, destination = document_files(old).plain, document_files(new).plain
    text = (files / source).read_text()
    named = f"name: {new.name}\nrenamed_from: {old.name}\n"
    write(files, str(destination), text.replace(f"name: {old.name}\n", named))
    drop(files, source)


def spoke_renamed(files: Path) -> Documents:
    renamed(files, SPOKE, SPOKE_X)
    for edge in (SPOKE_1, SPOKE_2):
        edit(
            files,
            f"edges/{edge.name}.yaml",
            "profile: ut1-spoke\n",
            "profile: ut1-spoke-x\n",
        )
    return load(files)


def scheduled(
    docs: Documents,
    recorded: Seen,
    unrecorded: Seen | None = None,
    foreign: Foreign | None = None,
) -> Schedule:
    seen = {**recorded, **(unrecorded or {})}
    return schedule(planned(docs, seen, recorded), docs, seen, foreign)


def checked_steps(
    steps: Sequence[Step],
    p: Plan,
    docs: Documents,
    seen: Seen,
    foreign: Foreign | None = None,
) -> tuple[str, ...]:
    return check_steps(steps, schedule_inputs(p, docs), seen, foreign or {})


def refused_steps(
    steps: Sequence[Step],
    p: Plan,
    docs: Documents,
    seen: Seen,
    foreign: Foreign | None = None,
) -> ScheduleRefused:
    return refusal(lambda: checked_steps(steps, p, docs, seen, foreign))


def lives_of(
    docs: Documents,
    recorded: Collection[ResourceKey],
    read: Collection[ResourceKey],
    with_ids: Collection[ResourceKey],
) -> dict[ResourceKey, Life]:
    keys = {key for key, _ in docs.resources()} | set(recorded) | set(read)
    return {
        key: possible(
            life_of(
                Facts(
                    stated=docs.get(key) is not None,
                    read=Read.READ if key in read else Read.NOT_READ,
                    line=Line.ID if key in with_ids else Line.NONE,
                    recorded=key in recorded,
                    unfinished=key in with_ids and key not in recorded,
                    guard=Guard.NONE,
                    waits=False,
                )
            ),
            key,
        )
        for key in keys
    }


def planned_from(
    docs: Documents,
    previous: Mapping[ResourceKey, Flat],
    seen: Seen,
    with_ids: Collection[ResourceKey],
) -> Plan:
    lives = lives_of(docs, previous.keys(), seen.keys(), with_ids)
    return plan_from(docs, previous, seen, set(with_ids) - previous.keys(), lives)


def planned(docs: Documents, seen: Seen, recorded: Seen | None = None) -> Plan:
    previous = observed_flats(seen if recorded is None else recorded)
    return planned_from(docs, previous, seen, tuple(seen))


def between(
    before: Documents, after: Documents
) -> tuple[Plan, dict[ResourceKey, Observation]]:
    seen = observed(before)
    return planned(after, seen), seen


def rendered(steps: Iterable[Step]) -> list[str]:
    return [render_step(step) for step in steps]


def refusal(run: Callable[[], object]) -> ScheduleRefused:
    with pytest.raises(ScheduleRefused) as caught:
        _ = run()
    return caught.value


def outcome[T](run: Callable[[], T]) -> T | ScheduleRefused:
    try:
        return run()
    except ScheduleRefused as refused:
        return refused


def stage_read(stage: str, key: ResourceKey) -> Observation:
    found = read_snapshot(snapshot(stage))[key]
    assert found.held == {}
    return found


def just_provisioned(edge: Edge) -> Edge:
    return Edge(
        kind="Edge",
        name=edge.name,
        profile=edge.profile,
        model=edge.model,
        licence=edge.licence,
        interfaces={port: EdgeInterface() for port in edge.interfaces},
    )


def templates() -> dict[ResourceKey, Resource]:
    docs = with_defaults(load(HUB_AND_SPOKES), {})
    found: dict[ResourceKey, Resource] = {
        key: stage_read(stage, key).value for stage, key in _TEMPLATE_STAGES
    }
    for edge in (SPOKE_1, SPOKE_2):
        found[edge] = just_provisioned(docs.edges[edge.name])
    found[GROUP] = docs.address_groups[GROUP.name]
    return found


def _fields(kind: Kind, source: Source) -> tuple[list[str], list[str]]:
    top, segment = bindings.BY_KIND[kind]
    return (
        [b.field for b in top if b.source == source],
        [b.field for b in segment if b.source == source],
    )


def _written(value: Resource, wanted: Resource, source: Source) -> Resource:
    assert isinstance(value, Profile | Edge)
    assert isinstance(wanted, Profile | Edge)
    top, per_segment = _fields(value.kind, source)
    update: dict[str, object] = {f: getattr(wanted, f) for f in top}
    if per_segment:
        blank = Segment() if isinstance(value, Profile) else EdgeSegment()
        have: Mapping[str, Segment | EdgeSegment] = value.segments
        want: Mapping[str, Segment | EdgeSegment] = wanted.segments
        update["segments"] = {
            name: have.get(name, blank).model_copy(
                update={f: getattr(want.get(name, blank), f) for f in per_segment}
            )
            for name in have.keys() | want.keys()
        }
    return value.model_copy(update=update)


def role_done(op: HubRole, hub_objects: Mapping[tuple[str, str], bool]) -> bool:
    return op.done(shown_roles(op.resource, hub_objects))


def _role_effect(op: HubRole, objects: dict[tuple[str, str], bool]) -> None:
    match op:
        case EnableHub(hub=hub, segment=segment):
            objects[segment, hub.name] = False
        case EnableBackhaul(hub=hub, segment=segment):
            objects[segment, hub.name] = True
        case DisableBackhaul(hub=hub, segment=segment):
            objects[segment, hub.name] = False


def observed_after(
    steps: Sequence[Step], docs: Documents
) -> dict[ResourceKey, Observation]:
    wanted = dict(with_defaults(docs, {}).resources())
    made = templates()
    values: dict[ResourceKey, Resource] = {}
    objects: dict[ResourceKey, dict[tuple[str, str], bool]] = {}
    for step in steps:
        key = step.resource
        if isinstance(step, Write):
            if not step.creation:
                values[key] = _written(values[key], wanted[key], step.source)
            continue
        match step.operation:
            case CreateProfile() | CreateAddressGroup():
                values[key] = made[key]
            case ProvisionEdge():
                edge = wanted[key]
                assert isinstance(edge, Edge)
                values[key] = made[key].model_copy(
                    update={
                        "profile": edge.profile,
                        "model": edge.model,
                        "licence": edge.licence,
                    }
                )
            case (EnableHub() | EnableBackhaul() | DisableBackhaul()) as role:
                _role_effect(role, objects.setdefault(key, {}))
            case SetDeviceSecretsOff():
                pass
            case other:
                raise AssertionError(f"no effect stated for {render_step(Call(other))}")
    return {
        key: _observation(key, value, objects.get(key, {}))
        for key, value in values.items()
    }
