import shutil
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Final, Literal

import pytest
from config_strategies import Drawn
from lab_stages import snapshot
from pyvelo.config import bindings
from pyvelo.config import operations as ops
from pyvelo.config.bindings.base import Source
from pyvelo.config.defaults import with_defaults
from pyvelo.config.load import Documents, load_documents
from pyvelo.config.model import Edge, Profile, Resource, ResourceKey, Target
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.model.edge import EdgeInterface, EdgeSegment
from pyvelo.config.model.profile import Segment, Vpn
from pyvelo.config.ownership import Kind
from pyvelo.config.plan import Plan
from pyvelo.config.read import Observation, Seen, observed_flat, read_snapshot
from pyvelo.config.referrers import Foreign
from pyvelo.config.safety import ScheduleRefused, check_steps
from pyvelo.config.schedule_io import plan_from
from pyvelo.config.steps import Call, Step, Write, render_step
from pyvelo.config.validate import check

HUB_AND_SPOKES: Final = Path(__file__).parents[1] / "config" / "hub_and_spokes"
_TEMPLATE_STAGES: Final = (
    ("02-hub-profile-created", ResourceKey("Profile", "ut1-hub")),
    ("04-hub-edge-provisioned", ResourceKey("Edge", "ut1-hub-1")),
    ("07-spoke-profile-created", ResourceKey("Profile", "ut1-spoke")),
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


def observed(docs: Documents) -> dict[ResourceKey, Observation]:
    return {
        key: Observation(value, {}, hub_objects_of(value))
        for key, value in with_defaults(docs, {}).resources()
    }


def as_documents(target: Target, drawn: Drawn) -> Documents:
    files = {
        ResourceKey("Profile", drawn.profile.name): PurePosixPath(
            f"profiles/{drawn.profile.name}.yaml"
        )
    }
    files.update(
        {
            ResourceKey("Edge", e.name): PurePosixPath(f"edges/{e.name}.yaml")
            for e in drawn.edges
        }
    )
    files.update(
        {
            ResourceKey("AddressGroup", g.name): PurePosixPath(
                f"objects/address-groups/{g.name}.yaml"
            )
            for g in drawn.address_groups
        }
    )
    return Documents(
        target=target,
        address_groups={g.name: g for g in drawn.address_groups},
        profiles={drawn.profile.name: drawn.profile},
        edges={e.name: e for e in drawn.edges},
        files=files,
    )


def solo_example() -> tuple[Target, Drawn]:
    docs = load_documents(HUB_AND_SPOKES)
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
    return docs.target, Drawn(profile=profile, edges=(edge,), address_groups=())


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


def refused_steps(
    steps: Sequence[Step],
    p: Plan,
    docs: Documents,
    seen: Seen,
    foreign: Foreign | None = None,
) -> ScheduleRefused:
    return refusal(lambda: check_steps(steps, p, docs, seen, foreign or {}))


def planned(docs: Documents, seen: Seen, recorded: Seen | None = None) -> Plan:
    previous = {
        key: observed_flat(o)
        for key, o in (seen if recorded is None else recorded).items()
    }
    return plan_from(docs, previous, seen, tuple(seen))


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
    docs = with_defaults(check(load_documents(HUB_AND_SPOKES)), {})
    found: dict[ResourceKey, Resource] = {
        key: stage_read(stage, key).value for stage, key in _TEMPLATE_STAGES
    }
    for name in ("ut1-spoke-1", "ut1-spoke-2"):
        found[ResourceKey("Edge", name)] = just_provisioned(docs.edges[name])
    group = ResourceKey("AddressGroup", "ut1-dc-servers")
    found[group] = docs.address_groups[group.name]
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


type Role = Literal["hubs", "backhaul"]


def _listed(
    value: Profile, wanted: Profile, segment: str, enabled: Mapping[Role, set[str]]
) -> Profile:
    vpn = wanted.segments[segment].vpn
    assert vpn is not None
    cut = vpn.model_copy(
        update={
            "hubs": tuple(h for h in vpn.hubs if h in enabled["hubs"]),
            "backhaul": tuple(h for h in vpn.backhaul if h in enabled["backhaul"]),
        }
    )
    have = value.segments.get(segment, Segment())
    segments = {**value.segments, segment: have.model_copy(update={"vpn": cut})}
    return value.model_copy(update={"segments": segments})


def observed_after(
    steps: Sequence[Step], docs: Documents
) -> dict[ResourceKey, Observation]:
    wanted = dict(with_defaults(docs, {}).resources())
    made = templates()
    values: dict[ResourceKey, Resource] = {}
    enabled: dict[tuple[ResourceKey, str], dict[Role, set[str]]] = {}
    for step in steps:
        key = step.resource
        if isinstance(step, Write):
            if not step.creation:
                values[key] = _written(values[key], wanted[key], step.source)
            continue
        match step.operation:
            case ops.CreateProfile() | ops.CreateAddressGroup():
                values[key] = made[key]
            case ops.ProvisionEdge():
                edge = wanted[key]
                assert isinstance(edge, Edge)
                values[key] = made[key].model_copy(
                    update={
                        "profile": edge.profile,
                        "model": edge.model,
                        "licence": edge.licence,
                    }
                )
            case (
                ops.EnableHub(hub=hub, segment=segment)
                | ops.EnableBackhaul(hub=hub, segment=segment)
            ):
                hub_role = isinstance(step.operation, ops.EnableHub)
                role: Role = "hubs" if hub_role else "backhaul"
                listed = enabled.setdefault(
                    (key, segment), {"hubs": set(), "backhaul": set()}
                )
                listed[role].add(hub.name)
                profile, target = values[key], wanted[key]
                assert isinstance(profile, Profile)
                assert isinstance(target, Profile)
                values[key] = _listed(profile, target, segment, listed)
            case ops.SetDeviceSecretsOff():
                pass
            case other:
                raise AssertionError(f"no effect stated for {render_step(Call(other))}")
    return {key: Observation(value, {}) for key, value in values.items()}
