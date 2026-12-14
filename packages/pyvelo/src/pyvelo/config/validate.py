"""Checks across files: references, edge completeness and hub VPN."""

from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import cast, get_origin

from pydantic import BaseModel

from pyvelo.config.flatten import FieldPath, item_type, marked, render_path
from pyvelo.config.load import Documents
from pyvelo.config.model import Edge, Profile, Resource, ResourceKey
from pyvelo.config.model.common import GLOBAL_SEGMENT, names_of
from pyvelo.config.model.profile import PerEdge, Routed
from pyvelo.config.ownership import KeysOf, Kind, Ordered, Ref
from pyvelo.config.problems import DocumentError, Problem
from pyvelo.config.supported import unsupported


@dataclass(frozen=True)
class _Marked:
    marker: Ref | KeysOf
    value: object
    path: FieldPath


def _markers(resource: BaseModel) -> Iterator[_Marked]:
    yield from _model(resource, ())


def _model(value: BaseModel, path: FieldPath) -> Iterator[_Marked]:
    for name, info in type(value).model_fields.items():
        yield from _value(
            info.annotation,
            tuple(info.metadata),
            _attribute(value, name),
            (*path, name),
        )


def _value(
    annotation: object,
    metadata: tuple[object, ...],
    value: object,
    path: FieldPath,
) -> Iterator[_Marked]:
    core, marks = marked(annotation, metadata)
    for marker in marks:
        if isinstance(marker, Ref | KeysOf):
            yield _Marked(marker, value, path)
    if value is None:
        return
    if isinstance(value, BaseModel):
        yield from _model(value, path)
    elif isinstance(value, dict):
        for key, item in cast("dict[object, object]", value).items():
            yield from _value(item_type(core), (), item, (*path, str(key)))
    elif isinstance(value, tuple) and get_origin(core) is tuple:
        yield from _items(
            item_type(core), cast("tuple[object, ...]", value), marks, path
        )


def _items(
    annotation: object,
    items: tuple[object, ...],
    marks: tuple[object, ...],
    path: FieldPath,
) -> Iterator[_Marked]:
    keyed = next((m for m in marks if isinstance(m, Ordered)), None)
    for item in items:
        at = path
        if keyed is not None:
            at = (*path, str(_attribute(item, keyed.key)))
        yield from _value(annotation, (), item, at)


def _attribute(value: object, name: str) -> object:
    return cast("object", getattr(value, name))


def _keys(value: object) -> list[str]:
    if not isinstance(value, dict):
        return []
    return [str(k) for k in cast("dict[object, object]", value)]


def references(resource: Resource) -> frozenset[ResourceKey]:
    """Every resource that a `Ref` field of *resource* names."""
    return frozenset(
        ResourceKey(m.marker.kind, m.value)
        for m in _markers(resource)
        if isinstance(m.marker, Ref) and isinstance(m.value, str)
    )


def _names(documents: Documents, kind: Kind) -> list[str]:
    return [key.name for key, _ in documents.resources() if key.kind == kind]


def _ref_problems(
    documents: Documents, key: ResourceKey, resource: Resource
) -> Iterator[Problem]:
    file = documents.files.get(key)
    for site in _markers(resource):
        marker, at = site.marker, render_path(site.path)
        if isinstance(marker, Ref) and isinstance(site.value, str):
            if documents.get(ResourceKey(marker.kind, site.value)) is None:
                names = names_of(_names(documents, marker.kind))
                yield Problem(
                    file,
                    at,
                    f"no {marker.kind} named {site.value}; name one of: {names}",
                )
        elif isinstance(marker, KeysOf):
            yield from _keys_problems(documents, file, resource, site, marker)


def _keys_problems(
    documents: Documents,
    file: PurePosixPath | None,
    resource: Resource,
    site: _Marked,
    marker: KeysOf,
) -> Iterator[Problem]:
    info = type(resource).model_fields[marker.via]
    _, marks = marked(info.annotation, info.metadata)
    ref = next((m for m in marks if isinstance(m, Ref)), None)
    name = _attribute(resource, marker.via)
    if ref is None or not isinstance(name, str):
        return
    source = documents.get(ResourceKey(ref.kind, name))
    if source is None or not isinstance(site.value, dict):
        return
    available: object = source
    for step in marker.path:
        available = _attribute(available, step)
    allowed = _keys(available)
    for key in _keys(site.value):
        if key not in allowed:
            yield Problem(
                file,
                render_path(site.path),
                f"{key} is not one of {ref.kind.lower()} {name}'s"
                f" {marker.path[-1]}; name one of: {names_of(allowed)}",
            )


def dangling(documents: Documents) -> tuple[Problem, ...]:
    """Only the reference checks: every `Ref` and `KeysOf` value resolves."""
    return tuple(
        problem
        for key, resource in documents.resources()
        for problem in _ref_problems(documents, key, resource)
    )


def _vlan_problems(
    file: PurePosixPath | None, edge: Edge, profile: Profile
) -> Iterator[Problem]:
    for name, vlan in profile.vlans.items():
        stated = name in edge.vlans
        mode = vlan.addressing.mode
        if mode == "per_edge" and not stated:
            yield Problem(
                file,
                "vlans",
                f"VLAN {name} is per-edge on profile {profile.name}; state its address",
            )
        elif isinstance(vlan.addressing, PerEdge) and (
            (address := edge.vlans[name].address).network.prefixlen
            != vlan.addressing.prefix_length
        ):
            yield Problem(
                file,
                render_path(("vlans", name, "address")),
                f"VLAN {name}'s address {address} has prefix length"
                f" {address.network.prefixlen}; profile {profile.name} gives it"
                f" {vlan.addressing.prefix_length}",
            )
        elif mode == "shared" and stated:
            yield Problem(
                file,
                render_path(("vlans", name)),
                f"VLAN {name} is shared on profile {profile.name}; remove its address",
            )


def _interface_problems(
    file: PurePosixPath | None, edge: Edge, profile: Profile
) -> Iterator[Problem]:
    section = profile.models.get(edge.model)
    if section is None:
        yield Problem(
            file,
            "model",
            f"profile {profile.name} has no settings for {edge.model};"
            f" add models.{edge.model} to it",
        )
        return
    for port, interface in edge.interfaces.items():
        mode = section.interfaces.get(port)
        static = isinstance(mode, Routed) and mode.addressing == "static"
        if static and interface.address is None:
            yield Problem(
                file,
                render_path(("interfaces", port)),
                f"{port} is static on profile {profile.name}; state its address",
            )
        elif not static and interface.address is not None:
            yield Problem(
                file,
                render_path(("interfaces", port, "address")),
                f"{port} is not static on profile {profile.name}; remove its address",
            )


def _edge_problems(documents: Documents) -> Iterator[Problem]:
    for name, edge in documents.edges.items():
        file = documents.files.get(ResourceKey("Edge", name))
        profile = documents.profiles.get(edge.profile)
        if profile is not None:
            yield from _vlan_problems(file, edge, profile)
            yield from _interface_problems(file, edge, profile)
        if edge.licence is None and documents.target.licence is None:
            yield Problem(
                file,
                "licence",
                "no licence: state one on the edge or in target.yaml",
            )


def _hub_problems(documents: Documents) -> Iterator[Problem]:
    for name, profile in documents.profiles.items():
        file = documents.files.get(ResourceKey("Profile", name))
        for segment, settings in profile.segments.items():
            if settings.vpn is None:
                continue
            for field, label, hubs in (
                ("hubs", "a hub", settings.vpn.hubs),
                ("backhaul", "a backhaul hub", settings.vpn.backhaul),
            ):
                for hub in hubs:
                    edge = documents.edges.get(hub)
                    hub_profile = edge and documents.profiles.get(edge.profile)
                    if hub_profile is None:
                        continue
                    there = hub_profile.segments.get(segment)
                    if there is not None and there.vpn is not None:
                        continue
                    yield Problem(
                        file,
                        render_path(("segments", segment, "vpn", field)),
                        f"Edge {hub} is {label} but its profile {hub_profile.name}"
                        " has VPN off; add"
                        f" {render_path(('segments', segment, 'vpn'))} to"
                        f" {hub_profile.name}",
                    )


def _segments_used(
    documents: Documents,
) -> Iterator[tuple[str, PurePosixPath | None, str]]:
    for name, profile in documents.profiles.items():
        file = documents.files.get(ResourceKey("Profile", name))
        for segment in profile.segments:
            yield segment, file, render_path(("segments", segment))
        for vlan_name, vlan in profile.vlans.items():
            yield vlan.segment, file, render_path(("vlans", vlan_name, "segment"))
        for model, section in profile.models.items():
            for port, mode in section.interfaces.items():
                if isinstance(mode, Routed) and mode.segment is not None:
                    path = ("models", model, "interfaces", port, "segment")
                    yield mode.segment, file, render_path(path)
    for name, edge in documents.edges.items():
        file = documents.files.get(ResourceKey("Edge", name))
        for segment in edge.segments:
            yield segment, file, render_path(("segments", segment))


def _segment_problems(documents: Documents) -> Iterator[Problem]:
    for segment, file, location in _segments_used(documents):
        if segment != GLOBAL_SEGMENT:
            message = (
                f"segment {segment}: only {GLOBAL_SEGMENT} is supported in this version"
            )
            yield Problem(file, location, message)


def validate(documents: Documents) -> tuple[Problem, ...]:
    """Every problem across *documents*; empty when they are valid."""
    return (
        *dangling(documents),
        *_edge_problems(documents),
        *_hub_problems(documents),
        *unsupported(documents),
        *_segment_problems(documents),
    )


def check(documents: Documents) -> Documents:
    """*documents*, or raise DocumentError listing every problem."""
    problems = validate(documents)
    if problems:
        raise DocumentError(problems)
    return documents
