"""Checks across files: references, edge completeness and hub VPN."""

from collections.abc import Iterator, Mapping
from pathlib import PurePosixPath

from pyvelo.manage.flatten import FieldPath, render_path
from pyvelo.manage.load import Documents
from pyvelo.manage.markers import (
    MarkerSite,
    keys_of_site,
    map_keys,
    marker_sites,
    via_name,
)
from pyvelo.manage.model import Edge, Profile, Resource, ResourceKey
from pyvelo.manage.model.common import (
    GLOBAL_SEGMENT,
    names_of,
    repeated_problem,
)
from pyvelo.manage.model.edge_overrides import (
    LOCAL_VLANS,
    OWN_PORTS,
    PORT_OVERRIDES,
    Lag,
    PortOverride,
    effective_routed,
)
from pyvelo.manage.model.edge_vlans import VlanOverride
from pyvelo.manage.model.high_availability import (
    HIGH_AVAILABILITY_FIELD,
    ActiveStandby,
)
from pyvelo.manage.model.policy import rule_actions
from pyvelo.manage.model.profile import (
    Interface,
    ModelSettings,
    RoutedLan,
    RoutedWan,
    Segment,
    Vpn,
    takes_edge_address,
    unknown_vlans,
    vlans_carried,
)
from pyvelo.manage.model.vlan import (
    VLANS_FIELD,
    DhcpServer,
    name_key,
    names_by_id,
    vlan_label,
)
from pyvelo.manage.model.wan_link import linked_ports
from pyvelo.manage.ownership import KeysOf, Kind
from pyvelo.manage.problems import DocumentError, Problem
from pyvelo.manage.supported import unsupported
from pyvelo.manage.validate_names import name_problems
from pyvelo.manage.validate_networks import network_problems


def _names(documents: Documents, kind: Kind) -> list[str]:
    return [key.name for key, _ in documents.resources() if key.kind == kind]


def _ref_problems(
    documents: Documents, key: ResourceKey, resource: Resource
) -> Iterator[Problem]:
    file = documents.files.get(key)
    for site in marker_sites(resource):
        marker, target = site.marker, site.referenced
        if target is not None:
            if documents.get(target) is None:
                names = names_of(_names(documents, target.kind))
                yield Problem(
                    file,
                    render_path(site.path),
                    f"no {target.kind} named {target.name}; name one of: {names}",
                )
        elif isinstance(marker, KeysOf):
            yield from _keys_problems(documents, file, key, resource, site)


def _keys_problems(
    documents: Documents,
    file: PurePosixPath | None,
    key: ResourceKey,
    resource: Resource,
    site: MarkerSite,
) -> Iterator[Problem]:
    found = keys_of_site(key.kind, site.path)
    kind, marker = found.target, found.marker
    name = via_name(resource, marker)
    source = None if name is None else documents.get(ResourceKey(kind, name))
    if source is None:
        return
    allowed = map_keys(source, marker.path)
    for entry in map_keys(site.value):
        if entry not in allowed:
            yield Problem(
                file,
                render_path(site.path),
                f"{entry} is not one of {kind.lower()} {name}'s"
                f" {marker.path[-1]}; name one of: {names_of(allowed)}",
            )


def dangling(documents: Documents) -> tuple[Problem, ...]:
    """Only the reference checks: every `Ref` and `KeysOf` value resolves."""
    return tuple(
        problem
        for key, resource in documents.resources()
        for problem in _ref_problems(documents, key, resource)
    )


def _carrying_ports(edge: Edge, profile: Profile, vlan_id: int) -> list[str]:
    settings = profile.models.get(edge.model)
    if settings is None:
        return []
    return [
        port
        for port, interface in settings.interfaces.items()
        if vlan_id in vlans_carried(interface)
    ]


def _vlan_problems(
    file: PurePosixPath | None, edge: Edge, profile: Profile
) -> Iterator[Problem]:
    for vlan_id, vlan in profile.vlans.items():
        if vlan_id in edge.vlan_overrides:
            continue
        own = edge.vlans.get(vlan_id)
        at = (*VLANS_FIELD, str(vlan_id))
        label = vlan_label(vlan_id, vlan.name)
        mode = vlan.addressing.mode
        if mode == "per_edge" and own is None:
            ports = _carrying_ports(edge, profile, vlan_id)
            carried = f", and {', '.join(ports)} carries it" if ports else ""
            why = " (the VCO refuses the edge's settings without one)" if ports else ""
            yield Problem(
                file,
                render_path(at),
                f"{label} is per-edge on profile {profile.name}{carried};"
                f" state its address{why}",
            )
        elif mode == "shared" and own is not None:
            yield Problem(
                file,
                render_path(at),
                f"{label} is shared on profile {profile.name}; remove its address",
            )
        if own is not None and own.fixed and not isinstance(vlan.dhcp, DhcpServer):
            yield Problem(
                file,
                render_path((*at, "fixed")),
                f"{label}'s DHCP is {vlan.dhcp.mode} on profile {profile.name};"
                " fixed IPs need the DHCP server, so remove them",
            )


def _local_vlan_problems(
    file: PurePosixPath | None, edge: Edge, profile: Profile
) -> Iterator[Problem]:
    named = {name_key(vlan): vlan_id for vlan_id, vlan in profile.vlans.items()}
    for vlan_id, local in edge.local_vlans.items():
        at = (*LOCAL_VLANS, str(vlan_id))
        if (same := profile.vlans.get(vlan_id)) is not None:
            yield Problem(
                file,
                render_path(at),
                f"profile {profile.name} has {vlan_label(vlan_id, same.name)};"
                " give the local VLAN another ID, or take the profile's over in"
                " overrides.vlans",
            )
        elif (other := named.get(name_key(local))) is not None:
            label = vlan_label(other, profile.vlans[other].name)
            yield Problem(
                file,
                render_path((*at, "name")),
                f"profile {profile.name} has {label} in {local.segment};"
                " name the local VLAN otherwise",
            )


def _port_vlan_problems(
    file: PurePosixPath | None, edge: Edge, profile: Profile
) -> Iterator[Problem]:
    known = names_by_id(profile.vlans) | names_by_id(edge.local_vlans)
    whose = f"profile {profile.name}'s vlans or local_vlans"
    for port, override in edge.port_overrides.items():
        at = (*PORT_OVERRIDES, port)
        for path, message in unknown_vlans(at, override, known, whose):
            yield Problem(file, render_path(path), message)


def _interface_problems(
    file: PurePosixPath | None,
    edge: Edge,
    profile: Profile,
    section: ModelSettings | None,
) -> Iterator[Problem]:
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
        static = mode is not None and takes_edge_address(mode)
        if static and interface.address is None:
            yield Problem(
                file,
                render_path((*OWN_PORTS, port)),
                f"{port} is static on profile {profile.name}; state its address",
            )
        elif not static and interface.address is not None:
            yield Problem(
                file,
                render_path((*OWN_PORTS, port, "address")),
                f"{port} is not static on profile {profile.name}; remove its address",
            )


def _wan_link_problems(
    file: PurePosixPath | None, edge: Edge, profile: Profile, section: ModelSettings
) -> Iterator[Problem]:
    routed = effective_routed(section.interfaces, edge.port_overrides, edge.lags)
    own = {port: (*path, port) for path, ports in edge.port_maps for port in ports}
    where = f"profile {profile.name}" if not own else "this edge"
    wan_ports = {p: mode for p, mode in routed.items() if isinstance(mode, RoutedWan)}
    links = edge.wan_links or {}
    for name, link in links.items():
        for port in link.interfaces:
            if port not in wan_ports:
                yield Problem(
                    file,
                    render_path(("wan_links", name, "interfaces")),
                    f"{port} is not a routed wan port on {where};"
                    f" name one of: {names_of(wan_ports)}",
                )
    linked = linked_ports(links)
    for port, mode in wan_ports.items():
        if mode.overlay != "user_defined" or port in linked:
            continue
        if port in own:
            at, owner = (*own[port], "overlay"), "this edge"
        else:
            at, owner = ("wan_links",), f"profile {profile.name}"
        yield Problem(
            file,
            render_path(at),
            f"{port}'s overlay is user_defined on {owner};"
            f" state a WAN link on {port} in wan_links",
        )


def _high_availability_problems(
    file: PurePosixPath | None, edge: Edge
) -> Iterator[Problem]:
    """A pair on a port the edge lacks or itself overrides as no access port.

    A port the edge inherits is checked when a run writes the edge, so that a profile
    can change it.
    """
    if not isinstance(edge.high_availability, ActiveStandby):
        return
    port = edge.high_availability.interface
    own = edge.port_overrides.get(port)
    if port in edge.interfaces or (own is not None and own.mode == "access"):
        return
    if own is not None:
        found = f"{port} is {own.mode} on this edge"
    elif (lag := edge.lag_of.get(port)) is not None:
        found = f"{port} is a member of {lag} on this edge"
    else:
        found = f"{edge.model} has no {port}"
    yield Problem(
        file,
        render_path((HIGH_AVAILABILITY_FIELD, "interface")),
        f"{found}; the pair is joined on an enabled access port, with no WAN link",
    )


def _edge_problems(documents: Documents) -> Iterator[Problem]:
    for name, edge in documents.edges.items():
        file = documents.files.get(ResourceKey("Edge", name))
        profile = documents.profiles.get(edge.profile)
        if profile is not None:
            yield from _vlan_problems(file, edge, profile)
            yield from _local_vlan_problems(file, edge, profile)
            yield from _port_vlan_problems(file, edge, profile)
            section = profile.models.get(edge.model)
            yield from _interface_problems(file, edge, profile, section)
            if section is not None:
                yield from _wan_link_problems(file, edge, profile, section)
                yield from _high_availability_problems(file, edge)
        if edge.wan_links == {}:
            yield Problem(
                file,
                "wan_links",
                "an empty wan_links is not supported yet; leave it out",
            )


def _vpn_problems(at: FieldPath, vpn: Vpn) -> Iterator[tuple[FieldPath, str]]:
    """What is wrong with *vpn* on its own."""
    for field, hubs in (("hubs", vpn.hubs), ("backhaul", vpn.backhaul)):
        if (problem := repeated_problem(hubs)) is not None:
            yield (*at, field), problem
    for hub in vpn.backhaul:
        if hub not in vpn.hubs:
            why = f"add it to {render_path((*at, 'hubs'))}"
            told = f"Edge {hub} is a backhaul hub but not a hub; {why}"
            yield (*at, "backhaul"), told
    if vpn.conditional_backhaul and not vpn.hubs:
        why = f"add one to {render_path((*at, 'hubs'))}"
        told = f"conditional backhaul needs a VPN hub to fall back to; {why}"
        yield (*at, "conditional_backhaul"), told


def _backhaul_problems(
    at: FieldPath, settings: Segment, vpn: Vpn
) -> Iterator[tuple[FieldPath, str]]:
    """Each rule of the segment at *at* that uses a hub outside the backhaul list.

    Not a check of the model: a stored profile can be so, and must stay readable.
    """
    rules = rule_actions(at, settings.business_policy, settings.default_rules)
    for path, action in rules:
        for hub in action.backhaul_hubs:
            if hub in vpn.hubs and hub not in vpn.backhaul:
                why = (
                    f"{hub} is not a backhaul hub of the segment; add it to"
                    f" vpn.backhaul, or name one of: {names_of(vpn.backhaul)}"
                )
                yield (*path, "backhaul_hubs"), why


def _hub_problems(documents: Documents) -> Iterator[Problem]:
    for name, profile in documents.profiles.items():
        file = documents.files.get(ResourceKey("Profile", name))
        for segment, settings in profile.segments.items():
            if settings.vpn is None:
                continue
            at = ("segments", segment)
            vpn = (*at, "vpn")
            for path, message in (
                *_vpn_problems(vpn, settings.vpn),
                *_backhaul_problems(at, settings, settings.vpn),
            ):
                yield Problem(file, render_path(path), message)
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
                        render_path((*vpn, field)),
                        f"Edge {hub} is {label} but its profile {hub_profile.name}"
                        " has VPN off; add"
                        f" {render_path(vpn)} to"
                        f" {hub_profile.name}",
                    )


def _routed_segments(
    path: FieldPath, ports: Mapping[str, Interface | PortOverride | Lag]
) -> Iterator[tuple[str, str]]:
    for port, mode in ports.items():
        if isinstance(mode, RoutedLan):
            yield mode.segment, render_path((*path, port, "segment"))


def _port_segments(edge: Edge) -> Iterator[tuple[str, str]]:
    for path, ports in edge.port_maps:
        yield from _routed_segments(path, ports)


def _vlan_segments(edge: Edge) -> Iterator[tuple[str, str]]:
    for path, vlans in edge.vlan_maps:
        for vlan_id, vlan in vlans.items():
            if isinstance(vlan, VlanOverride):
                yield vlan.segment, render_path((*path, str(vlan_id), "segment"))


def _segments_used(
    documents: Documents,
) -> Iterator[tuple[str, PurePosixPath | None, str]]:
    for name, profile in documents.profiles.items():
        file = documents.files.get(ResourceKey("Profile", name))
        for segment in profile.segments:
            yield segment, file, render_path(("segments", segment))
        for vlan_id, vlan in profile.vlans.items():
            yield (
                vlan.segment,
                file,
                render_path((*VLANS_FIELD, str(vlan_id), "segment")),
            )
        for model, section in profile.models.items():
            path = ("models", model, "interfaces")
            for segment, at in _routed_segments(path, section.interfaces):
                yield segment, file, at
    for name, edge in documents.edges.items():
        file = documents.files.get(ResourceKey("Edge", name))
        for segment in edge.segments:
            yield segment, file, render_path(("segments", segment))
        for segment, at in (*_port_segments(edge), *_vlan_segments(edge)):
            yield segment, file, at


def _segment_problems(documents: Documents) -> Iterator[Problem]:
    for name, profile in documents.profiles.items():
        if GLOBAL_SEGMENT not in profile.segments:
            yield Problem(
                documents.files.get(ResourceKey("Profile", name)),
                "segments",
                f"a profile needs the {GLOBAL_SEGMENT};"
                f" add {render_path(('segments', GLOBAL_SEGMENT))}",
            )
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
        *name_problems(documents),
        *network_problems(documents),
    )


def check(documents: Documents) -> Documents:
    """*documents*, or raise DocumentError listing every problem."""
    problems = validate(documents)
    if problems:
        raise DocumentError(problems)
    return documents
