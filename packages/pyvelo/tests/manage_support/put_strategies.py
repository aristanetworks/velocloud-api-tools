from collections.abc import Callable, Collection, Mapping
from typing import Final

from config_strategies import (
    OVERLAYS,
    address_groups,
    bgp,
    business_policy,
    default_rules,
    edge_interface,
    firewall,
    local_vlans,
    models,
    pooled_edge_vlan,
    routed_override,
    vlan_override,
    vlans,
)
from hypothesis import strategies as st
from put_frame_rows import segment_entries
from put_frames import data_of, kind_of
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.desired import Desired
from pyvelo.manage.bindings.helpers import as_list, as_object, rows_at, segment_name
from pyvelo.manage.bindings.interfaces_get import INTERFACES, edge_profile_ports
from pyvelo.manage.bindings.override_rows import profile_row
from pyvelo.manage.bindings.resources_get import edge_family
from pyvelo.manage.bindings.vlans_get import VLANS, vlan_id_of, vlan_names
from pyvelo.manage.bindings.vpn_get import hub_services
from pyvelo.manage.identity import Wire
from pyvelo.manage.model.common import lag_ports, lan_ports
from pyvelo.manage.model.edge_overrides import (
    AnyRoutedOverride,
    EdgeOverrides,
    Lag,
    LagLan,
    LagWan,
    PortOverride,
)
from pyvelo.manage.model.edge_vlans import VlanOverride
from pyvelo.manage.model.high_availability import (
    ActiveStandby,
    NoHighAvailability,
)
from pyvelo.manage.model.profile import (
    CloudSecurity,
    Disabled,
    Interface,
    Routed,
    RoutedWan,
    Vpn,
)
from pyvelo.manage.model.vlan import DhcpServer, PerEdge, Vlan
from pyvelo.manage.snapshot import EdgeWire, ProfileWire
from wan_link_strategies import wan_links

type Values = Callable[[Wire, Desired], st.SearchStrategy[object]]


def segments_in(wire: Wire, module: str) -> tuple[str, ...]:
    return tuple(segment_name(e) for e in segment_entries(data_of(wire, module)))


def per_segment(
    wire: Wire, module: str, value: st.SearchStrategy[object]
) -> st.SearchStrategy[object]:
    return st.fixed_dictionaries(dict.fromkeys(segments_in(wire, module), value))


def values_for(field: str, wire: Wire, ctx: Desired) -> st.SearchStrategy[object]:
    kind = kind_of(wire)
    if (kind, field) not in VALUES:
        raise LookupError(f"no values for {kind} {field!r}")
    return VALUES[kind, field](wire, ctx)


def _profile(wire: Wire) -> ProfileWire:
    if not isinstance(wire, ProfileWire):
        raise TypeError("not a profile wire")
    return wire


def _vlans(wire: Wire, ctx: Desired) -> st.SearchStrategy[object]:
    del ctx
    return vlans(segments=segments_in(wire, "deviceSettings"))


def _models(wire: Wire, ctx: Desired) -> st.SearchStrategy[object]:
    profile = _profile(wire)
    current = INTERFACES.get(profile, ctx.names)
    if isinstance(current, Unrepresentable):
        raise TypeError(current.reason)
    names = [n for (n, *clash) in vlan_names(profile).values() if not clash]
    return models(
        names,
        segments=segments_in(wire, "deviceSettings"),
        current=current,
        overlays=OVERLAYS,
    )


def _edge_profile(wire: Wire) -> tuple[EdgeWire, ProfileWire]:
    if not isinstance(wire, EdgeWire) or wire.profile is None:
        raise TypeError("not an edge wire with a profile")
    return wire, wire.profile


def _profile_vlans(wire: Wire, ctx: Desired) -> dict[str, Vlan]:
    _, profile = _edge_profile(wire)
    found = VLANS.get(profile, ctx.names)
    if isinstance(found, Unrepresentable):
        raise TypeError(found.reason)
    return found


def _overridden(wire: Wire) -> set[int | None]:
    return {
        vlan_id_of(row)
        for row in rows_at(data_of(wire, "deviceSettings"), "lan", "networks")
        if row.get("override") is True
    }


def _per_edge(wire: Wire, ctx: Desired) -> dict[str, Vlan]:
    taken = _overridden(wire)
    return {
        name: vlan
        for name, vlan in _profile_vlans(wire, ctx).items()
        if isinstance(vlan.addressing, PerEdge) and vlan.vlan_id not in taken
    }


def _edge_vlans(wire: Wire, ctx: Desired) -> st.SearchStrategy[object]:
    per_edge = {
        name: st.none() | pooled_edge_vlan(served=isinstance(vlan.dhcp, DhcpServer))
        for name, vlan in _per_edge(wire, ctx).items()
    }
    return st.fixed_dictionaries(per_edge).map(
        lambda drawn: {name: v for name, v in drawn.items() if v is not None}
    )


def _port_modes(wire: Wire, ctx: Desired) -> tuple[str, Mapping[str, Interface]]:
    edge, _ = _edge_profile(wire)
    family = edge_family(edge)
    if isinstance(family, Unrepresentable):
        raise TypeError(family.reason)
    found = edge_profile_ports(edge, ctx.names, family)
    if isinstance(found, Unrepresentable):
        raise TypeError(found.reason)
    return family, found


def _edge_interfaces(wire: Wire, ctx: Desired) -> st.SearchStrategy[object]:
    family, modes = _port_modes(wire, ctx)
    return st.fixed_dictionaries(
        {
            port: edge_interface(
                static=isinstance(mode := modes.get(port), Routed)
                and mode.addressing == "static"
            )
            for port in lan_ports(family)
        }
    )


def _taken_over(
    drawn: tuple[dict[str, AnyRoutedOverride], dict[str, VlanOverride]],
) -> EdgeOverrides | None:
    ports, vlans = drawn
    if not ports and not vlans:
        return None
    return EdgeOverrides(interfaces=dict[str, PortOverride](ports), vlans=vlans)


def _edge_overrides(wire: Wire, ctx: Desired) -> st.SearchStrategy[object]:
    edge, _ = _edge_profile(wire)
    family, modes = _port_modes(wire, ctx)
    ports = [
        port
        for port, mode in modes.items()
        if isinstance(mode, Routed) and profile_row(edge, family, port) is not None
    ]
    segments = segments_in(wire, "deviceSettings")
    port = routed_override(segments)
    names = [
        name
        for name, vlan in _profile_vlans(wire, ctx).items()
        if isinstance(vlan.addressing, PerEdge)
    ]
    vlan = vlan_override(segments)
    return st.tuples(
        st.dictionaries(st.sampled_from(ports), port, max_size=3),
        st.dictionaries(st.sampled_from(names), vlan, max_size=2)
        if names
        else st.just({}),
    ).map(_taken_over)


def _lag(settings: AnyRoutedOverride, members: Collection[str]) -> Lag:
    kind = LagWan if settings.mode == "wan" else LagLan
    return kind.model_validate({**dict(settings), "members": sorted(members)})


def _lags(wire: Wire, ctx: Desired) -> st.SearchStrategy[object]:
    family, _ = _port_modes(wire, ctx)
    ports = sorted(lan_ports(family))
    settings = routed_override(segments_in(wire, "deviceSettings"))
    disabled = st.just(Disabled(mode="disabled"))
    first, second = sorted(lag_ports(family))[:2]
    return st.fixed_dictionaries(
        {},
        optional={
            first: st.builds(_lag, settings, st.sets(st.sampled_from(ports[::2]))),
            second: st.builds(_lag, settings, st.sets(st.sampled_from(ports[1::2])))
            | disabled,
        },
    )


def _local_vlans(wire: Wire, ctx: Desired) -> st.SearchStrategy[object]:
    found = _profile_vlans(wire, ctx)
    return local_vlans(
        segments_in(wire, "deviceSettings"),
        taken_names=tuple(found),
        taken_ids=tuple(v.vlan_id for v in found.values()),
    )


def _wan_links(wire: Wire, ctx: Desired) -> st.SearchStrategy[object]:
    _, modes = _port_modes(wire, ctx)
    return wan_links(tuple(p for p, m in modes.items() if isinstance(m, RoutedWan)))


def _high_availability(wire: Wire, ctx: Desired) -> st.SearchStrategy[object]:
    del wire, ctx
    return st.just(NoHighAvailability(mode="none")) | st.builds(
        ActiveStandby,
        mode=st.just("active_standby"),
        interface=st.sampled_from(("GE1", "GE2")),
        unique_lan_mac=st.booleans(),
    )


def _bgp(wire: Wire, ctx: Desired) -> st.SearchStrategy[object]:
    del ctx
    return per_segment(wire, "deviceSettings", st.none() | bgp())


def _hubs(wire: ProfileWire, segment: str, ctx: Desired) -> dict[str, bool]:
    found: dict[str, bool] = {}
    for name, ids in ctx.edges.items():
        services = hub_services(wire, segment, ids.logical_id)
        roles = (
            ctx.names.hub_roles.get(str(services[0])) if len(services) == 1 else None
        )
        if roles is not None and roles.get("edgeHub") is True:
            found[name] = roles.get("backHaulEdge") is True
    return found


def _vpn(hubs: dict[str, bool]) -> st.SearchStrategy[object]:
    drawn = (
        st.lists(st.sampled_from(sorted(hubs)), unique=True) if hubs else st.just([])
    )
    return st.none() | st.builds(
        lambda listed, conditional: Vpn(
            hubs=tuple(listed),
            backhaul=tuple(h for h in listed if hubs[h]),
            conditional_backhaul=conditional,
        ),
        drawn,
        st.booleans(),
    )


def _vpns(wire: Wire, ctx: Desired) -> st.SearchStrategy[object]:
    profile = _profile(wire)
    return st.fixed_dictionaries(
        {
            segment: _vpn(_hubs(profile, segment, ctx))
            for segment in segments_in(wire, "deviceSettings")
        }
    )


def _cloud_security(wire: Wire, ctx: Desired) -> st.SearchStrategy[object]:
    automated = sorted(
        name
        for name, row in ctx.cloud_security_services.items()
        if as_object(as_object(row.get("data")).get("config")).get("automateDeployment")
        is True
    )
    services = [
        CloudSecurity(service=name, deployment="automated") for name in automated
    ]
    return per_segment(
        wire,
        "deviceSettings",
        st.none() | st.sampled_from(services) if services else st.none(),
    )


def _firewall(wire: Wire, ctx: Desired) -> st.SearchStrategy[object]:
    rules = firewall(
        sorted(ctx.address_groups),
        service_groups=sorted(ctx.service_groups),
        applications=sorted(ctx.applications),
    )
    return per_segment(wire, "firewall", rules)


def _business_policy(wire: Wire, ctx: Desired) -> st.SearchStrategy[object]:
    profile = _profile(wire)
    return st.fixed_dictionaries(
        {
            segment: business_policy(
                sorted(ctx.address_groups),
                service_groups=sorted(ctx.service_groups),
                applications=sorted(ctx.applications),
                categories=sorted(ctx.categories),
                hubs=sorted(
                    name
                    for name, ids in ctx.edges.items()
                    if hub_services(profile, segment, ids.logical_id)
                ),
            )
            for segment in segments_in(wire, "QOS")
        }
    )


def _default_rules(wire: Wire, ctx: Desired) -> st.SearchStrategy[object]:
    del ctx
    return st.fixed_dictionaries(
        {
            segment_name(entry): default_rules().filter(lambda d: d is not None)
            if as_list(entry.get("defaults"))
            else st.none()
            for entry in segment_entries(data_of(wire, "QOS"))
        }
    )


def _prefixes(wire: Wire, ctx: Desired) -> st.SearchStrategy[object]:
    del wire, ctx
    return address_groups().map(lambda group: group.prefixes)


def _domains(wire: Wire, ctx: Desired) -> st.SearchStrategy[object]:
    del wire, ctx
    return address_groups().map(lambda group: group.domains)


EMPTY: Final[dict[str, object]] = {
    "bgp": None,
    "vpn": None,
    "cloud_security": None,
    "firewall": (),
    "business_policy": (),
    "default_rules": None,
}


def stated(field: str, wire: Wire, module: str, value: dict[str, object]) -> object:
    if field not in EMPTY:
        raise LookupError(f"no empty value for segment field {field!r}")
    return dict.fromkeys(segments_in(wire, module), EMPTY[field]) | value


VALUES: Final[dict[tuple[str, str], Values]] = {
    ("Profile", "vlans"): _vlans,
    ("Profile", "models"): _models,
    ("Profile", "vpn"): _vpns,
    ("Profile", "cloud_security"): _cloud_security,
    ("Profile", "firewall"): _firewall,
    ("Profile", "business_policy"): _business_policy,
    ("Profile", "default_rules"): _default_rules,
    ("Edge", "vlans"): _edge_vlans,
    ("Edge", "interfaces"): _edge_interfaces,
    ("Edge", "lags"): _lags,
    ("Edge", "overrides"): _edge_overrides,
    ("Edge", "local_vlans"): _local_vlans,
    ("Edge", "wan_links"): _wan_links,
    ("Edge", "high_availability"): _high_availability,
    ("Edge", "bgp"): _bgp,
    ("AddressGroup", "prefixes"): _prefixes,
    ("AddressGroup", "domains"): _domains,
}
