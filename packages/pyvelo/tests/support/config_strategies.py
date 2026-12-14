from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta
from decimal import Decimal
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Any, Final

from hypothesis import strategies as st
from pyvelo.config.model import AddressGroup, Edge, Profile, Target
from pyvelo.config.model.common import GLOBAL_SEGMENT, lan_ports
from pyvelo.config.model.edge import (
    Bgp,
    EdgeInterface,
    EdgeSegment,
    EdgeVlan,
    FilterRule,
    Neighbor,
)
from pyvelo.config.model.policy import (
    DEFAULT_RULES,
    DefaultRuleAction,
    DefaultRuleName,
    PolicyRoutes,
    Steering,
)
from pyvelo.config.model.profile import (
    Access,
    BusinessPolicyRule,
    CloudSecurity,
    DhcpServer,
    Disabled,
    FirewallMatch,
    FirewallRule,
    GroupRef,
    ModelSettings,
    PerEdge,
    PolicyAction,
    PolicyMatch,
    Routed,
    Segment,
    Shared,
    Trunk,
    Vlan,
    Vpn,
)
from pyvelo.wire.families import FAMILIES

VLAN_NAMES = ("a.b", "x y", "lan")
RULE_NAMES = ("r1", "r.2", "r 3", "r/4")
GROUP_NAMES = ("g1", "g.2", "g 3")
EDGE_NAMES = ("e1", "e.2", "e 3")
FILTER_NAMES = ("f1", "f.2")
LEASES = (3600, 7200, 86400)
OTHER_FAMILIES = sorted(set(FAMILIES) - {"edge6X0"})


@dataclass(frozen=True)
class Drawn:
    profile: Profile
    edges: tuple[Edge, ...]
    address_groups: tuple[AddressGroup, ...]


def _networks(max_prefix: int = 32) -> st.SearchStrategy[IPv4Network]:
    return st.builds(
        lambda value, length: IPv4Network((value, length), strict=False),
        st.integers(0, 2**32 - 1),
        st.integers(8, max_prefix),
    )


LENGTHS: Final = st.integers(8, 30)


def _interfaces(
    lengths: st.SearchStrategy[int] = LENGTHS,
) -> st.SearchStrategy[IPv4Interface]:
    return st.builds(
        lambda value, length: IPv4Interface((value, length)),
        st.integers(0, 2**32 - 1),
        lengths,
    )


def _inside(address: IPv4Interface) -> st.SearchStrategy[IPv4Address]:
    network = address.network
    return st.integers(0, network.num_addresses - 1).map(
        lambda offset: network.network_address + offset
    )


@st.composite
def targets(draw: st.DrawFn) -> Target:
    return Target(
        kind="Target",
        name=draw(st.sampled_from(("t1", "t.2"))),
        vco=draw(st.sampled_from(("vco.example.net", "vco2.example.net"))),
        enterprise=draw(st.sampled_from(("Acme", "Acme Two"))),
        licence=draw(st.none() | st.sampled_from(("std", "pro"))),
    )


@st.composite
def address_groups(draw: st.DrawFn, name: str | None = None) -> AddressGroup:
    prefixes = draw(st.lists(_networks(), min_size=1, max_size=3, unique=True))
    return AddressGroup(
        kind="AddressGroup",
        name=name or draw(st.sampled_from(GROUP_NAMES)),
        prefixes=tuple(prefixes),
    )


def _destinations(groups: Sequence[str]) -> st.SearchStrategy[IPv4Network | GroupRef]:
    prefix: st.SearchStrategy[IPv4Network | GroupRef] = _networks()
    if not groups:
        return prefix
    return prefix | st.sampled_from(groups).map(lambda n: GroupRef(address_group=n))


@st.composite
def _firewall(draw: st.DrawFn, groups: Sequence[str]) -> tuple[FirewallRule, ...]:
    names = draw(st.lists(st.sampled_from(RULE_NAMES), max_size=3, unique=True))
    return tuple(
        FirewallRule(
            name=name,
            match=FirewallMatch(destination=draw(st.none() | _destinations(groups))),
            action=draw(st.sampled_from(("allow", "deny"))),
        )
        for name in names
    )


@st.composite
def _steering(draw: st.DrawFn, service_class: str, *, correcting: bool) -> Steering:
    modes = ["auto", "preferred", "mandatory", "available"]
    mode = draw(st.sampled_from([*modes, "error-correction"]))
    if (service_class == "bulk" or not correcting) and mode == "error-correction":
        mode = "auto"
    groups = st.sampled_from(("public-wired", "private-wired"))
    group = None if mode == "auto" else draw(st.none() | groups)
    if mode != "error-correction":
        return Steering.model_validate({"mode": mode, "transport_group": group})
    jitter = draw(st.integers(0, 100)) if service_class == "realtime" else None
    loss = Decimal(draw(st.integers(0, 1000))) / 100
    return Steering.model_validate(
        {"mode": mode, "transport_group": group, "loss_pct": loss, "jitter_ms": jitter}
    )


@st.composite
def _action_fields(draw: st.DrawFn, *, correcting: bool = True) -> dict[str, Any]:
    service_class = draw(st.sampled_from(("transactional", "bulk", "realtime")))
    return {
        "priority": draw(st.sampled_from(("high", "normal", "low"))),
        "service_class": service_class,
        "routes": PolicyRoutes(
            internet=draw(st.sampled_from(("multi-path", "direct"))),
            edges=draw(st.sampled_from(("auto", "multi-path"))),
            nsds=draw(st.sampled_from(("auto", "multi-path", "direct"))),
        ),
        "steering": draw(_steering(service_class, correcting=correcting)),
    }


@st.composite
def _business_policy(
    draw: st.DrawFn, groups: Sequence[str]
) -> tuple[BusinessPolicyRule, ...]:
    names = draw(st.lists(st.sampled_from(RULE_NAMES), max_size=3, unique=True))
    rules: list[BusinessPolicyRule] = []
    for name in names:
        application = draw(st.none() | st.sampled_from(("Salesforce", "Zoom")))
        category = None if application else draw(st.none() | st.just("Web"))
        destination = draw(st.none() | _destinations(groups))
        if application is None and category is None and destination is None:
            application = "Salesforce"
        fields = draw(_action_fields())
        scopes = ["any", "internet"]
        scopes += ["edge"] if fields["routes"].edges == "multi-path" else []
        rules.append(
            BusinessPolicyRule(
                name=name,
                match=PolicyMatch(
                    application=application,
                    category=category,
                    destination=destination,
                    ip_version=draw(st.sampled_from(("both", "ipv4"))),
                ),
                action=PolicyAction.model_validate(
                    {"scope": draw(st.sampled_from(scopes)), **fields}
                ),
            )
        )
    return tuple(rules)


@st.composite
def _default_rules(
    draw: st.DrawFn,
) -> dict[DefaultRuleName, DefaultRuleAction] | None:
    if draw(st.booleans()):
        return None
    return {
        name: DefaultRuleAction(**draw(_action_fields(correcting=False)))
        for name in DEFAULT_RULES
    }


@st.composite
def _vlans(draw: st.DrawFn) -> dict[str, Vlan]:
    names = draw(st.lists(st.sampled_from(VLAN_NAMES), max_size=3, unique=True))
    ids = draw(
        st.lists(
            st.integers(1, 4094),
            min_size=len(names),
            max_size=len(names),
            unique=True,
        )
    )
    vlans: dict[str, Vlan] = {}
    for name, vlan_id in zip(names, ids, strict=True):
        shared = draw(st.booleans())
        vlans[name] = Vlan(
            vlan_id=vlan_id,
            segment=GLOBAL_SEGMENT,
            addressing=Shared(mode="shared", address=draw(_interfaces()))
            if shared
            else PerEdge(mode="per_edge", prefix_length=draw(LENGTHS)),
            dhcp=DhcpServer(
                lease=timedelta(seconds=draw(st.sampled_from((3600, 7200, 86400))))
            ),
        )
    return vlans


@st.composite
def _port_settings(
    draw: st.DrawFn, options: tuple[str, ...], vlans: Sequence[str]
) -> Any:
    choices: list[st.SearchStrategy[Any]] = [st.just(Disabled(mode="disabled"))]
    if "ROUTED" in options:
        addressing = st.sampled_from(("dhcp", "static"))
        choices.append(
            st.builds(
                Routed,
                mode=st.just("routed"),
                role=st.just("lan"),
                addressing=addressing,
                segment=st.just(GLOBAL_SEGMENT),
            )
        )
        choices.append(
            st.builds(
                Routed,
                mode=st.just("routed"),
                role=st.just("wan"),
                addressing=addressing,
            )
        )
    if "SWITCHED" in options and vlans:
        choices.append(
            st.builds(Access, mode=st.just("access"), vlan=st.sampled_from(vlans))
        )
        choices.append(_trunk(vlans))
    return draw(st.one_of(choices))


@st.composite
def _trunk(draw: st.DrawFn, vlans: Sequence[str]) -> Trunk:
    carried = draw(st.lists(st.sampled_from(vlans), min_size=1, unique=True))
    untagged = draw(st.sampled_from(("drop", *carried)))
    return Trunk(mode="trunk", vlans=tuple(carried), untagged=untagged)


@st.composite
def _models(draw: st.DrawFn, vlans: Sequence[str]) -> dict[str, ModelSettings]:
    extra = draw(st.lists(st.sampled_from(OTHER_FAMILIES), max_size=2, unique=True))
    families = ["edge6X0", *extra]
    return {
        family: ModelSettings(
            interfaces={
                port: draw(_port_settings(p.mode_options, vlans))
                for port, p in lan_ports(family).items()
            }
        )
        for family in families
    }


@st.composite
def profiles(
    draw: st.DrawFn,
    name: str | None = None,
    hubs: Sequence[str] = (),
    groups: Sequence[str] = (),
) -> Profile:
    vlans = draw(_vlans())
    chosen_hubs = draw(st.lists(st.sampled_from(hubs), unique=True)) if hubs else []
    chosen_backhaul = draw(st.lists(st.sampled_from(hubs), unique=True)) if hubs else []
    cloud = draw(st.booleans())
    vpn_on = bool(chosen_hubs or chosen_backhaul) or draw(st.booleans())
    segment = Segment(
        vpn=Vpn(
            hubs=tuple(chosen_hubs),
            backhaul=tuple(chosen_backhaul),
            conditional_backhaul=draw(st.booleans()),
        )
        if vpn_on
        else None,
        cloud_security=CloudSecurity(service="zscaler", deployment="automated")
        if cloud
        else None,
        firewall=draw(_firewall(groups)),
        business_policy=draw(_business_policy(groups)),
        default_rules=draw(_default_rules()),
    )
    return Profile(
        kind="Profile",
        name=name or draw(st.sampled_from(("p1", "p.2"))),
        segments={GLOBAL_SEGMENT: segment} if draw(st.booleans()) or vpn_on else {},
        vlans=vlans,
        models=draw(_models(list(vlans))),
    )


def _edge_interface(*, static: bool) -> st.SearchStrategy[EdgeInterface]:
    if not static:
        return st.just(EdgeInterface())
    return _interfaces().flatmap(
        lambda address: st.builds(
            EdgeInterface,
            address=st.just(address),
            gateway=st.none() | _inside(address),
        )
    )


@st.composite
def _bgp(draw: st.DrawFn) -> Bgp:
    names = draw(st.lists(st.sampled_from(FILTER_NAMES), max_size=2, unique=True))
    filters = {
        name: tuple(
            draw(
                st.lists(
                    st.builds(
                        FilterRule,
                        prefix=_networks(),
                        exact=st.booleans(),
                        action=st.sampled_from(("permit", "deny")),
                    ),
                    max_size=2,
                )
            )
        )
        for name in names
    }
    neighbor = st.builds(
        Neighbor,
        remote_as=st.integers(1, 4294967295),
        inbound=st.lists(st.sampled_from(names), max_size=2).map(tuple)
        if names
        else st.just(()),
        outbound=st.lists(st.sampled_from(names), max_size=2).map(tuple)
        if names
        else st.just(()),
    )
    neighbors = draw(
        st.dictionaries(
            st.integers(0, 2**32 - 1).map(IPv4Address), neighbor, max_size=2
        )
    )
    return Bgp(
        local_as=draw(st.integers(1, 4294967295)),
        neighbors=neighbors,
        filters=filters,
    )


@st.composite
def edges(
    draw: st.DrawFn,
    profile: Profile,
    name: str | None = None,
    *,
    licensed: bool = False,
) -> Edge:
    family = draw(st.sampled_from(sorted(profile.models)))
    settings = profile.models[family].interfaces
    interfaces = {
        port: draw(
            _edge_interface(
                static=isinstance(mode, Routed) and mode.addressing == "static"
            )
        )
        for port, mode in settings.items()
    }
    per_edge = {
        n: v.addressing.prefix_length
        for n, v in profile.vlans.items()
        if isinstance(v.addressing, PerEdge)
    }
    return Edge(
        kind="Edge",
        name=name or draw(st.sampled_from(EDGE_NAMES)),
        profile=profile.name,
        model=family,
        licence="std"
        if licensed
        else draw(st.none() | st.sampled_from(("std", "pro"))),
        vlans={
            n: EdgeVlan(address=draw(_interfaces(st.just(length))))
            for n, length in per_edge.items()
        },
        interfaces=interfaces,
        segments={GLOBAL_SEGMENT: EdgeSegment(bgp=draw(st.none() | _bgp()))}
        if draw(st.booleans())
        else {},
    )


def _group_names(profile: Profile) -> list[str]:
    named = [
        r.match.destination.address_group
        for s in profile.segments.values()
        for r in (*s.firewall, *s.business_policy)
        if isinstance(r.match.destination, GroupRef)
    ]
    return sorted(set(named))


@st.composite
def documents(draw: st.DrawFn) -> Drawn:
    edge_names = draw(st.lists(st.sampled_from(EDGE_NAMES), min_size=1, unique=True))
    groups = draw(st.lists(st.sampled_from(GROUP_NAMES), max_size=3, unique=True))
    profile = draw(profiles(hubs=edge_names, groups=groups))
    drawn = tuple(draw(edges(profile, name=n, licensed=True)) for n in edge_names)
    return Drawn(
        profile=profile,
        edges=drawn,
        address_groups=tuple(
            draw(address_groups(name=n)) for n in _group_names(profile)
        ),
    )
