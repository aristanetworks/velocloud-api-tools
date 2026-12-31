import functools
import itertools
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import timedelta
from decimal import Decimal
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Any, Final, get_args

from hypothesis import assume
from hypothesis import strategies as st
from pyvelo.manage.bindings.rules_get import Traffic
from pyvelo.manage.model import AddressGroup, Edge, Profile, ServiceGroup, Target
from pyvelo.manage.model.common import (
    GLOBAL_SEGMENT,
    IpProtocol,
    PortRange,
    UntaggedVlan,
    lan_ports,
)
from pyvelo.manage.model.dhcp_option import DHCP_OPTION_ADAPTER, DhcpOption
from pyvelo.manage.model.edge import Bgp, EdgeSegment, FilterRule, Neighbor
from pyvelo.manage.model.edge_overrides import (
    AnyRoutedOverride,
    EdgeInterface,
    RoutedLanOverride,
    RoutedWanOverride,
)
from pyvelo.manage.model.edge_vlans import (
    EdgeVlan,
    FixedIp,
    LocalVlan,
    Pool,
    VlanOverride,
    default_pool,
)
from pyvelo.manage.model.policy import (
    DEFAULT_RULES,
    DefaultRuleAction,
    DefaultRuleName,
    PolicyRoutes,
    Steering,
)
from pyvelo.manage.model.profile import (
    Access,
    BusinessPolicyRule,
    CloudSecurity,
    Disabled,
    FirewallMatch,
    FirewallRule,
    GroupRef,
    ModelSettings,
    PolicyAction,
    PolicyMatch,
    ReversePathForwarding,
    Routed,
    RoutedLan,
    RoutedWan,
    Segment,
    Trunk,
    Vpn,
)
from pyvelo.manage.model.rule_match import Endpoint, RuleMatch
from pyvelo.manage.model.service_group import IcmpMatch
from pyvelo.manage.model.vlan import (
    DhcpOff,
    DhcpRelay,
    DhcpServer,
    PerEdge,
    Shared,
    Vlan,
)
from pyvelo.manage.supported import SUPPORTED_VLAN_PREFIXES
from pyvelo.wire.dhcp_options import (
    DHCP_OPTION_TYPES,
    DhcpOptionKind,
    DhcpOptionType,
    IntegerKind,
    catalog_codes,
    catalog_option,
    dhcp_catalog,
)
from pyvelo.wire.families import SUPPORTED_FAMILIES
from pyvelo.wire.routed_rows import WanOverlay

VLAN_NAMES = ("a.b", "x y", "Voice & Data: [1]", "100")
RULE_NAMES = ("r1", "r.2", " #r 3 ", "r/4 (é): '&'")
GROUP_NAMES = ("g1", "g.2", "g 3")
SERVICE_GROUP_NAMES = ("s1", "s.2")
EDGE_NAMES = ("e1", "e.2", "e 3")
FILTER_NAMES = ("f1", "f.2")
LEASES = (3600, 14400, 86400)
APPLICATIONS = ("Salesforce", "Zoom")
CATEGORIES = ("Web",)
OTHER_FAMILIES = sorted(SUPPORTED_FAMILIES - {"edge6X0"})


@functools.cache
def _one_of(choices: tuple[str, ...]) -> st.SearchStrategy[str]:
    return st.sampled_from(choices) if choices else st.nothing()


@functools.cache
def _maybe(choices: tuple[str, ...]) -> st.SearchStrategy[str | None]:
    return st.none() | _one_of(choices)


@functools.cache
def _subsets(
    choices: tuple[str, ...], *, min_size: int = 0, max_size: int | None = None
) -> st.SearchStrategy[list[str]]:
    return st.lists(_one_of(choices), min_size=min_size, max_size=max_size, unique=True)


@dataclass(frozen=True)
class Drawn:
    profile: Profile
    edges: tuple[Edge, ...]
    address_groups: tuple[AddressGroup, ...]
    service_groups: tuple[ServiceGroup, ...]


NETWORKS: Final = st.builds(
    lambda value, length: IPv4Network((value, length), strict=False),
    st.integers(0, 2**32 - 1),
    st.integers(8, 32),
)
LENGTHS: Final = st.integers(8, 30)
VLAN_LENGTHS: Final = st.sampled_from(SUPPORTED_VLAN_PREFIXES)
UNICAST_FIRST_OCTETS: Final = st.integers(1, 223).filter(lambda octet: octet != 127)
HOST_BITS: Final = st.integers(0, 2**24 - 1)
BOOLEANS: Final = st.booleans()
LICENCES: Final = st.none() | st.sampled_from(("std", "pro"))
TARGET_NAMES: Final = st.sampled_from(("t1", "t.2"))
TARGET_VCOS: Final = st.sampled_from(("vco.example.net", "vco2.example.net"))
TARGET_ENTERPRISES: Final = st.sampled_from(("Acme", "Acme Two"))
PREFIX_LISTS: Final = st.lists(NETWORKS, max_size=3, unique=True)
DOMAIN_LISTS: Final = st.lists(
    st.sampled_from(("example.com", "login.Example.net", "a-1.b2.example.org")),
    max_size=2,
    unique=True,
)
FIREWALL_ACTIONS: Final = st.sampled_from(("allow", "deny"))
STEERING_MODES: Final = st.sampled_from(
    ("auto", "preferred", "mandatory", "available", "error-correction")
)
TRANSPORT_GROUPS: Final = st.sampled_from(("public-wired", "private-wired"))
JITTER_MS: Final = st.integers(0, 100)
LOSS_HUNDREDTHS: Final = st.integers(0, 1000)
SERVICE_CLASS_NAMES: Final = ("transactional", "bulk", "realtime")
SERVICE_CLASSES: Final = st.sampled_from(SERVICE_CLASS_NAMES)
PRIORITIES: Final = st.sampled_from(("high", "normal", "low"))
INTERNET_ROUTES: Final = st.sampled_from(("multi-path", "direct"))
EDGE_ROUTES: Final = st.sampled_from(("auto", "multi-path"))
NSD_ROUTES: Final = st.sampled_from(("auto", "multi-path", "direct"))
IP_VERSIONS: Final = st.sampled_from(("both", "ipv4"))
VLAN_IDS: Final = st.integers(1, 4094)
LEASE_SECONDS: Final = st.sampled_from(LEASES)
PROFILE_NAMES: Final = st.sampled_from(("p1", "p.2"))
NO_SEGMENT: Final = st.none()
PORT_ADDRESSING: Final = st.sampled_from(("dhcp", "static"))
OVERLAYS: Final[tuple[WanOverlay, ...]] = get_args(WanOverlay.__value__)
_PORT_FLAGS: Final = (
    "advertise",
    "nat_direct",
    "edge_to_edge_encryption",
    "underlay_accounting",
    "ping_response",
    "dns_proxy",
    "lldp",
)
# One draw per port, so that a profile of many ports stays within Hypothesis's limits.
PORT_SETTINGS: Final[st.SearchStrategy[dict[str, Any]]] = st.sampled_from(
    [
        dict(zip(_PORT_FLAGS, flags, strict=True)) | {"rpf": rpf, "description": text}
        for text in ("", "to the core")
        for rpf in get_args(ReversePathForwarding.__value__)
        for flags in itertools.product((False, True), repeat=len(_PORT_FLAGS))
    ]
)
DISABLED_PORT: Final = st.just(Disabled(mode="disabled"))
FILTER_RULES: Final = st.lists(
    st.builds(
        FilterRule,
        prefix=NETWORKS,
        exact=st.booleans(),
        action=st.sampled_from(("permit", "deny")),
    ),
    max_size=2,
)
AS_NUMBERS: Final = st.integers(1, 4294967295)
IPV4_ADDRESSES: Final = st.integers(0, 2**32 - 1).map(IPv4Address)
DHCP_OPTION_DOMAINS: Final = st.sampled_from(("example.net", "corp.example.com"))
DHCP_OPTION_NAMES: Final = st.lists(
    DHCP_OPTION_DOMAINS, min_size=1, max_size=2, unique=True
)
DHCP_OPTION_ADDRESSES: Final = st.lists(IPV4_ADDRESSES.map(str), min_size=1, max_size=2)
DHCP_OPTION_NUMBERS: Final = st.integers(0, 2**31 - 1)
DHCP_OPTION_TEXT: Final = st.sampled_from(("tftp.example.net", "pxelinux.0"))
DHCP_OPTION_BYTES: Final = st.sampled_from(("0a:0b:0c", "ff"))
DHCP_OPTION_VALUES: Final[Mapping[DhcpOptionType, st.SearchStrategy[object]]] = {
    "ipv4": DHCP_OPTION_ADDRESSES,
    "name": DHCP_OPTION_NAMES,
    "dnssearchname": DHCP_OPTION_NAMES,
    "int": DHCP_OPTION_NUMBERS,
    "number": DHCP_OPTION_NUMBERS,
    "text": DHCP_OPTION_TEXT,
    "bytes": DHCP_OPTION_BYTES,
}
DHCP_KIND_VALUES: Final[Mapping[DhcpOptionKind, st.SearchStrategy[object]]] = {
    "addresses": DHCP_OPTION_ADDRESSES,
    "address": IPV4_ADDRESSES.map(str),
    "domain": DHCP_OPTION_DOMAINS,
    "domains": DHCP_OPTION_NAMES,
    "text": DHCP_OPTION_TEXT,
    "flag": st.booleans(),
    "bytes": DHCP_OPTION_BYTES,
}
assert set(DHCP_OPTION_VALUES) == set(DHCP_OPTION_TYPES)
assert set(DHCP_KIND_VALUES) | set(get_args(IntegerKind)) == set(
    get_args(DhcpOptionKind)
)
UNKNOWN_CODES: Final = tuple(
    code for code in range(1, 255) if code not in dhcp_catalog()
)


@st.composite
def dhcp_option(draw: st.DrawFn, code: int) -> DhcpOption:
    known = catalog_option(code)
    if known is None:
        kind = draw(st.sampled_from(DHCP_OPTION_TYPES))
        fields = {"code": code, "type": kind, "value": draw(DHCP_OPTION_VALUES[kind])}
        return DHCP_OPTION_ADAPTER.validate_python(fields)
    values = (
        DHCP_KIND_VALUES[known.kind]
        if known.allowed is None
        else st.sampled_from(known.allowed)
    )
    stated = draw(st.sampled_from(({}, {"type": known.kind})))
    return DHCP_OPTION_ADAPTER.validate_python(
        {"code": code, "value": draw(values)} | stated
    )


DHCP_OPTIONS: Final = st.lists(
    st.sampled_from(catalog_codes()) | st.sampled_from(UNKNOWN_CODES),
    max_size=3,
    unique=True,
).flatmap(lambda codes: st.tuples(*(dhcp_option(code) for code in codes)))
DHCP: Final = st.one_of(
    st.builds(
        DhcpServer,
        mode=st.just("server"),
        lease=LEASE_SECONDS.map(lambda seconds: timedelta(seconds=seconds)),
        options=DHCP_OPTIONS,
    ),
    st.builds(
        DhcpRelay,
        mode=st.just("relay"),
        servers=st.lists(IPV4_ADDRESSES, min_size=1, max_size=2, unique=True).map(
            tuple
        ),
        source_from_secondary=st.booleans(),
    ),
    st.just(DhcpOff(mode="off")),
)


@functools.cache
def _offsets(num_addresses: int) -> st.SearchStrategy[int]:
    return st.integers(1, num_addresses - 2)


@functools.cache
def _maybe_offsets(num_addresses: int) -> st.SearchStrategy[int | None]:
    return st.none() | _offsets(num_addresses)


@st.composite
def _interfaces(
    draw: st.DrawFn, lengths: st.SearchStrategy[int] = LENGTHS
) -> IPv4Interface:
    value = draw(UNICAST_FIRST_OCTETS) << 24 | draw(HOST_BITS)
    network = IPv4Network((value, draw(lengths)), strict=False)
    host = network.network_address + draw(_offsets(network.num_addresses))
    return IPv4Interface((host, network.prefixlen))


INTERFACES: Final = _interfaces()
VLAN_ADDRESSES: Final = _interfaces(VLAN_LENGTHS)


@st.composite
def targets(draw: st.DrawFn) -> Target:
    return Target(
        kind="Target",
        name=draw(TARGET_NAMES),
        vco=draw(TARGET_VCOS),
        enterprise=draw(TARGET_ENTERPRISES),
        licence=draw(LICENCES),
    )


@st.composite
def address_groups(draw: st.DrawFn, name: str | None = None) -> AddressGroup:
    prefixes = draw(PREFIX_LISTS)
    domains = draw(DOMAIN_LISTS)
    if not prefixes and not domains:
        prefixes = [draw(NETWORKS)]
    return AddressGroup(
        kind="AddressGroup",
        name=name or draw(_one_of(GROUP_NAMES)),
        prefixes=tuple(prefixes),
        domains=tuple(domains),
    )


PORTS: Final = st.integers(0, 65535) | st.builds(
    lambda low, span: PortRange(low=low, high=low + span),
    st.integers(0, 65000),
    st.integers(1, 535),
)
IP_PROTOCOLS: Final = st.sampled_from(get_args(IpProtocol.__value__))
ICMP_MATCHES: Final = st.builds(
    IcmpMatch, type=st.integers(0, 254), code=st.none() | st.integers(0, 254)
)


def _entry_lists[T](entries: st.SearchStrategy[T]) -> st.SearchStrategy[list[T]]:
    return st.lists(entries, max_size=3, unique_by=repr)


@st.composite
def service_groups(draw: st.DrawFn, name: str) -> ServiceGroup:
    tcp, udp = draw(_entry_lists(PORTS)), draw(_entry_lists(PORTS))
    icmp, icmpv6 = draw(_entry_lists(ICMP_MATCHES)), draw(_entry_lists(ICMP_MATCHES))
    if not (tcp or udp or icmp or icmpv6):
        tcp = [draw(PORTS)]
    return ServiceGroup(
        kind="ServiceGroup",
        name=name,
        tcp=tuple(tcp),
        udp=tuple(udp),
        icmp=tuple(icmp),
        icmpv6=tuple(icmpv6),
    )


@functools.cache
def _endpoints(
    groups: tuple[str, ...], service_groups: tuple[str, ...]
) -> st.SearchStrategy[Endpoint | None]:
    refs = [
        GroupRef(address_group=address, service_group=service)
        for address in (None, *groups)
        for service in (None, *service_groups)
        if address is not None or service is not None
    ]
    found: st.SearchStrategy[Endpoint | None] = st.none() | NETWORKS
    return found | st.sampled_from(refs) if refs else found


@st.composite
def _traffic(
    draw: st.DrawFn, groups: tuple[str, ...], service_groups: tuple[str, ...]
) -> Traffic:
    endpoints = _endpoints(groups, service_groups)
    source, destination = draw(endpoints), draw(endpoints)
    protocol = (
        None if isinstance(destination, GroupRef) else draw(st.none() | IP_PROTOCOLS)
    )
    portless = protocol in ("gre", "icmp")
    source_ports, destination_ports = (
        None if portless or isinstance(end, GroupRef) else draw(st.none() | PORTS)
        for end in (source, destination)
    )
    return Traffic(
        source=source,
        destination=destination,
        protocol=protocol,
        source_ports=source_ports,
        destination_ports=destination_ports,
    )


@st.composite
def _firewall_match(
    draw: st.DrawFn,
    groups: tuple[str, ...],
    service_groups: tuple[str, ...],
    applications: tuple[str, ...],
) -> FirewallMatch:
    return FirewallMatch(
        application=draw(_maybe(applications)),
        **draw(_traffic(groups, service_groups)),
    )


@st.composite
def firewall(
    draw: st.DrawFn,
    groups: Sequence[str] = (),
    *,
    service_groups: Sequence[str] = (),
    applications: Sequence[str] = APPLICATIONS,
) -> tuple[FirewallRule, ...]:
    names = draw(_subsets(RULE_NAMES, max_size=3))
    matches = _firewall_match(tuple(groups), tuple(service_groups), tuple(applications))
    return tuple(
        FirewallRule(name=name, match=draw(matches), action=draw(FIREWALL_ACTIONS))
        for name in names
    )


@st.composite
def _steering(draw: st.DrawFn, service_class: str, *, correcting: bool) -> Steering:
    mode = draw(STEERING_MODES)
    if (service_class == "bulk" or not correcting) and mode == "error-correction":
        mode = "auto"
    group = None if mode == "auto" else draw(TRANSPORT_GROUPS)
    if mode != "error-correction":
        return Steering.model_validate({"mode": mode, "transport_group": group})
    jitter = draw(JITTER_MS) if service_class == "realtime" else None
    loss = Decimal(draw(LOSS_HUNDREDTHS)) / 100
    return Steering.model_validate(
        {"mode": mode, "transport_group": group, "loss_pct": loss, "jitter_ms": jitter}
    )


STEERING: Final[Mapping[tuple[str, bool], st.SearchStrategy[Steering]]] = {
    (service_class, correcting): _steering(service_class, correcting=correcting)
    for service_class in SERVICE_CLASS_NAMES
    for correcting in (True, False)
}


@st.composite
def _action_fields(draw: st.DrawFn, *, correcting: bool) -> dict[str, Any]:
    service_class = draw(SERVICE_CLASSES)
    return {
        "priority": draw(PRIORITIES),
        "service_class": service_class,
        "routes": PolicyRoutes(
            internet=draw(INTERNET_ROUTES),
            edges=draw(EDGE_ROUTES),
            nsds=draw(NSD_ROUTES),
        ),
        "steering": draw(STEERING[service_class, correcting]),
    }


ACTION_FIELDS: Final = _action_fields(correcting=True)
DEFAULT_ACTION_FIELDS: Final = _action_fields(correcting=False)
SCOPES: Final[Mapping[bool, st.SearchStrategy[str]]] = {
    multi_path: _one_of(("any", "internet", *(("edge",) if multi_path else ())))
    for multi_path in (True, False)
}
BACKHAUL_SCOPE: Final = st.just("internet")


@st.composite
def business_policy(  # noqa: PLR0913 (one keyword per name list a rule draws from)
    draw: st.DrawFn,
    groups: Sequence[str] = (),
    *,
    service_groups: Sequence[str] = (),
    applications: Sequence[str] = APPLICATIONS,
    categories: Sequence[str] = CATEGORIES,
    hubs: Sequence[str] = (),
) -> tuple[BusinessPolicyRule, ...]:
    names = draw(_subsets(RULE_NAMES, max_size=3))
    maybe_application = _maybe(tuple(applications))
    maybe_category = _maybe(tuple(categories))
    traffic = _traffic(tuple(groups), tuple(service_groups))
    backhaul_hubs = _subsets(tuple(hubs), min_size=1)
    rules: list[BusinessPolicyRule] = []
    for name in names:
        application = draw(maybe_application)
        category = None if application else draw(maybe_category)
        drawn = draw(traffic)
        match = PolicyMatch(
            application=application,
            category=category,
            ip_version="ipv4" if RuleMatch(**drawn).needs_ipv4 else draw(IP_VERSIONS),
            **drawn,
        )
        fields = draw(ACTION_FIELDS)
        scopes = SCOPES[fields["routes"].edges == "multi-path"]
        if hubs and draw(BOOLEANS):
            fields["routes"] = fields["routes"].model_copy(
                update={"internet": "backhaul"}
            )
            fields["backhaul_hubs"] = tuple(draw(backhaul_hubs))
            scopes = BACKHAUL_SCOPE
        rules.append(
            BusinessPolicyRule(
                name=name,
                match=match,
                action=PolicyAction.model_validate({"scope": draw(scopes), **fields}),
            )
        )
    return tuple(rules)


@st.composite
def default_rules(
    draw: st.DrawFn,
) -> dict[DefaultRuleName, DefaultRuleAction] | None:
    if draw(BOOLEANS):
        return None
    return {
        name: DefaultRuleAction(**draw(DEFAULT_ACTION_FIELDS)) for name in DEFAULT_RULES
    }


@functools.cache
def _vlan_ids(count: int) -> st.SearchStrategy[list[int]]:
    return st.lists(VLAN_IDS, min_size=count, max_size=count, unique=True)


def _vlan_names(
    ids: Collection[int], taken: Mapping[int, Vlan]
) -> st.SearchStrategy[list[str]]:
    digits = map(str, (*ids, *taken))
    used = {vlan.name for vlan in taken.values()}
    free = [n for n in dict.fromkeys((*VLAN_NAMES, *digits)) if n not in used]
    return st.lists(
        st.sampled_from(free), min_size=len(ids), max_size=len(ids), unique=True
    )


@st.composite
def vlans(
    draw: st.DrawFn, *, segments: Sequence[str] = (GLOBAL_SEGMENT,)
) -> dict[int, Vlan]:
    ids = draw(st.integers(0, 3).flatmap(_vlan_ids))
    names = draw(_vlan_names(ids, {}))
    segment = _one_of(tuple(segments))
    taken: list[IPv4Network] = []
    apart = VLAN_ADDRESSES.filter(
        lambda address: not any(map(address.network.overlaps, taken))
    )
    found: dict[int, Vlan] = {}
    for name, vlan_id in zip(names, ids, strict=True):
        address = draw(apart) if draw(BOOLEANS) else None
        if address is not None:
            taken.append(address.network)
        found[vlan_id] = Vlan(
            name=name,
            segment=draw(segment),
            addressing=Shared(mode="shared", address=address)
            if address is not None
            else PerEdge(mode="per_edge", prefix_length=draw(VLAN_LENGTHS)),
            dhcp=draw(DHCP),
            ping_response=draw(BOOLEANS),
            dns_proxy=draw(BOOLEANS),
            advertise=draw(BOOLEANS),
        )
    return found


@st.composite
def _routed_lan(draw: st.DrawFn, segments: st.SearchStrategy[str]) -> RoutedLan:
    return RoutedLan(
        mode="lan",
        addressing=draw(PORT_ADDRESSING),
        segment=draw(segments),
        **draw(PORT_SETTINGS),
    )


@st.composite
def _routed_wan(draw: st.DrawFn, overlays: tuple[WanOverlay, ...]) -> RoutedWan:
    return RoutedWan(
        mode="wan",
        addressing=draw(PORT_ADDRESSING),
        overlay=draw(st.sampled_from(overlays)),
        **draw(PORT_SETTINGS),
    )


@functools.cache
def _port_settings(
    options: tuple[str, ...],
    vlan_ids: tuple[int, ...],
    segments: tuple[str, ...],
    kind: str | None,
    overlays: tuple[WanOverlay, ...],
) -> st.SearchStrategy[Any]:
    choices: list[st.SearchStrategy[Any]] = [DISABLED_PORT]
    if "ROUTED" in options and kind in {None, "routed_lan"}:
        choices.append(_routed_lan(_one_of(segments)))
    if "ROUTED" in options and kind in {None, "routed_wan"}:
        choices.append(_routed_wan(overlays))
    if "SWITCHED" in options and vlan_ids and kind in {None, "switched"}:
        choices.append(
            st.builds(Access, mode=st.just("access"), vlan=st.sampled_from(vlan_ids))
        )
        choices.append(_trunk(vlan_ids))
    return st.one_of(choices)


@st.composite
def _trunk(draw: st.DrawFn, vlan_ids: tuple[int, ...]) -> Trunk:
    carried = draw(st.lists(st.sampled_from(vlan_ids), min_size=1, unique=True))
    untagged: UntaggedVlan = draw(st.sampled_from(("drop", *carried)))
    return Trunk(mode="trunk", vlans=tuple(carried), untagged=untagged)


def _kind(port: Any) -> str:
    match port:
        case Access() | Trunk():
            return "switched"
        case RoutedWan() | RoutedLan():
            return f"routed_{port.mode}"
        case _:
            return "disabled"


@st.composite
def models(  # noqa: PLR0913 (keyword-only knobs of one strategy)
    draw: st.DrawFn,
    vlan_ids: Sequence[int],
    *,
    families: Sequence[str] | None = None,
    segments: Sequence[str] = (GLOBAL_SEGMENT,),
    current: Mapping[str, ModelSettings] | None = None,
    overlays: tuple[WanOverlay, ...] = ("auto_detected",),
) -> dict[str, ModelSettings]:
    if current is not None:
        chosen = sorted(current)
    elif families is None:
        extra = draw(_subsets(tuple(OTHER_FAMILIES), max_size=2))
        chosen = ["edge6X0", *extra]
    else:
        chosen = draw(_subsets(tuple(families), min_size=1))
    ids, segment_names = tuple(vlan_ids), tuple(segments)

    def kind(family: str, port: str) -> str | None:
        if current is None or family == "edge6X0":
            return None
        return _kind(current[family].interfaces.get(port))

    return {
        family: ModelSettings(
            interfaces={
                port: draw(
                    _port_settings(
                        p.mode_options,
                        ids,
                        segment_names,
                        kind(family, port),
                        overlays,
                    )
                )
                for port, p in lan_ports(family).items()
            }
        )
        for family in chosen
    }


@st.composite
def profiles(
    draw: st.DrawFn,
    name: str | None = None,
    hubs: Sequence[str] = (),
    groups: Sequence[str] = (),
    service_groups: Sequence[str] = (),
) -> Profile:
    drawn_vlans = draw(vlans())
    chosen_hubs = draw(_subsets(tuple(hubs))) if hubs else []
    chosen_backhaul = draw(_subsets(tuple(chosen_hubs))) if chosen_hubs else []
    cloud = draw(BOOLEANS)
    vpn_on = bool(chosen_hubs or chosen_backhaul) or draw(BOOLEANS)
    segment = Segment(
        vpn=Vpn(
            hubs=tuple(chosen_hubs),
            backhaul=tuple(chosen_backhaul),
            conditional_backhaul=bool(chosen_hubs) and draw(BOOLEANS),
        )
        if vpn_on
        else None,
        cloud_security=CloudSecurity(service="zscaler", deployment="automated")
        if cloud
        else None,
        firewall=draw(firewall(groups, service_groups=service_groups)),
        business_policy=draw(business_policy(groups, service_groups=service_groups)),
        default_rules=draw(default_rules()),
    )
    return Profile(
        kind="Profile",
        name=name or draw(PROFILE_NAMES),
        segments={GLOBAL_SEGMENT: segment},
        vlans=drawn_vlans,
        models=draw(models(list(drawn_vlans))),
    )


@st.composite
def _static_interfaces(draw: st.DrawFn) -> EdgeInterface:
    address = draw(INTERFACES)
    offset = draw(_maybe_offsets(address.network.num_addresses))
    gateway = None if offset is None else address.network.network_address + offset
    return EdgeInterface(address=address, gateway=gateway)


EDGE_INTERFACE_STRATEGIES: Final[Mapping[bool, st.SearchStrategy[EdgeInterface]]] = {
    False: st.just(EdgeInterface()),
    True: _static_interfaces(),
}


def edge_interface(*, static: bool) -> st.SearchStrategy[EdgeInterface]:
    return EDGE_INTERFACE_STRATEGIES[static]


@st.composite
def routed_override(draw: st.DrawFn, segments: Sequence[str]) -> AnyRoutedOverride:
    role = draw(st.sampled_from(("lan", "wan")))
    addressing = draw(st.sampled_from(("dhcp", "static")))
    own = draw(edge_interface(static=addressing == "static"))
    if role == "wan":
        return RoutedWanOverride(
            mode="wan",
            overlay=draw(st.sampled_from(OVERLAYS)),
            addressing=addressing,
            address=own.address,
            gateway=own.gateway,
            **draw(PORT_SETTINGS),
        )
    return RoutedLanOverride(
        mode="lan",
        segment=draw(st.sampled_from(segments)),
        addressing=addressing,
        address=own.address,
        gateway=own.gateway,
        **draw(PORT_SETTINGS),
    )


MACS: Final = st.tuples(st.binary(min_size=6, max_size=6), BOOLEANS).map(
    lambda drawn: ":".join(f"{o:02X}" if drawn[1] else f"{o:02x}" for o in drawn[0])
)
FIXED_DESCRIPTIONS: Final = st.sampled_from(("", "printer", "cam 2"))


@functools.cache
@st.composite
def edge_vlan(draw: st.DrawFn, prefix_length: int, *, served: bool) -> EdgeVlan:
    address = draw(_interfaces(st.just(prefix_length)))
    network = address.network
    own = int(address.ip) - int(network.network_address)
    offsets = draw(
        st.lists(
            _offsets(network.num_addresses), max_size=2 if served else 0, unique=True
        ).map(lambda drawn: [offset for offset in drawn if offset != own])
    )
    macs = draw(
        st.lists(
            MACS, min_size=len(offsets), max_size=len(offsets), unique_by=str.lower
        )
    )
    fixed = tuple(
        FixedIp(
            mac=mac,
            address=network.network_address + offset,
            description=draw(FIXED_DESCRIPTIONS),
        )
        for offset, mac in zip(offsets, macs, strict=True)
    )
    return EdgeVlan(address=address, fixed=fixed)


@functools.cache
def _neighbors(
    names: tuple[str, ...],
) -> st.SearchStrategy[dict[IPv4Address, Neighbor]]:
    filters = st.lists(_one_of(names), max_size=2).map(tuple) if names else st.just(())
    neighbor = st.builds(
        Neighbor, remote_as=AS_NUMBERS, inbound=filters, outbound=filters
    )
    return st.dictionaries(IPV4_ADDRESSES, neighbor, max_size=2)


@st.composite
def bgp(draw: st.DrawFn) -> Bgp:
    names = draw(_subsets(FILTER_NAMES, max_size=2))
    filters = {name: tuple(draw(FILTER_RULES)) for name in names}
    neighbors = draw(_neighbors(tuple(names)))
    return Bgp(
        local_as=draw(AS_NUMBERS),
        neighbors=neighbors,
        filters=filters,
    )


MAYBE_BGP: Final = st.none() | bgp()
EDGE_NAME: Final = _one_of(EDGE_NAMES)


def _apart(own: Mapping[int, EdgeVlan], shared: Sequence[IPv4Network]) -> bool:
    networks = [vlan.address.network for vlan in own.values()]
    pairs = (*itertools.combinations(networks, 2), *itertools.product(networks, shared))
    return not any(one.overlaps(two) for one, two in pairs)


@st.composite
def edges(
    draw: st.DrawFn,
    profile: Profile,
    name: str | None = None,
    *,
    model: str | None = None,
) -> Edge:
    family = model or draw(_one_of(tuple(sorted(profile.models))))
    settings = profile.models[family].interfaces
    interfaces = {
        port: draw(
            edge_interface(
                static=isinstance(mode, Routed) and mode.addressing == "static"
            )
        )
        for port, mode in settings.items()
    }
    shared = [
        v.addressing.address.network
        for v in profile.vlans.values()
        if isinstance(v.addressing, Shared)
    ]
    per_edge = {
        n: edge_vlan(v.addressing.prefix_length, served=isinstance(v.dhcp, DhcpServer))
        for n, v in profile.vlans.items()
        if isinstance(v.addressing, PerEdge)
    }
    return Edge(
        kind="Edge",
        name=name or draw(EDGE_NAME),
        profile=profile.name,
        model=family,
        licence=draw(LICENCES),
        vlans=draw(
            st.fixed_dictionaries(per_edge).filter(lambda own: _apart(own, shared))
        ),
        interfaces=interfaces,
        segments={GLOBAL_SEGMENT: EdgeSegment(bgp=draw(MAYBE_BGP))}
        if draw(BOOLEANS)
        else {},
    )


def _group_names(profile: Profile) -> list[str]:
    named = [
        name
        for s in profile.segments.values()
        for r in (*s.firewall, *s.business_policy)
        for end in r.match.sides.values()
        if isinstance(end, GroupRef) and (name := end.address_group) is not None
    ]
    return sorted(set(named))


@st.composite
def documents(draw: st.DrawFn, profile_name: str | None = None) -> Drawn:
    edge_names = draw(_subsets(EDGE_NAMES, min_size=1))
    groups = draw(_subsets(GROUP_NAMES, max_size=3))
    service_names = draw(_subsets(SERVICE_GROUP_NAMES, max_size=2))
    profile = draw(
        profiles(
            name=profile_name,
            hubs=edge_names,
            groups=groups,
            service_groups=service_names,
        )
    )
    drawn = tuple(draw(edges(profile, name=n)) for n in edge_names)
    return Drawn(
        profile=profile,
        edges=drawn,
        address_groups=tuple(
            draw(address_groups(name=n)) for n in _group_names(profile)
        ),
        service_groups=tuple(draw(service_groups(name=n)) for n in service_names),
    )


@st.composite
def _pool(draw: st.DrawFn, network: IPv4Network) -> Pool:
    hosts = network.num_addresses - 2
    start = draw(st.integers(1, hosts))
    pool = Pool(
        start=start,
        size=draw(st.integers(1, hosts - start + 1)),
        reserved=draw(st.sampled_from((0, 10))),
    )
    assume(pool != default_pool(network.prefixlen))
    return pool


@st.composite
def pooled_edge_vlan(draw: st.DrawFn, *, served: bool) -> EdgeVlan:
    found = draw(edge_vlan(draw(VLAN_LENGTHS), served=served))
    pool = draw(st.none() | _pool(found.address.network))
    return found.model_copy(update={"pool": pool})


@st.composite
def vlan_override(draw: st.DrawFn, segments: Sequence[str]) -> VlanOverride:
    dhcp = draw(DHCP)
    drawn = draw(pooled_edge_vlan(served=isinstance(dhcp, DhcpServer)))
    return VlanOverride(
        segment=draw(st.sampled_from(segments)),
        dhcp=dhcp,
        ping_response=draw(BOOLEANS),
        dns_proxy=draw(BOOLEANS),
        advertise=draw(BOOLEANS),
        address=drawn.address,
        pool=drawn.pool,
        fixed=drawn.fixed,
    )


@st.composite
def local_vlans(
    draw: st.DrawFn,
    segments: Sequence[str],
    *,
    taken: Mapping[int, Vlan],
) -> dict[int, LocalVlan]:
    ids = draw(
        st.lists(VLAN_IDS.filter(lambda i: i not in taken), max_size=2, unique=True)
    )
    names = draw(_vlan_names(ids, taken))
    return {
        vlan_id: LocalVlan.model_validate(
            {**dict(draw(vlan_override(segments))), "name": name}
        )
        for name, vlan_id in zip(names, ids, strict=True)
    }
