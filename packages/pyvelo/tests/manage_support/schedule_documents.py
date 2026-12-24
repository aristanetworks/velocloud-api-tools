from collections.abc import Mapping
from dataclasses import replace
from datetime import timedelta
from ipaddress import IPv4Address
from typing import Final

from pyvelo.core.json import Json
from pyvelo.manage.defaults import with_defaults
from pyvelo.manage.load import Documents
from pyvelo.manage.model import Edge, Profile, ResourceKey, ServiceGroup
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.edge import Neighbor
from pyvelo.manage.model.profile import BusinessPolicyRule, FirewallRule
from pyvelo.manage.model.target import LIST_FIELDS, ListName, NamedObjects
from pyvelo.manage.model.vlan import DhcpServer
from rule_match_cases import WEB_SERVICES
from schedule_helpers import GROUP, HUB_1, HUB_AND_SPOKES, SPOKE, load, observed

DOCS: Final = load(HUB_AND_SPOKES)
DEFAULTED: Final = with_defaults(DOCS, {})
SEEN: Final = observed(DOCS)
GROUP_ONLY: Final = replace(DOCS, profiles={}, edges={})
WEB_GROUP_KEY: Final = ResourceKey("ServiceGroup", WEB_SERVICES.name)
GROUP_OF_EACH_KIND: Final = replace(
    GROUP_ONLY, service_groups={WEB_SERVICES.name: WEB_SERVICES}
)
MEMBERS_ADDED: Final[Mapping[ResourceKey, dict[str, Json]]] = {
    GROUP: {"ip": "10.9.0.0", "rule_type": "prefix", "mask": "255.255.0.0"},
    WEB_GROUP_KEY: {"proto": 6, "port_low": 8443, "port_high": 8443},
}
SPOKE_PROFILE_SETTINGS: Final = [
    "write Profile ut1-spoke firewall (creation settings)",
    "enable hub ut1-hub-1 on Profile ut1-spoke (Global Segment)",
    "enable backhaul ut1-hub-1 on Profile ut1-spoke (Global Segment)",
    "write Profile ut1-spoke device settings",
    "write Profile ut1-spoke business policy",
    "write Profile ut1-spoke firewall",
]


def _listing(
    docs: Documents, name: ListName, keys: tuple[ResourceKey, ...]
) -> Documents:
    listed = NamedObjects.model_validate(
        {
            field.name: [k.name for k in keys if k.kind == kind]
            for kind, field in LIST_FIELDS.items()
        }
    )
    target = docs.target.model_copy(update={name: listed})
    return replace(docs.without(keys), target=target)


def retiring(docs: Documents, *keys: ResourceKey) -> Documents:
    return _listing(docs, "retire", keys)


def leaving(docs: Documents, *keys: ResourceKey) -> Documents:
    return _listing(docs, "stop_managing", keys)


def with_edge(docs: Documents, edge: Edge) -> Documents:
    return replace(docs, edges={**docs.edges, edge.name: edge})


def with_profile(docs: Documents, profile: Profile) -> Documents:
    return replace(docs, profiles={**docs.profiles, profile.name: profile})


def with_spoke_rules(
    *groups: ServiceGroup,
    firewall: tuple[FirewallRule, ...] | None = None,
    business_policy: tuple[BusinessPolicyRule, ...] | None = None,
) -> Documents:
    spoke = DOCS.profiles[SPOKE.name]
    stated = {"firewall": firewall, "business_policy": business_policy}
    segment = spoke.segments[GLOBAL_SEGMENT].model_copy(
        update={field: rules for field, rules in stated.items() if rules is not None}
    )
    profile = spoke.model_copy(update={"segments": {GLOBAL_SEGMENT: segment}})
    return replace(
        with_profile(DOCS, profile),
        service_groups={group.name: group for group in groups},
    )


def with_guest_lease(profile: Profile, hours: int) -> Profile:
    guest = profile.vlans["guest"]
    dhcp = DhcpServer(mode="server", lease=timedelta(hours=hours))
    vlans = {**profile.vlans, "guest": guest.model_copy(update={"dhcp": dhcp})}
    return profile.model_copy(update={"vlans": vlans})


def without_guest_profile(profile: Profile, name: str | None = None) -> Profile:
    settings = profile.models["edge6X0"]
    trunk = settings.interfaces["GE2"].model_copy(update={"vlans": ("corp", "voice")})
    interfaces = {**settings.interfaces, "GE2": trunk}
    return profile.model_copy(
        update={
            "name": name or profile.name,
            "vlans": {k: v for k, v in profile.vlans.items() if k != "guest"},
            "models": {
                "edge6X0": settings.model_copy(update={"interfaces": interfaces})
            },
        }
    )


def without_guest_edge(edge: Edge, profile: str | None = None) -> Edge:
    return edge.model_copy(
        update={
            "profile": profile or edge.profile,
            "vlans": {k: v for k, v in edge.vlans.items() if k != "guest"},
        }
    )


def without_guest(docs: Documents) -> Documents:
    return replace(
        docs,
        profiles={
            **docs.profiles,
            SPOKE.name: without_guest_profile(docs.profiles[SPOKE.name]),
        },
        edges={
            name: without_guest_edge(e) if e.profile == SPOKE.name else e
            for name, e in docs.edges.items()
        },
    )


def with_local_as(docs: Documents, number: int) -> Documents:
    edge = docs.edges[HUB_1.name]
    segment = edge.segments[GLOBAL_SEGMENT]
    assert segment.bgp is not None
    bgp = segment.bgp.model_copy(update={"local_as": number})
    segment = segment.model_copy(update={"bgp": bgp})
    segments = {**edge.segments, GLOBAL_SEGMENT: segment}
    return with_edge(docs, edge.model_copy(update={"segments": segments}))


def with_new_neighbor(edge: Edge) -> Edge:
    segment = edge.segments[GLOBAL_SEGMENT]
    assert segment.bgp is not None
    neighbors = {
        **segment.bgp.neighbors,
        IPv4Address("192.0.2.5"): Neighbor(remote_as=65200),
    }
    bgp = segment.bgp.model_copy(update={"neighbors": neighbors})
    segment = segment.model_copy(update={"bgp": bgp})
    return edge.model_copy(update={"segments": {GLOBAL_SEGMENT: segment}})


def unlisted(profile: Profile) -> Profile:
    vpn = profile.segments[GLOBAL_SEGMENT].vpn
    assert vpn is not None
    vpn = vpn.model_copy(update={"hubs": (), "backhaul": ()})
    segment = profile.segments[GLOBAL_SEGMENT].model_copy(update={"vpn": vpn})
    return profile.model_copy(update={"segments": {GLOBAL_SEGMENT: segment}})
