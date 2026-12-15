from dataclasses import replace
from datetime import timedelta
from ipaddress import IPv4Address
from typing import Final

from pyvelo.config.defaults import with_defaults
from pyvelo.config.load import Documents, load_documents
from pyvelo.config.model import Edge, Profile, ResourceKey
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.model.edge import Neighbor
from pyvelo.config.model.profile import DhcpServer
from pyvelo.config.validate import check
from schedule_helpers import HUB_AND_SPOKES, observed

DOCS: Final = check(load_documents(HUB_AND_SPOKES))
DEFAULTED: Final = with_defaults(DOCS, {})
SEEN: Final = observed(DOCS)
GROUP: Final = ResourceKey("AddressGroup", "ut1-dc-servers")
HUB: Final = ResourceKey("Profile", "ut1-hub")
SPOKE: Final = ResourceKey("Profile", "ut1-spoke")
HUB_1: Final = ResourceKey("Edge", "ut1-hub-1")
SPOKE_1: Final = ResourceKey("Edge", "ut1-spoke-1")
SPOKE_2: Final = ResourceKey("Edge", "ut1-spoke-2")
SPOKE_PROFILE_SETTINGS: Final = [
    "write Profile ut1-spoke firewall (creation settings)",
    "enable hub ut1-hub-1 on Profile ut1-spoke (Global Segment)",
    "enable backhaul ut1-hub-1 on Profile ut1-spoke (Global Segment)",
    "write Profile ut1-spoke deviceSettings",
    "write Profile ut1-spoke QOS",
    "write Profile ut1-spoke firewall",
]


def with_edge(docs: Documents, edge: Edge) -> Documents:
    return replace(docs, edges={**docs.edges, edge.name: edge})


def with_profile(docs: Documents, profile: Profile) -> Documents:
    return replace(docs, profiles={**docs.profiles, profile.name: profile})


def with_guest_lease(profile: Profile, hours: int) -> Profile:
    guest = profile.vlans["guest"]
    dhcp = DhcpServer(lease=timedelta(hours=hours))
    vlans = {**profile.vlans, "guest": guest.model_copy(update={"dhcp": dhcp})}
    return profile.model_copy(update={"vlans": vlans})


def without(docs: Documents, *keys: ResourceKey) -> Documents:
    return replace(
        docs,
        profiles={
            n: p
            for n, p in docs.profiles.items()
            if ResourceKey("Profile", n) not in keys
        },
        edges={
            n: e for n, e in docs.edges.items() if ResourceKey("Edge", n) not in keys
        },
    )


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
