import uuid
from collections.abc import Callable, Collection
from typing import ClassVar, cast

from pyvelo.core.identity import HubIdentity, NetworkServiceIdentity, SegmentIdentity
from pyvelo.engine.json import Json
from pyvelo.engine.places import Scope
from pyvelo.engine.records import Context

SEGMENT_ID = 0


def _hub(name: str, number: int) -> HubIdentity:
    return HubIdentity(
        name=name,
        kind="edge",
        type_="edgeHub",
        logical_id=uuid.UUID(int=number),
        edge_id=number,
        edge_logical_id=uuid.UUID(int=number),
        cluster_id=None,
        cluster_logical_id=None,
    )


H1 = _hub("h1", 0x101)
H2 = _hub("h2", 0x102)
H3 = _hub("h3", 0x103)
CSS = NetworkServiceIdentity("zs", uuid.UUID(int=0xC1), 21, "cloudSecurityService")
NSD = NetworkServiceIdentity("zs", uuid.UUID(int=0xD1), 22, "dataCenter")
WSS = NetworkServiceIdentity("wss", uuid.UUID(int=0xE1), 23, "wssIntegration")
GLOBAL = SegmentIdentity("Global Segment", SEGMENT_ID, 10, uuid.UUID(int=0xA1))
SERVED = {H1.logical_id: uuid.UUID(int=0x201), H2.logical_id: uuid.UUID(int=0x202)}


class _Table:
    requires_load: ClassVar[bool] = True
    loaded: bool = True


class Names:
    known: tuple[object, ...]
    loaded: bool

    def __init__(self, *known: object, loaded: bool = True) -> None:
        self.known = known
        self.loaded = loaded

    def resolver_for[T](self, _: type[T], /) -> _Table | None:
        table = _Table()
        table.loaded = self.loaded
        return table

    def identities[T](self, identity_type: type[T], /) -> Collection[T]:
        return [i for i in self.known if isinstance(i, identity_type)]

    def lookup[T](self, key: type[T], name: str, /) -> T:
        found = self.identities(key)
        for hits in (
            [i for i in found if getattr(i, "name", None) == name],
            [
                i
                for i in found
                if str(getattr(i, "name", "")).casefold() == name.casefold()
            ],
        ):
            if hits:
                return hits[0]
        raise KeyError(name)

    def lookup_by[T](
        self, identity_type: type[T], accessor: Callable[[T], object], value: object, /
    ) -> T:
        for identity in self.identities(identity_type):
            if accessor(identity) == value:
                return identity
        raise KeyError(value)


NAMES = Names(H1, H2, H3, CSS, NSD, WSS, GLOBAL)
GW = NetworkServiceIdentity("gw", uuid.UUID(int=0xD2), 24, "dataCenter")
VE = NetworkServiceIdentity("ve", uuid.UUID(int=0xD3), 25, "nvsViaEdgeService")
TWINS = (
    NetworkServiceIdentity("twin", uuid.UUID(int=0xD4), 26, "dataCenter"),
    NetworkServiceIdentity("twin", uuid.UUID(int=0xD5), 27, "nvsViaEdgeService"),
)
NSD_NAMES = Names(*NAMES.known, GW, VE, *TWINS)


class Services:
    served: dict[uuid.UUID, uuid.UUID]
    segment: int

    def __init__(
        self, served: dict[uuid.UUID, uuid.UUID], segment: int = SEGMENT_ID
    ) -> None:
        self.served = served
        self.segment = segment

    def hub_service(self, segment_id: int, hub_logical_id: str) -> str | None:
        found = self.served.get(uuid.UUID(hub_logical_id))
        return str(found) if found is not None and segment_id == self.segment else None


SERVICES = Services(SERVED)


def context(scope: Scope, names: Names = NAMES) -> Context:
    return Context(scope, names=names, route_services=SERVICES)


MARKED = {"IPv4": ("dip",), "IPv6": ("dipV6",), "IPv4v6": ("dip", "dipV6")}
V6_KEYS = ("sipV6", "sip_prenat_enabledV6", "dipV6", "dip_prenat_enabledV6")


def in_family(match: dict[str, Json], family: str) -> dict[str, Json]:
    if family != "IPv4":
        return match
    return {key: value for key, value in match.items() if key not in V6_KEYS}


def family_of(nsd: NetworkServiceIdentity) -> str:
    if nsd.type_ != "nvsViaEdgeService":
        return "IPv4v6"
    return nsd.address_family or "IPv4"


def nsd_rule_parts(
    nsd: NetworkServiceIdentity, tag: Json, family: str | None = None
) -> tuple[dict[str, Json], dict[str, Json]]:
    logical_id = str(nsd.logical_id)
    via_edge = nsd.type_ == "nvsViaEdgeService"
    family = family or family_of(nsd)
    routes = (
        "edge2EdgeRouteAction",
        "edge2DataCenterRouteAction",
        "edge2CloudRouteAction",
    )
    policies = ("auto", "direct" if via_edge else "gateway", "gateway")
    action: dict[str, Json] = {"routeType": "edge2DataCenter"}
    for route, policy in zip(routes, policies, strict=True):
        action[route] = {"routePolicy": policy, "routeCfg": {}, "linkOuterDscpTag": tag}
    data_center = cast("dict[str, Json]", action["edge2DataCenterRouteAction"])
    data_center["routeCfg"] = {
        "name": nsd.name,
        "logicalId": logical_id,
        "bypassGateway": via_edge,
    }
    match: dict[str, Json] = {
        "ipVersion": family,
        **dict.fromkeys(MARKED[family], f"dc:{logical_id}"),
        "dsm": "255.255.255.255",
        "d_rule_type": "prefix",
    }
    return match, action


def hub_entry(hub: HubIdentity) -> dict[str, Json]:
    return {
        "type": "edgeHub",
        "logicalId": str(SERVED[hub.logical_id]),
        "edgeLogicalId": str(hub.logical_id),
        "edgeId": hub.edge_id,
        "name": hub.name,
    }


def route_config(value: Json) -> dict[str, Json]:
    ((_, inner),) = cast("dict[str, dict[str, Json]]", value).items()
    ((target, argument),) = inner.items()
    base: dict[str, Json] = {"bypassGateway": False}
    if target == "hubs":
        listed = cast("list[str]", argument)
        hubs = {h.name: h for h in (H1, H2, H3)}
        return {
            **base,
            "type": "edge",
            "backhaulEdgesAutoSelection": False,
            "backhaulEdges": [hub_entry(hubs[name]) for name in listed],
        }
    service = CSS if target == "cloud_security_service" else WSS
    kind = "cloudSecurityService" if service is CSS else "wssIntegration"
    return {
        **base,
        "type": kind,
        "logicalId": str(service.logical_id),
        "name": service.name,
    }
