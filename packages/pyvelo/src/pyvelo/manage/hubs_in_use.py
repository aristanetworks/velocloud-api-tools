"""The stored business policy rules that still use a hub which a run takes away.

The VCO accepts the change and leaves the rules naming the hub, so a run is refused.
"""

from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Final, Literal, NamedTuple, override

from pydantic import MISSING

from pyvelo.client.enums.enterprise import (
    EnterpriseServicesParamsWith,
    EnterpriseServiceType,
)
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.enterprise import GetEnterpriseServices
from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.calls.ids import enterprise_of
from pyvelo.manage.bindings.helpers import as_object, segment_refs
from pyvelo.manage.bindings.hub_use import hub_uses
from pyvelo.manage.bindings.vpn_get import HUB_REF
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.observe import ObserveError, checked_read, read_edge
from pyvelo.manage.own_rules import edges_on, is_on, known_policy
from pyvelo.manage.snapshot import EdgeWire, Snapshot, vco_id, vco_name

_USAGE: Final = "which edges use the VPN hubs"


class LostHub(NamedTuple):
    """A hub that a segment's VPN no longer lists, or that only loses backhaul."""

    segment: str
    hub: str
    listing: Literal["hubs", "backhaul"]


class HubInUse(NamedTuple):
    """A hub that a run takes away while a stored rule still uses it."""

    profile: ResourceKey
    lost: LostHub
    why: str

    @override
    def __str__(self) -> str:
        """Why the hub stays, naming the rule."""
        return self.why


@dataclass(frozen=True)
class HubsInUse:
    """The edges read on each profile that drops a hub, and the hubs still in use."""

    edges: Mapping[ResourceKey, tuple[EdgeWire, ...]]
    in_use: tuple[HubInUse, ...]


type LostHubs = Mapping[ResourceKey, Collection[LostHub]]


def _by_the_profile(
    snapshot: Snapshot, profile: ResourceKey, lost: Iterable[LostHub], reason: str
) -> Iterator[HubInUse]:
    """Each use of a *lost* hub by stored rules not written for *reason*."""
    uses = hub_uses(snapshot.profiles[profile.name], snapshot.edge_names)
    for each in lost:
        if isinstance(uses, Unrepresentable):
            why = (
                f"VPN hub {each.hub} may still be used by the business policy, which"
                f" cannot be read: {reason}"
            )
            yield HubInUse(profile, each, why)
            continue
        for use in uses:
            if (use.segment, use.hub) == (each.segment, each.hub):
                why = (
                    f"VPN hub {each.hub} is still used by business policy rule"
                    f' "{use.rule}", which cannot be changed: {reason}'
                )
                yield HubInUse(profile, each, why)


def _by_edges(
    snapshot: Snapshot,
    profile: ResourceKey,
    lost: Iterable[LostHub],
    edges: Iterable[EdgeWire],
) -> Iterator[HubInUse]:
    """Each use of a *lost* hub by an own rule of one of *edges*."""
    hubs = {(each.segment, each.hub): each for each in lost}
    for edge in edges:
        for use in known_policy(edge, hub_uses(edge, snapshot.edge_names)):
            if (each := hubs.get((use.segment, use.hub))) is not None:
                why = (
                    f"VPN hub {each.hub} is still used by edge"
                    f" {vco_name(edge.record)}'s own business policy rule"
                    f' "{use.rule}"; change that rule first'
                )
                yield HubInUse(profile, each, why)


def _services(snapshot: Snapshot, profile: ResourceKey, lost: LostHub) -> set[str]:
    """The logical ID of each hub service of *profile* for *lost*."""
    rows = segment_refs(snapshot.profiles[profile.name], HUB_REF, lost.segment)
    return {
        str(row.get("logicalId"))
        for row in rows
        if snapshot.edge_names.get(str(as_object(row.get("data")).get("logicalId")))
        == lost.hub
    }


async def _edges_by_service(
    client: VcoClientProtocol, snapshot: Snapshot
) -> dict[str, list[dict[str, Json]]]:
    """The record of each edge that uses a hub service, by the service's logical ID.

    The VCO names an edge only when its policy stores a reference to the service.
    """
    services = await checked_read(
        _USAGE,
        client.enterprise.get_enterprise_services.send(
            GetEnterpriseServices(
                enterprise_id=enterprise_of(snapshot),
                type_=EnterpriseServiceType.EDGE_HUB,
                # The VCO leaves the usage out unless configuration is asked for too.
                with_=[
                    EnterpriseServicesParamsWith.CONFIGURATION,
                    EnterpriseServicesParamsWith.EDGE_QOS_USAGE,
                ],
            )
        ),
    )
    found = dict[str, list[dict[str, Json]]]()
    for service in services:
        if service.edge_qos_usage is MISSING or any(
            edge.edge_id is None or edge.name is None for edge in service.edge_qos_usage
        ):
            raise ObserveError(f"cannot read {_USAGE}: the VCO's answer leaves it out")
        found[str(service.logical_id)] = [
            {"id": edge.edge_id, "name": edge.name, "logicalId": str(edge.logical_id)}
            for edge in service.edge_qos_usage
        ]
    return found


async def _edges_using(
    client: VcoClientProtocol,
    snapshot: Snapshot,
    profile: ResourceKey,
    records: Iterable[dict[str, Json]],
) -> tuple[EdgeWire, ...]:
    """The edge of each of *records* on *profile*, once; reads those *snapshot* lacks.

    An edge moved to another profile can still be listed for the hub of the old one.
    """
    read = {vco_id(edge.record): edge for edge in snapshot.edges.values()}
    enterprise_id = enterprise_of(snapshot)
    edges = [
        read.get(number)
        or await read_edge(client, record, enterprise_id, snapshot.profiles)
        for number, record in {vco_id(r): r for r in records}.items()
    ]
    return tuple(edge for edge in edges if is_on(edge, snapshot, profile))


async def hubs_in_use(
    client: VcoClientProtocol,
    snapshot: Snapshot,
    lost: LostHubs,
    unwritten: Mapping[ResourceKey, str],
) -> HubsInUse:
    """The hubs in *lost*, by profile, that a stored rule still uses.

    *unwritten* gives why the run cannot write a profile's business policy. A profile
    that drops a hub has each of its edges read; one that only takes backhaul away,
    those that the VCO names as using the hub.
    """
    edges = {
        key: await edges_on(client, snapshot, key)
        for key, hubs in lost.items()
        if any(each.listing == "hubs" for each in hubs)
    }
    using = (
        await _edges_by_service(client, snapshot) if lost.keys() - edges.keys() else {}
    )
    found = list[HubInUse]()
    for key, hubs in lost.items():
        if (reason := unwritten.get(key)) is not None:
            found += _by_the_profile(snapshot, key, hubs, reason)
        on = edges.get(key)
        if on is None:
            services = {s for each in hubs for s in _services(snapshot, key, each)}
            named = [record for s in sorted(services) for record in using.get(s, ())]
            on = await _edges_using(client, snapshot, key, named)
        found += _by_edges(snapshot, key, hubs, on)
    return HubsInUse(edges, tuple(found))
