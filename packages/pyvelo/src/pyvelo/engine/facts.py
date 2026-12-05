from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Literal

from pyvelo.engine.json import Json

_EMPTY: Mapping[object, object] = MappingProxyType({})


@dataclass(frozen=True, slots=True)
class SegmentFact:
    object_id: int
    name: str
    logical_id: str | None = None


@dataclass(frozen=True, slots=True)
class Answer:
    """A field of the answer of the step that makes ``unit``."""

    unit: str
    field: str


def answer_of(answer: Answer) -> Json:
    return {"_placeholder": ["answer", answer.unit, answer.field]}


@dataclass(frozen=True, slots=True)
class ServiceFact:
    id: int | Answer
    type: str


@dataclass(frozen=True, slots=True)
class EdgeFact:
    id: int
    name: str
    profile: int | None = None
    cluster: str | None = None


@dataclass(frozen=True, slots=True)
class ClusterFact:
    id: int
    name: str


@dataclass(frozen=True, slots=True)
class HubServiceFact:
    """A hub's service in one segment: ``logical_id`` is the service's own."""

    object_id: int
    logical_id: str
    kind: Literal["edge", "cluster"]
    name: str = ""


def _lower[V](found: Mapping[str, V]) -> Mapping[str, V]:
    return MappingProxyType({key.lower(): value for key, value in found.items()})


@dataclass(frozen=True)
class Facts:
    segments: Mapping[int, SegmentFact] = field(default_factory=dict)
    services: Mapping[str, ServiceFact] = field(default_factory=dict)
    edges: Mapping[str, EdgeFact] = field(default_factory=dict)
    clusters: Mapping[str, ClusterFact] = field(default_factory=dict)
    hub_services: Mapping[tuple[int, str], HubServiceFact] = field(default_factory=dict)
    """Keyed by segment object ID and hub: an Edge by its own ID, a cluster by its."""
    hub_services_by_id: Mapping[tuple[int, str], HubServiceFact] = field(
        default_factory=dict
    )
    """Every hub service, keyed by segment object ID and the service's own ID."""
    profile_segments: Mapping[int, frozenset[int]] = field(default_factory=dict)
    """The segment IDs each profile's device settings hold, by profile ID."""
    hub_users: Mapping[tuple[int, str], tuple[int, ...]] = field(default_factory=dict)
    """The edges whose QoS rules use a hub, by segment object ID and hub."""
    edge_profiles: Mapping[int, int] = field(default_factory=dict)
    """The profile of each edge configuration, whose hub roles the edge's data names."""
    inherited: Mapping[tuple[str, int | None], frozenset[str | int]] = field(
        default_factory=dict
    )
    """The set members an edge's profile provides, by set and segment."""
    models: Mapping[int, str] = field(default_factory=dict)
    """The hardware model of each edge configuration, by configuration ID."""
    profile_settings: Mapping[int, Json] = field(default_factory=dict)
    """The profile device settings each loaded edge configuration runs over."""
    _by_object: Mapping[int, int] = field(init=False, repr=False, compare=False)
    _by_logical: Mapping[str, int] = field(init=False, repr=False, compare=False)
    _by_service: Mapping[tuple[int, str], HubServiceFact] = field(
        init=False, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        segments = MappingProxyType(dict(self.segments))
        hubs = MappingProxyType(
            {(seg, hub.lower()): fact for (seg, hub), fact in self.hub_services.items()}
        )
        values = {
            "segments": segments,
            "services": _lower(self.services),
            "edges": _lower(self.edges),
            "clusters": _lower(self.clusters),
            "hub_services": hubs,
            "hub_users": MappingProxyType(
                {
                    (seg, hub.lower()): users
                    for (seg, hub), users in self.hub_users.items()
                }
            ),
            "_by_object": MappingProxyType(
                {fact.object_id: sid for sid, fact in segments.items()}
            ),
            "_by_logical": MappingProxyType(
                {
                    fact.logical_id.lower(): sid
                    for sid, fact in segments.items()
                    if fact.logical_id
                }
            ),
            "_by_service": MappingProxyType(
                {
                    **{
                        (seg, fact.logical_id.lower()): fact
                        for (seg, _), fact in hubs.items()
                    },
                    **{
                        (seg, service.lower()): fact
                        for (seg, service), fact in self.hub_services_by_id.items()
                    },
                }
            ),
        }
        for name, value in values.items():
            object.__setattr__(self, name, value)

    def roles_of(self, configuration_id: int) -> int:
        return self.edge_profiles.get(configuration_id, configuration_id)

    def segment_of_object(self, object_id: object) -> int | None:
        return self._by_object.get(object_id) if isinstance(object_id, int) else None

    def segment_of_logical(self, logical_id: object) -> int | None:
        if not isinstance(logical_id, str):
            return None
        return self._by_logical.get(logical_id.lower())

    def hub_service(self, segment_id: int, hub_logical_id: str) -> str | None:
        segment = self.segments.get(segment_id)
        if segment is None:
            return None
        found = self.hub_services.get((segment.object_id, hub_logical_id.lower()))
        return None if found is None else found.logical_id

    def hub_service_named(
        self, segment_object_id: int, service_logical_id: str
    ) -> HubServiceFact | None:
        return self._by_service.get((segment_object_id, service_logical_id.lower()))


NO_FACTS = Facts()
