"""What a put needs beyond the wire: IDs by name, and the write's version stamp."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Self

from pyvelo.config.bindings.base import Names
from pyvelo.config.model.common import repeated
from pyvelo.config.snapshot import Snapshot, vco_id, vco_name
from pyvelo.core.json import Json


class PutError(Exception):
    """A value put cannot write: what the wire or context lacks, by name."""


@dataclass(frozen=True)
class EdgeIds:
    """An edge's VCO ID and logical ID."""

    id: int
    logical_id: str


def _unique(by_id: Mapping[int, str]) -> dict[str, int]:
    shared = set(repeated(by_id.values()))
    return {name: id_ for id_, name in by_id.items() if name not in shared}


def _named[V](kind: str, found: Mapping[str, V], name: str) -> V:
    if name not in found:
        raise PutError(f"no {kind} named {name!r}")
    return found[name]


def group_at(
    groups: Mapping[str, dict[str, Json]], logical_id: str
) -> dict[str, Json] | None:
    """The object row in *groups* whose logicalId is *logical_id*, if any."""
    return next(
        (row for row in groups.values() if row.get("logicalId") == logical_id), None
    )


@dataclass(frozen=True)
class Desired:
    """IDs by name for the objects user values name, and the write's version stamp."""

    edges: Mapping[str, EdgeIds]
    address_groups: Mapping[str, dict[str, Json]]
    service_groups: Mapping[str, dict[str, Json]]
    applications: Mapping[str, int]
    categories: Mapping[str, int]
    application_categories: Mapping[int, int]
    cloud_security_services: Mapping[str, dict[str, Json]]
    names: Names
    version: str

    @classmethod
    def of(cls, snapshot: Snapshot, version: str) -> Self:
        """The IDs *snapshot* holds, stamped with *version*."""
        return cls(
            edges={
                name: EdgeIds(vco_id(edge.record), str(edge.record["logicalId"]))
                for name, edge in snapshot.edges.items()
            },
            address_groups=snapshot.address_groups,
            service_groups=snapshot.service_groups,
            applications=_unique(snapshot.applications),
            categories=_unique(snapshot.categories),
            application_categories=snapshot.application_categories,
            cloud_security_services={
                vco_name(row): row
                for row in snapshot.services
                if row.get("type") == "cloudSecurityService"
            },
            names=Names.of(snapshot),
            version=version,
        )

    def edge(self, name: str) -> EdgeIds:
        """The IDs of edge *name*."""
        return _named("edge", self.edges, name)

    def address_group(self, name: str) -> dict[str, Json]:
        """The object row of address group *name*."""
        return _named("address group", self.address_groups, name)

    def service_group(self, name: str) -> dict[str, Json]:
        """The object row of service group *name*."""
        return _named("service group", self.service_groups, name)

    def application(self, name: str) -> int:
        """The ID of application *name*."""
        if name in self.names.applications.values() and name not in self.applications:
            raise PutError(f"{name!r} names more than one application")
        return _named("application", self.applications, name)

    def category(self, name: str) -> int:
        """The ID of application category *name*."""
        if name in self.names.categories.values() and name not in self.categories:
            raise PutError(f"{name!r} names more than one application category")
        return _named("application category", self.categories, name)

    def cloud_security_service(self, name: str) -> dict[str, Json]:
        """The object row of cloud security service *name*."""
        return _named("cloud security service", self.cloud_security_services, name)
