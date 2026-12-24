"""What a put needs beyond the wire: IDs by name, and the run's stamps."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Self

from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.model.common import repeated
from pyvelo.manage.snapshot import Snapshot, vco_id, vco_name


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


def named_or_refused[V](kind: str, found: Mapping[str, V], name: str) -> V:
    """The *kind* in *found* named *name*, or a refusal naming it."""
    if name not in found:
        raise PutError(f"no {kind} named {name!r}")
    return found[name]


@dataclass(frozen=True)
class CommentStamp:
    """The date and author a run gives each comment it adds."""

    date: str
    """The run's time, UTC ISO 8601 with milliseconds and Z."""
    author: str
    """The API token owner's username."""

    @classmethod
    def at(cls, time: datetime, author: str) -> Self:
        """The stamp of a run started at *time* by *author*."""
        text = time.astimezone(UTC).isoformat(timespec="milliseconds")
        return cls(text.removesuffix("+00:00") + "Z", author)

    def entry(self, message: str) -> dict[str, Json]:
        """The stored comment for *message*."""
        return {"message": message, "date": self.date, "author": self.author}


@dataclass(frozen=True)
class Desired:
    """IDs by name for the objects user values name, and the run's stamps."""

    edges: Mapping[str, EdgeIds]
    address_groups: Mapping[str, dict[str, Json]]
    service_groups: Mapping[str, dict[str, Json]]
    applications: Mapping[str, int]
    categories: Mapping[str, int]
    application_categories: Mapping[int, int]
    cloud_security_services: Mapping[str, dict[str, Json]]
    names: Names
    version: str
    comment_stamp: CommentStamp | None = None
    """What each added comment carries; None when the run adds none."""
    released: frozenset[FieldPath] = frozenset()
    """Held paths the write states whole anyway: a held unit being rolled back."""

    @classmethod
    def of(
        cls,
        snapshot: Snapshot,
        version: str,
        *,
        comment_stamp: CommentStamp | None,
    ) -> Self:
        """The IDs *snapshot* holds, stamped with *version* and *comment_stamp*."""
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
            comment_stamp=comment_stamp,
        )

    def edge(self, name: str) -> EdgeIds:
        """The IDs of edge *name*."""
        return named_or_refused("edge", self.edges, name)

    def edge_logical_id(self, name: str) -> str:
        """The logical ID of edge *name*, which the run may not have read."""
        if name in self.edges:
            return self.edges[name].logical_id
        found = [number for number, known in self.names.edges.items() if known == name]
        if len(found) != 1:
            many = f"{name!r} names more than one edge"
            raise PutError(many if found else f"no edge named {name!r}")
        return found[0]

    def application(self, name: str) -> int:
        """The ID of application *name*."""
        if name in self.names.applications.values() and name not in self.applications:
            raise PutError(f"{name!r} names more than one application")
        return named_or_refused("application", self.applications, name)

    def category(self, name: str) -> int:
        """The ID of application category *name*."""
        if name in self.names.categories.values() and name not in self.categories:
            raise PutError(f"{name!r} names more than one application category")
        return named_or_refused("application category", self.categories, name)

    def cloud_security_service(self, name: str) -> dict[str, Json]:
        """The object row of cloud security service *name*."""
        return named_or_refused(
            "cloud security service", self.cloud_security_services, name
        )
