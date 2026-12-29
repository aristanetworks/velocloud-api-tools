"""Refusing a profile port's overlay change that would strand an edge's WAN link.

reached edge = an edge of the port's device family on the profile after the run: on
    it in the VCO and neither moved off nor deleted by the run, or moved onto it or
    created on it by the run.
"""

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from itertools import groupby
from typing import Final, Literal, NamedTuple

from pyvelo.client.enums.edge import EdgeState, GetEnterpriseEdgeListWith
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import Configuration, EnterpriseConfiguration
from pyvelo.client.schemas.enterprise import (
    GetEnterpriseEdgeList,
    GetEnterpriseEdgeListItem,
)
from pyvelo.core.filters import F, Filter
from pyvelo.core.json import Json, is_dict
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.edge_interfaces_get import override_ports
from pyvelo.manage.bindings.wan_links_get import (
    LinkDiscovery,
    link_ports,
    wan_link_rows,
)
from pyvelo.manage.checks.after_run import AfterRun, ports_overridden
from pyvelo.manage.checks.edge_reader import EdgeReader
from pyvelo.manage.checks.proposed_run import ProposedRun
from pyvelo.manage.compare import Action, ResourceComparison
from pyvelo.manage.flatten import render_path
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.common import Family
from pyvelo.manage.model.edge import Edge
from pyvelo.manage.model.profile import Routed
from pyvelo.manage.observe import ObserveError, checked_read
from pyvelo.manage.plan import removed_edges
from pyvelo.manage.problems import Problem
from pyvelo.manage.snapshot import EdgeWire, Snapshot, vco_id, vco_name
from pyvelo.wire.families import family_of
from pyvelo.wire.routed_rows import WanOverlay


class _Direction(NamedTuple):
    """What an overlay change from *before* strands on an edge, and how to clear it."""

    before: WanOverlay
    stranded: LinkDiscovery
    remedy: str
    """How else than an override an edge stops blocking the change, on the port."""


_DIRECTIONS: Final[Mapping[WanOverlay, _Direction]] = {
    "user_defined": _Direction(
        "auto_detected", "AUTO_DISCOVERED", "give it a user-defined WAN link"
    ),
    "auto_detected": _Direction(
        "user_defined", "USER_DEFINED", "remove its user-defined WAN link"
    ),
}
_LINK_WORDS: Final[Mapping[LinkDiscovery, str]] = {
    "AUTO_DISCOVERED": "an auto-detected",
    "USER_DEFINED": "a user-defined",
}
_CONNECTED: Final = frozenset({EdgeState.CONNECTED, EdgeState.DEGRADED})
_SHOWN: Final = 3
_WITH: Final = (
    GetEnterpriseEdgeListWith.CONFIGURATION,
    GetEnterpriseEdgeListWith.RECENT_LINKS,
)


class _Change(NamedTuple):
    """A profile port whose overlay the run turns to *overlay*."""

    profile: str
    vco_name: str
    """The profile's name in the VCO, before a rename the run makes."""
    profile_id: int
    family: Family
    port: str
    overlay: WanOverlay


class _Written(NamedTuple):
    """What the run leaves on a managed edge; empty for any other edge."""

    overridden: frozenset[str] = frozenset()
    """The ports that the edge overrides after the run."""
    given_back: frozenset[str] = frozenset()
    """The ports whose override the run removes."""
    links: frozenset[str] | None = None
    """The ports of its user-defined links; None when the run leaves them as stored."""


def _written(after: AfterRun, name: str) -> _Written:
    key = ResourceKey("Edge", name)
    leaves = after.settings(key).leaves
    overridden = ports_overridden(leaves)
    links: set[str] = set()
    for path in leaves:
        match path:
            case ("wan_links", _, "interfaces", port):
                links.add(port)
            case _:
                pass
    return _Written(
        overridden,
        after.changed_port_overrides(key) - overridden,
        frozenset(links) if after.writes(key, ("wan_links",)) else None,
    )


@dataclass(frozen=True)
class _Reached:
    """A reached edge: what the edge list shows of it, and what the run writes to it."""

    name: str
    family: Family
    state: EdgeState | None
    recent_ports: frozenset[str] | None
    """The ports of the edge's recent links; None when the edge list gave none."""
    record: Mapping[str, Json] | None
    """The record to read the edge's configuration by; None when it is not made."""
    written: _Written

    def needs_config(self, change: _Change) -> bool:
        """Whether the edge list and the run's changes leave this change undecided."""
        if self.family != change.family or self.state is EdgeState.NEVER_ACTIVATED:
            return False
        if change.port in self.written.overridden:
            return False
        if (
            change.overlay == "user_defined"
            and self.written.links is not None
            and change.port in self.written.links
        ):
            return False
        return (
            self.state not in _CONNECTED
            or self.recent_ports is None
            or change.port in self.recent_ports
        )


def _overlay_changes(
    comparison: ResourceComparison,
    documents: Documents,
    snapshot: Snapshot,
    after: AfterRun,
) -> Iterator[_Change]:
    name = comparison.key.name
    profile, wire = documents.profiles.get(name), snapshot.profiles.get(name)
    if profile is None or wire is None or comparison.action is not Action.UPDATE:
        return
    for change in after.changes(comparison.key):
        match change.path:
            case ("models", family, "interfaces", port):
                pass
            case _:
                continue
        settings = profile.models.get(family)
        mode = settings.interfaces.get(port) if settings is not None else None
        old = change.observed
        if (
            isinstance(mode, Routed)
            and mode.role == "wan"
            and is_dict(old)
            and old.get("role") == "wan"
            and old.get("overlay") == _DIRECTIONS[mode.overlay].before
        ):
            yield _Change(
                name,
                vco_name(wire.record),
                vco_id(wire.record),
                family,
                port,
                mode.overlay,
            )


def _changes(run: ProposedRun) -> list[_Change]:
    return [
        change
        for comparison in run.plan.resources
        if comparison.key.kind == "Profile"
        for change in _overlay_changes(
            comparison, run.documents, run.snapshot, run.after
        )
    ]


def _profile_id(row: GetEnterpriseEdgeListItem) -> int | None:
    on = row.configuration
    held = on.enterprise if isinstance(on, Configuration) else None
    found = held.id_ if isinstance(held, EnterpriseConfiguration) else None
    return found if isinstance(found, int) else None


def _reached(
    row: GetEnterpriseEdgeListItem, name: str, file: Edge | None, after: AfterRun
) -> _Reached:
    edge_id, model = row.id_, row.model_number
    if not isinstance(edge_id, int) or not isinstance(model, str):
        raise ObserveError(
            f"cannot read edge {name!r}: the edge list gives no id or model number"
        )
    links = row.recent_links
    return _Reached(
        name=name,
        family=file.model if file is not None else family_of(model),
        # The client keeps enum fields as their plain string values.
        state=EdgeState(row.edge_state) if isinstance(row.edge_state, str) else None,
        recent_ports=frozenset(
            link.interface for link in links if isinstance(link.interface, str)
        )
        if isinstance(links, list)
        else None,
        record={"id": edge_id, "name": name, "modelNumber": model},
        written=_Written() if file is None else _written(after, name),
    )


@dataclass
class _Reads:
    """The guard's reads of one VCO."""

    client: VcoClientProtocol
    snapshot: Snapshot
    enterprise_id: int
    removed: frozenset[str]
    """The edges the run deletes."""
    after: AfterRun
    edges: EdgeReader

    async def listed(self, what: str, where: Filter) -> list[GetEnterpriseEdgeListItem]:
        """The edge list's rows *where* holds, with configuration and recent links."""
        request = GetEnterpriseEdgeList(
            enterprise_id=self.enterprise_id, with_=list(_WITH)
        )
        return await checked_read(
            what,
            self.client.enterprise.get_enterprise_edge_list.where(where).send(request),
        )

    async def wire_of(self, edge: _Reached) -> EdgeWire | None:
        """The edge's VCO configuration; None if the edge is not made."""
        return None if edge.record is None else await self.edges.wire(edge.record)

    async def reached(
        self, documents: Documents, change: _Change, families: frozenset[Family]
    ) -> list[_Reached]:
        """The profile's reached edges of *families*: its own, then those moving on."""
        profile = change.profile
        listed = await self.listed(
            f"the edges of profile {profile!r}", F.profile == change.vco_name
        )
        filed = {
            vco_id(wire.record): name for name, wire in self.snapshot.edges.items()
        }
        reached: list[_Reached] = []
        for row in listed:
            name = filed.get(row.id_) if isinstance(row.id_, int) else None
            file = documents.edges.get(name) if name is not None else None
            on = _profile_id(row)
            if (
                (on is None or on == change.profile_id)
                and (name is None or not self.after.moves(name))
                and name not in self.removed
            ):
                reached.append(_reached(row, name or str(row.name), file, self.after))
        on_profile = {edge.name for edge in reached}
        moving_on = {
            name: file
            for name, file in documents.edges.items()
            if file.profile == profile
            and (self.after.moves(name) or name not in self.snapshot.edges)
            and name not in on_profile
            and file.model in families
        }
        reached += await self._moving_on(moving_on)
        return [edge for edge in reached if edge.family in families]

    async def _moving_on(self, files: Mapping[str, Edge]) -> list[_Reached]:
        made = {
            name: wire
            for name in files
            if (wire := self.snapshot.edges.get(name)) is not None
        }
        by_id = {vco_id(wire.record): name for name, wire in made.items()}
        named = [vco_name(wire.record) for wire in made.values()]
        rows = (
            await self.listed(
                "the edges moving onto the profile", F.edge_name.in_([*named])
            )
            if named
            else []
        )
        found = {
            name: _reached(row, name, files[name], self.after)
            for row in rows
            if isinstance(row.id_, int) and (name := by_id.get(row.id_)) is not None
        }
        return [
            found.get(name) or _unlisted(name, file, made.get(name), self.after)
            for name, file in files.items()
        ]


def _unlisted(
    name: str, file: Edge, wire: EdgeWire | None, after: AfterRun
) -> _Reached:
    """An edge moving on that the edge list does not show; never activated if unmade."""
    if wire is None:
        return _Reached(
            name, file.model, EdgeState.NEVER_ACTIVATED, None, None, _Written()
        )
    return _Reached(name, file.model, None, None, wire.record, _written(after, name))


class _Evidence(NamedTuple):
    """Ports exempt from the change and links currently stored on the edge."""

    exempt: frozenset[str]
    user: frozenset[str]
    auto: frozenset[str]


def _evidence(edge: _Reached, wire: EdgeWire | None) -> _Evidence:
    rows = wan_link_rows(wire) if wire is not None else []
    overrides = override_ports(wire) if wire is not None else {}
    if isinstance(overrides, Unrepresentable):
        overrides = {}
    return _Evidence(
        frozenset(overrides.keys() - edge.written.given_back),
        link_ports(rows, "USER_DEFINED"),
        link_ports(rows, "AUTO_DISCOVERED"),
    )


type _Risk = LinkDiscovery | Literal["in_use"]


def _risk(edge: _Reached, change: _Change, evidence: _Evidence) -> _Risk | None:
    """Decide a change that needs configuration evidence, without I/O."""
    port = change.port
    if port in evidence.exempt:
        return None
    kept = evidence.user if edge.written.links is None else edge.written.links
    if change.overlay == "user_defined" and port in kept:
        return None
    if edge.state in _CONNECTED and edge.recent_ports is not None:
        return "in_use" if port in edge.recent_ports else None
    stranded = _DIRECTIONS[change.overlay].stranded
    on_port = evidence.user if stranded == "USER_DEFINED" else evidence.auto
    if stranded == "USER_DEFINED":
        # The VCO's links count even when the file drops them in this run.
        on_port |= kept
    return stranded if port in on_port else None


def _reason(edge: _Reached, port: str, risk: _Risk) -> str:
    if risk == "in_use":
        return f"edge {edge.name} is connected and uses a WAN link on {port}"
    state = edge.state.value.lower() if edge.state is not None else "not connected"
    return f"edge {edge.name} is {state} and has {_LINK_WORDS[risk]} WAN link on {port}"


def _problem(documents: Documents, change: _Change, reasons: Sequence[str]) -> Problem:
    port, count = change.port, len(reasons)
    shown = "; ".join(reasons[:_SHOWN])
    more = f"; and {count - _SHOWN} more" if count > _SHOWN else ""
    edges = f"{count} edge{'s' if count != 1 else ''}"
    direction = _DIRECTIONS[change.overlay]
    remedy = f"override {port} on each such edge or {direction.remedy} on {port}"
    return Problem(
        documents.files.get(ResourceKey("Profile", change.profile)),
        render_path(("models", change.family, "interfaces", port, "overlay")),
        f"changing {port}'s overlay from {direction.before} to {change.overlay} is"
        f" refused while it would strand a WAN link of {edges} on the profile:"
        f" {shown}{more}; {remedy} first",
    )


async def stranding_problems(run: ProposedRun) -> list[Problem]:
    """Each profile port overlay change that would strand a reached edge's WAN link.

    Reads nothing unless the run changes a profile port's overlay; then the
    profile's edges with their recent links, and the configuration of each edge
    they do not clear.
    """
    changes = _changes(run)
    if not changes:
        return []
    documents, snapshot = run.documents, run.snapshot
    if snapshot.enterprise_id is None:
        raise ObserveError("cannot read the profile's edges: no enterprise was read")
    reads = _Reads(
        run.client,
        snapshot,
        snapshot.enterprise_id,
        removed_edges(run.plan),
        run.after,
        run.edges,
    )
    problems: list[Problem] = []
    for _, grouped in groupby(changes, key=lambda change: change.profile):
        its = list(grouped)
        families = frozenset(change.family for change in its)
        reached = await reads.reached(documents, its[0], families)
        reasons: dict[_Change, list[str]] = {change: [] for change in its}
        for edge in reached:
            pending = [change for change in its if edge.needs_config(change)]
            if not pending:
                continue
            evidence = _evidence(edge, await reads.wire_of(edge))
            for change in pending:
                if risk := _risk(edge, change, evidence):
                    reasons[change].append(_reason(edge, change.port, risk))
        problems.extend(
            _problem(documents, change, why) for change, why in reasons.items() if why
        )
    return problems
