"""Refusing a profile port's overlay change that would strand an edge's WAN link.

reached edge = an edge of the port's device family on the profile after the run: on
    it in the VCO and not moved off by its file, or moved onto it by its file.
"""

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from itertools import groupby
from typing import Final, NamedTuple

from pyvelo.client.enums.edge import EdgeState, GetEnterpriseEdgeListWith
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import Configuration, EnterpriseConfiguration
from pyvelo.client.schemas.edge import GetEdgeConfigurationStack
from pyvelo.client.schemas.enterprise import (
    GetEnterpriseEdgeList,
    GetEnterpriseEdgeListItem,
)
from pyvelo.config.bindings.base import Names, Unrepresentable
from pyvelo.config.bindings.edge_overrides_get import override_ports
from pyvelo.config.bindings.helpers import rows_at
from pyvelo.config.bindings.interfaces_get import INTERFACES
from pyvelo.config.bindings.wan_links_get import LinkDiscovery, link_ports
from pyvelo.config.flatten import render_path
from pyvelo.config.load import Documents
from pyvelo.config.model import ResourceKey
from pyvelo.config.model.edge import Edge
from pyvelo.config.model.profile import Routed
from pyvelo.config.observe import ObserveError, checked_read
from pyvelo.config.problems import Problem
from pyvelo.config.snapshot import (
    EdgeWire,
    Snapshot,
    edge_from_stack,
    vco_id,
    vco_name,
)
from pyvelo.core.filters import F, Filter
from pyvelo.wire.families import family_of
from pyvelo.wire.routed_rows import WanOverlay


class _Direction(NamedTuple):
    """What an overlay change from *before* strands on an edge not connected."""

    before: WanOverlay
    stranded: LinkDiscovery


_DIRECTIONS: Final[Mapping[WanOverlay, _Direction]] = {
    "user_defined": _Direction("auto_detected", "AUTO_DISCOVERED"),
    "auto_detected": _Direction("user_defined", "USER_DEFINED"),
}
_LINK_WORDS: Final[Mapping[LinkDiscovery, str]] = {
    "AUTO_DISCOVERED": "an auto-detected",
    "USER_DEFINED": "a user-defined",
}
_CONNECTED: Final = frozenset({EdgeState.CONNECTED, EdgeState.DEGRADED})
_SHOWN: Final = 3
_WITH: Final = [
    GetEnterpriseEdgeListWith.CONFIGURATION,
    GetEnterpriseEdgeListWith.RECENT_LINKS,
]


class _Change(NamedTuple):
    """A profile port whose overlay the run turns to *overlay*."""

    profile: str
    vco_name: str
    """The profile's name in the VCO, before a rename the run makes."""
    profile_id: int
    family: str
    port: str
    overlay: WanOverlay


class _Reached(NamedTuple):
    """A reached edge: what the edge list shows of it, and its file when managed."""

    name: str
    edge_id: int | None
    model_number: str
    state: EdgeState | None
    recent_ports: frozenset[str]
    file: Edge | None

    @property
    def family(self) -> str:
        """The edge's device family."""
        return (
            self.file.model if self.file is not None else family_of(self.model_number)
        )


def _changes(documents: Documents, snapshot: Snapshot) -> Iterator[_Change]:
    names = Names.of(snapshot)
    for name, profile in documents.profiles.items():
        wire = snapshot.profiles.get(name)
        stored = INTERFACES.get(wire, names) if wire is not None else None
        if wire is None or stored is None or isinstance(stored, Unrepresentable):
            continue
        for family, settings in profile.models.items():
            before = stored[family].interfaces if family in stored else {}
            for port, mode in settings.interfaces.items():
                old = before.get(port)
                if (
                    isinstance(mode, Routed)
                    and isinstance(old, Routed)
                    and mode.role == old.role == "wan"
                    and mode.overlay != old.overlay
                ):
                    yield _Change(
                        name,
                        vco_name(wire.record),
                        vco_id(wire.record),
                        family,
                        port,
                        mode.overlay,
                    )


def _profile_id(row: GetEnterpriseEdgeListItem) -> int | None:
    on = row.configuration
    held = on.enterprise if isinstance(on, Configuration) else None
    found = held.id_ if isinstance(held, EnterpriseConfiguration) else None
    return found if isinstance(found, int) else None


def _reached(row: GetEnterpriseEdgeListItem, name: str, file: Edge | None) -> _Reached:
    links = row.recent_links if isinstance(row.recent_links, list) else []
    return _Reached(
        name=name,
        edge_id=row.id_ if isinstance(row.id_, int) else None,
        model_number=str(row.model_number),
        # The client keeps enum fields as their plain string values.
        state=EdgeState(row.edge_state) if isinstance(row.edge_state, str) else None,
        recent_ports=frozenset(
            link.interface for link in links if isinstance(link.interface, str)
        ),
        file=file,
    )


@dataclass
class _Reads:
    """The guard's reads of one VCO, each edge's configuration read at most once."""

    client: VcoClientProtocol
    snapshot: Snapshot
    enterprise_id: int
    wires: dict[str, EdgeWire] = field(default_factory=dict[str, EdgeWire])

    async def listed(self, what: str, where: Filter) -> list[GetEnterpriseEdgeListItem]:
        """The edge list's rows *where* holds, with configuration and recent links."""
        request = GetEnterpriseEdgeList(enterprise_id=self.enterprise_id, with_=_WITH)
        return await checked_read(
            what, self.client.get_enterprise_edge_list(request, filters=where)
        )

    async def wire_of(self, edge: _Reached) -> EdgeWire | None:
        """The edge's VCO configuration, from the snapshot or read; None if unmade."""
        found = self.snapshot.edges.get(edge.name) or self.wires.get(edge.name)
        if found is not None or edge.edge_id is None:
            return found
        record = {
            "id": edge.edge_id,
            "name": edge.name,
            "modelNumber": edge.model_number,
        }
        request = GetEdgeConfigurationStack(
            edge_id=edge.edge_id, enterprise_id=self.enterprise_id
        )
        stack = await checked_read(
            f"edge {edge.name!r}",
            self.client.get_edge_configuration_stack_rows(request),
        )
        try:
            wire = edge_from_stack(record, stack, self.snapshot.profiles)
        except (ValueError, TypeError) as error:
            raise ObserveError(f"cannot read edge {edge.name!r}: {error}") from error
        self.wires[edge.name] = wire
        return wire

    async def reached(
        self, documents: Documents, change: _Change, families: frozenset[str]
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
            if _profile_id(row) == change.profile_id and (
                file is None or file.profile == profile
            ):
                reached.append(_reached(row, name or str(row.name), file))
        on_profile = {edge.name for edge in reached}
        for name, file in documents.edges.items():
            moving_on = file.profile == profile and name not in on_profile
            if moving_on and file.model in families:
                reached.append(await self._moving_on(name, file))
        return [edge for edge in reached if edge.family in families]

    async def _moving_on(self, name: str, file: Edge) -> _Reached:
        wire = self.snapshot.edges.get(name)
        if wire is None:
            unmade = EdgeState.NEVER_ACTIVATED
            return _Reached(name, None, "", unmade, frozenset(), file)
        edge_id = vco_id(wire.record)
        rows = await self.listed(f"edge {name!r}", F.edge_id == edge_id)
        found = [_reached(row, name, file) for row in rows if row.id_ == edge_id]
        model = str(wire.record.get("modelNumber"))
        return (
            found[0]
            if found
            else _Reached(name, edge_id, model, None, frozenset(), file)
        )


def _stated_link_ports(file: Edge) -> frozenset[str]:
    links = file.wan_links or {}
    return frozenset(port for link in links.values() for port in link.interfaces)


def _safe_unread(edge: _Reached, change: _Change) -> bool:
    """Whether *edge* is safe by what the edge list and its file show."""
    if edge.state is EdgeState.NEVER_ACTIVATED:
        return True
    file, port = edge.file, change.port
    if file is not None and (
        port in file.port_overrides
        or (change.overlay == "user_defined" and port in _stated_link_ports(file))
    ):
        return True
    return edge.state in _CONNECTED and port not in edge.recent_ports


def _why(
    edge: _Reached, change: _Change, wire: EdgeWire | None, names: Names
) -> str | None:
    """Why *edge* is not safe, by its VCO configuration too; None when it is."""
    port = change.port
    if edge.file is None and wire is not None:
        overridden = override_ports(wire, names)
        if not isinstance(overridden, Unrepresentable) and port in overridden:
            return None
    rows = rows_at(wire.modules.get("WAN", {}), "data", "links") if wire else []
    if edge.file is not None and edge.file.wan_links is not None:
        users = _stated_link_ports(edge.file)
    else:
        users = link_ports(rows, "USER_DEFINED")
    if change.overlay == "user_defined" and port in users:
        return None
    if edge.state in _CONNECTED:
        return f"edge {edge.name} is connected and uses a WAN link on {port}"
    stranded = _DIRECTIONS[change.overlay].stranded
    if port not in link_ports(rows, stranded):
        return None
    state = edge.state.value.lower() if edge.state is not None else "not connected"
    link = _LINK_WORDS[stranded]
    return f"edge {edge.name} is {state} and has {link} WAN link on {port}"


def _problem(documents: Documents, change: _Change, reasons: Sequence[str]) -> Problem:
    port, count = change.port, len(reasons)
    shown = "; ".join(reasons[:_SHOWN])
    more = f"; and {count - _SHOWN} more" if count > _SHOWN else ""
    edges = f"{count} edge{'s' if count != 1 else ''}"
    remedy = f"override {port} on each such edge"
    if change.overlay == "user_defined":
        remedy += f" or give it a user-defined WAN link on {port}"
    before = _DIRECTIONS[change.overlay].before
    return Problem(
        documents.files.get(ResourceKey("Profile", change.profile)),
        render_path(("models", change.family, "interfaces", port, "overlay")),
        f"changing {port}'s overlay from {before} to {change.overlay} is refused"
        f" while it would strand a WAN link of {edges} on the profile:"
        f" {shown}{more}; {remedy} first",
    )


async def stranding_problems(
    client: VcoClientProtocol, documents: Documents, snapshot: Snapshot
) -> list[Problem]:
    """Each profile port overlay change that would strand a reached edge's WAN link.

    Reads nothing unless a profile port's overlay changes; then the profile's edges
    with their recent links, and the configuration of each edge they do not clear.
    """
    changes = list(_changes(documents, snapshot))
    if not changes:
        return []
    if snapshot.enterprise_id is None:
        raise ObserveError("cannot read the profile's edges: no enterprise was read")
    reads = _Reads(client, snapshot, snapshot.enterprise_id)
    names = Names.of(snapshot)
    problems: list[Problem] = []
    for _, grouped in groupby(changes, key=lambda change: change.profile):
        its = list(grouped)
        families = frozenset(change.family for change in its)
        reached = await reads.reached(documents, its[0], families)
        for change in its:
            reasons = [
                why
                for edge in reached
                if edge.family == change.family and not _safe_unread(edge, change)
                if (why := _why(edge, change, await reads.wire_of(edge), names))
                is not None
            ]
            if reasons:
                problems.append(_problem(documents, change, reasons))
    return problems
