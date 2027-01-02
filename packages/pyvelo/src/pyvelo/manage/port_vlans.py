"""What each switched port of an edge carries after each write of a run.

Visit: a port that, between two writes, is in a state that is neither its old nor its
new one, so that its clients lose their VLAN or get addresses of another.
"""

from collections.abc import Collection, Iterable
from itertools import accumulate
from typing import Final, Literal, NamedTuple, Self, override

from pydantic import TypeAdapter

from pyvelo.core.json import ABSENT, Json
from pyvelo.manage.flatten import FieldPath, Flat, Leaves, entry_of
from pyvelo.manage.model import Edge, ResourceKey
from pyvelo.manage.model.edge import stays_on
from pyvelo.manage.model.edge_overrides import (
    LOCAL_VLANS,
    PORT_OVERRIDES,
    members_in,
)
from pyvelo.manage.model.profile import (
    ROUTED_MODES,
    Access,
    Disabled,
    Interface,
    Trunk,
    vlans_carried,
)
from pyvelo.manage.model.vlan import VLANS_FIELD, name_key, vlan_names_at, vlans_lost
from pyvelo.manage.read import Seen, held_in, observed_flat
from pyvelo.manage.state import with_changes
from pyvelo.manage.steps import Write

_PORT: Final = TypeAdapter[Interface](Interface)


class PortState(NamedTuple):
    """How a port is set, and the VLANs it carries by VLAN ID."""

    kind: Literal["switched", "disabled", "other"]
    vlans: frozenset[int]
    untagged: int | None

    @classmethod
    def of(cls, port: Interface) -> Self:
        """The state of *port*; a routed one carries no VLAN."""
        match port:
            case Access(vlan=vlan):
                untagged = vlan
            case Trunk(untagged=stated):
                untagged = None if stated == "drop" else stated
            case Disabled():
                return cls("disabled", frozenset(), None)
            case _:
                return cls("other", frozenset(), None)
        return cls("switched", frozenset(vlans_carried(port)), untagged)

    @override
    def __str__(self) -> str:
        """The state as a message names it."""
        if self.kind == "disabled":
            return "disabled"
        if not self.vlans:
            return "no VLAN"
        listed = ", ".join(map(str, sorted(self.vlans)))
        if len(self.vlans) == 1 and self.untagged in self.vlans:
            return f"VLAN {listed}"
        untagged = "" if self.untagged is None else f" with {self.untagged} untagged"
        return f"{'VLAN' if len(self.vlans) == 1 else 'VLANs'} {listed}{untagged}"


OTHER: Final = PortState("other", frozenset(), None)
"""A port that carries traffic of its own, such as a routed one."""


class Visit(NamedTuple):
    """A port in a state *between* that is neither *old* nor *new*."""

    port: str
    old: PortState
    between: PortState
    new: PortState
    removed: frozenset[int]
    """The VLANs of *old* that the profile no longer has after the run."""


def is_visit(
    old: PortState,
    between: PortState,
    new: PortState,
    *,
    replaced: Collection[int] = (),
) -> bool:
    """Whether a port *between* two writes is off the way from *old* to *new*.

    It may lose a VLAN of *replaced* on the way: another VLAN gets that VLAN ID.
    """
    stays = (old.vlans & new.vlans).difference(replaced)
    return (
        between.kind not in {old.kind, new.kind}
        or between.untagged not in {old.untagged, new.untagged}
        or not stays <= between.vlans <= old.vlans | new.vlans
    )


def profile_ports_at(family: str) -> FieldPath:
    """Where a profile states the ports of device *family*."""
    return ("models", family, "interfaces")


def profile_port_at(family: str, port: str) -> FieldPath:
    """Where a profile states *port* of device *family*."""
    return (*profile_ports_at(family), port)


def inherited_ports(profile: Leaves, family: str) -> dict[str, Interface]:
    """Each port of device *family* as *profile* states it, by port name."""
    return {
        path[-1]: _PORT.validate_python(value)
        for path, value in profile.items()
        if path == profile_port_at(family, path[-1])
    }


class PortSettings(NamedTuple):
    """What an edge and its profile hold at one point of a run."""

    edge: Flat
    profile: Flat

    def after(self, write: Write) -> Self:
        """These settings once *write*, of either of the two, is stored."""
        if write.resource.kind == "Edge":
            return self._replace(edge=with_changes(self.edge, write.changes))
        # The VCO keeps a port that the files no longer name as it was.
        kept = [
            change
            for change in write.changes
            if change.path[0] != "models" or change.desired is not ABSENT
        ]
        return self._replace(profile=with_changes(self.profile, kept))

    def ports(self, family: str) -> dict[str, PortState]:
        """Each port of the edge, of device *family*."""
        return {
            **self.profile_ports(family),
            **self.own_ports(),
            **dict.fromkeys(members_in(self.edge.leaves), OTHER),
        }

    def profile_ports(self, family: str) -> dict[str, PortState]:
        """Each port of device *family* as the profile sets it."""
        ports = inherited_ports(self.profile.leaves, family)
        return {port: PortState.of(stated) for port, stated in ports.items()}

    def own_ports(self) -> dict[str, PortState]:
        """Each port that the edge takes over."""
        return _taken_over(self.edge.leaves)


def _taken_over(leaves: Leaves) -> dict[str, PortState]:
    """Each port that an edge's *leaves* take over; every VLAN of a trunk is a leaf.

    One that a run gives back in part has no mode left, and is the profile's again.
    """
    ports: dict[str, dict[str, Json]] = {}
    carried: dict[str, list[Json]] = {}
    for path, value in leaves.items():
        if (port := entry_of(path, PORT_OVERRIDES)) is None:
            continue
        match path[len(PORT_OVERRIDES) + 1 :]:
            case ("vlans", vlan):
                carried.setdefault(port, []).append(int(vlan))
            case (field,):
                ports.setdefault(port, {})[field] = value
            case _:
                pass
    return {
        port: OTHER
        if fields["mode"] in ROUTED_MODES
        else PortState.of(_PORT.validate_python(_with_vlans(fields, carried.get(port))))
        for port, fields in ports.items()
        if "mode" in fields
    }


def _with_vlans(fields: dict[str, Json], carried: list[Json] | None) -> dict[str, Json]:
    """The *fields* of a port; a trunk with no VLAN has no leaf for them."""
    return {**fields, "vlans": carried or []} if fields["mode"] == "trunk" else fields


def visits(
    key: ResourceKey, edge: Edge, writes: Iterable[Write], seen: Seen
) -> list[Visit]:
    """Each visit of a port of *edge*, as the files state it, during *writes*.

    *writes* are those of the device settings of the edge and its profile, in their
    order. An edge that changes its profile has none, and neither has one whose ports
    cannot be read, as the run does not write them.
    """
    found, profile = seen.get(key), ResourceKey("Profile", edge.profile)
    if found is None or not isinstance(found.value, Edge):
        return []
    if not stays_on(edge.profile, found.value, found.held):
        return []
    if ("models",) in held_in(seen, profile):
        return []
    start = PortSettings(observed_flat(found), observed_flat(seen.get(profile)))
    settings = [*accumulate(writes, PortSettings.after, initial=start)]
    states = [each.ports(edge.model) for each in settings]
    first, last = states[0], states[-1]
    had = vlan_names_at(VLANS_FIELD, start.profile.leaves)
    removed = vlans_lost(start.profile.leaves, settings[-1].profile.leaves)
    local = vlan_names_at(LOCAL_VLANS, settings[-1].edge.leaves)
    replaced = {
        n for n in removed & local.keys() if name_key(local[n]) != name_key(had[n])
    }
    visited: list[Visit] = []
    for port in first.keys() & last.keys():
        old, new = first[port], last[port]
        between = next(
            (
                state[port]
                for state in states[1:-1]
                if port in state and is_visit(old, state[port], new, replaced=replaced)
            ),
            None,
        )
        if between is not None:
            visited.append(Visit(port, old, between, new, removed & old.vlans))
    return visited
