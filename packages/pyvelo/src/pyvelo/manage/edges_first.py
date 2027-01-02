"""The edge writes that go before their profile's to keep a port on its VLAN.

An edge goes as it would anyway if that leaves no port astray; else its one write goes
before the profile's, and if that does not do, the edge is written twice.
Astray: a port with a visit (see `port_vlans`), or one of the edge's own with a VLAN
    that the profile's write removes, for which the VCO refuses that write.
Without a gateway: an inherited port whose VLAN gets another ID, on which the edge has
    its address only after its own write. The edge is written twice if that does; the
    run is never refused for it.
Two writes: the first takes ports and VLANs over as they are, and the second, after the
    profile's, makes the edge what the files state.
"""

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from functools import cached_property
from typing import Self

from pyvelo.core.json import ABSENT
from pyvelo.manage.compare import (
    FieldChange,
    FieldOutcome,
    differences,
    vlans_changed,
)
from pyvelo.manage.flatten import (
    FieldPath,
    entry_of,
    name_order,
    overlaps,
    under,
)
from pyvelo.manage.freed_vlans import deleted_first, freed_first, in_build_phase
from pyvelo.manage.kept_ports import kept_through
from pyvelo.manage.life import ON_RECORD
from pyvelo.manage.markers import references
from pyvelo.manage.model import Edge, Profile, ResourceKey
from pyvelo.manage.model.edge_overrides import (
    OWN_PORTS,
    PORT_OVERRIDES,
    PORTS_TAKEN_OVER,
    VLAN_MAPS,
    VLAN_OVERRIDES,
)
from pyvelo.manage.model.profile import vlans_carried
from pyvelo.manage.model.vlan import (
    VLANS_FIELD,
    PerEdge,
    same_vlan,
    vlan_ids_at,
    vlan_names_at,
    vlans_lost,
)
from pyvelo.manage.operations import is_rename
from pyvelo.manage.port_vlans import (
    PortSettings,
    profile_port_at,
    profile_ports_at,
    visits,
)
from pyvelo.manage.read import Observation, Seen, held_in, is_read_on, observed_flat
from pyvelo.manage.renumbered_vlans import own_address, renumbered
from pyvelo.manage.safety import ScheduleInputs
from pyvelo.manage.schedule_cascade import Found, profile_write, seen_value
from pyvelo.manage.state import with_changes
from pyvelo.manage.steps import Call, KeptPorts, OneOfTwo, ResourceSteps, Write, holding
from pyvelo.manage.validate_networks import reuses_a_network


def _renames(steps: ResourceSteps) -> bool:
    return any(isinstance(s, Call) and is_rename(s.operation) for s in steps.build)


def _fits(edge: Edge, write: Write, profile: Profile, observed: Seen) -> bool:
    """Whether the VCO can take *write*, which makes *edge*, while it has *profile*."""
    taken_over = vlans_changed(write.changes, VLAN_OVERRIDES)
    per_edge = {
        n for n, v in profile.vlans.items() if isinstance(v.addressing, PerEdge)
    }
    carried = {n for port in edge.port_overrides.values() for n in vlans_carried(port)}
    return (
        references(edge) <= observed.keys()
        and taken_over <= profile.vlans.keys()
        and taken_over & edge.vlan_overrides.keys() <= per_edge
        and carried <= profile.vlans.keys() | edge.local_vlans.keys()
        and all(
            same_vlan(n, vlan, profile.vlans) is None
            for n, vlan in edge.local_vlans.items()
        )
    )


def _ports_changed(write: Write, family: str) -> set[str]:
    at = profile_ports_at(family)
    entries = (entry_of(change.path, at) for change in write.changes)
    return {port for port in entries if port is not None}


def _ports_at(ports: Iterable[str]) -> list[FieldPath]:
    """Where an edge states each of *ports*, as its own or taken over."""
    return [(*at, port) for at in (OWN_PORTS, PORT_OVERRIDES) for port in ports]


def _only_ports_and_vlans(edge: Edge, write: Write, before: Write) -> bool:
    """Whether *write* has nothing that may need what *before* gives the profile."""
    taken_over = edge.port_overrides.keys() | edge.lag_of.keys()
    own = _ports_changed(before, edge.model) - taken_over
    return all(
        any(
            entry_of(change.path, at) is not None
            for at in (*PORTS_TAKEN_OVER, *VLAN_MAPS)
        )
        or entry_of(change.path, OWN_PORTS) not in {None, *own}
        for change in write.changes
    )


def _only_removes_vlans(write: Write) -> bool:
    """Whether *write* adds and changes no VLAN.

    After such a change the run sends an edge's own rows of the VLAN once more.
    """
    return all(
        change.desired is ABSENT
        for change in write.changes
        if entry_of(change.path, VLANS_FIELD) is not None
    )


def _without_changes(key: ResourceKey, steps: ResourceSteps) -> Write:
    """The device settings write of *steps* that only sends rows again, or a new one."""
    found = (s for s in steps.build if isinstance(s, Write) and not s.creation)
    resending = (write for write in found if write.source == "deviceSettings")
    return next(resending, Write(key, "deviceSettings", (), "build"))


@dataclass(frozen=True)
class _Pair:
    """One edge and its profile, whose device settings a run both changes."""

    key: ResourceKey
    edge: Edge
    """The edge as the files state it."""
    seen: Observation
    write: Write
    """The edge's one write; without changes when its profile's write does it all."""
    profile: ResourceKey
    before: Write
    """The profile's write."""
    found: Found
    inputs: ScheduleInputs
    observed: Seen

    @classmethod
    def of(
        cls, key: ResourceKey, found: Found, inputs: ScheduleInputs, observed: Seen
    ) -> Self | None:
        """Edge *key* and its profile; None if it moves or one is renamed."""
        edge, seen = inputs.wanted.get(key), observed.get(key)
        if not isinstance(edge, Edge) or seen is None:
            return None
        on, before = ResourceKey("Profile", edge.profile), profile_write(edge, found)
        if before is None or not is_read_on(seen, edge.profile):
            return None
        if not isinstance(seen_value(observed, on), Profile):
            return None
        if _renames(found[key]) or _renames(found[on]):
            return None
        write = found[key].settings_write or _without_changes(key, found[key])
        return cls(key, edge, seen, write, on, before, found, inputs, observed)

    @cached_property
    def start(self) -> PortSettings:
        """What the VCO holds of both before the run."""
        return PortSettings(
            observed_flat(self.seen), observed_flat(self.observed.get(self.profile))
        )

    @cached_property
    def lost(self) -> frozenset[int]:
        """The VLANs that the profile's write removes."""
        now = self.start
        return vlans_lost(now.profile.leaves, now.after(self.before).profile.leaves)

    @cached_property
    def _moving(self) -> dict[int, int]:
        """The new ID of each lost VLAN whose address the edge's own write moves."""
        if not self.lost:
            return {}
        now = self.start
        then = now.after(self.before).after(self.write)
        had, has = (
            vlan_names_at(VLANS_FIELD, each.profile.leaves) for each in (now, then)
        )
        return {
            old: new
            for old, new in renumbered(
                now.edge.leaves, then.edge.leaves, had, has
            ).items()
            if own_address(now.edge.leaves, old) is not None
            and own_address(then.edge.leaves, new) is not None
        }

    @cached_property
    def without_gateway(self) -> frozenset[str]:
        """The inherited ports without a gateway once the profile is written."""
        if not self._moving:
            return frozenset()
        now = self.start
        then = now.after(self.before).profile_ports(self.edge.model)
        return frozenset(
            port
            for port, was in now.ports(self.edge.model).items()
            if port not in self.seen.own_port_rows
            and port in then
            and any(
                old in was.vlans and new in then[port].vlans
                for old, new in self._moving.items()
            )
        )

    def _in_the_way(self, writes: Iterable[Write]) -> Iterator[str]:
        """Each own port for which the VCO refuses the profile's write among *writes*.

        A newly disabled port gets the VLANs of the profile's, and keeps them hidden.
        Which those are is not known when the profile's is disabled too.
        """
        now, rows = self.start, dict(self.seen.own_port_rows)
        for write in writes:
            if write.resource == self.profile:
                refused = self.lost - vlan_ids_at(VLAN_OVERRIDES, now.edge.leaves)
                yield from (port for port, vlans in rows.items() if vlans & refused)
                now = now.after(write)
                continue
            was, now = now.own_ports(), now.after(write)
            inherited = now.profile_ports(self.edge.model)
            after = {port: row for port, row in rows.items() if port not in was}
            for port, state in now.own_ports().items():
                if state.kind != "disabled":
                    after[port] = state.vlans
                elif port in was and was[port].kind == "disabled":
                    after[port] = rows.get(port, frozenset())
                elif port in inherited:
                    hidden = inherited[port].kind == "disabled"
                    after[port] = self.lost if hidden else inherited[port].vlans
            rows = after

    def astray(self, *writes: Write) -> frozenset[str]:
        """The ports that go astray in *writes*, in that order."""
        visited = visits(self.key, self.edge, writes, self.observed)
        return frozenset((*(v.port for v in visited), *self._in_the_way(writes)))

    def goes_first(self) -> bool:
        """Whether the edge's one write can go before the profile's."""
        stored = seen_value(self.observed, self.key)
        profile = seen_value(self.observed, self.profile)
        return (
            isinstance(profile, Profile)
            and isinstance(stored, Edge)
            and bool(self.write.changes)
            and not self.astray(self.write, self.before)
            and not self.lost & vlan_ids_at(VLAN_OVERRIDES, self.start.edge.leaves)
            and _only_removes_vlans(self.before)
            and _only_ports_and_vlans(self.edge, self.write, self.before)
            and _fits(self.edge, self.write, profile, self.observed)
            and not reuses_a_network(self.edge, stored, profile, self.lost)
        )

    def _is_as_last_applied(self, ports: Iterable[str], vlans: Iterable[int]) -> bool:
        """Whether *ports* and *vlans* are all read, and as last applied."""
        entries = [*map(str, vlans)]
        own: list[FieldPath] = [(*at, n) for at in VLAN_MAPS for n in entries]
        own += _ports_at(ports)
        theirs: list[FieldPath] = [(*VLANS_FIELD, n) for n in entries]
        theirs += [
            profile_port_at(self.edge.model, port)
            for port in ports
            if port not in self.seen.own_port_rows
        ]
        return not any(
            overlaps(path, other)
            for key, fields in ((self.key, own), (self.profile, theirs))
            for other in self._unsettled(key)
            for path in fields
        )

    def _unsettled(self, key: ResourceKey) -> Iterator[FieldPath]:
        """The fields of *key* that are held, or that the run does not simply write."""
        yield from held_in(self.observed, key)
        yield from (hold.change.path for hold in self.found[key].held)
        if (comparison := self.inputs.comparisons.get(key)) is not None:
            for change in comparison.changes:
                if change.outcome is not FieldOutcome.APPLY:
                    yield change.path

    def in_two_writes(self, astray: frozenset[str]) -> tuple[Write, Write] | None:
        """The edge's writes around the profile's, which keep the ports *astray*.

        They keep those without a gateway too, if that does. None if neither does.
        """
        found = None
        if self.without_gateway:
            found = self._keeping(astray | self.without_gateway, self._moving)
        return found or self._keeping(astray)

    def _keeping(
        self, kept_ports: frozenset[str], moving: Iterable[int] = ()
    ) -> tuple[Write, Write] | None:
        """The edge's two writes that keep *kept_ports*; None if they do not do.

        Each VLAN of *moving* must be as last applied, also one already taken over.
        """
        if not kept_ports:
            return None
        comparison = self.inputs.comparisons.get(self.key)
        if comparison is None or comparison.life not in ON_RECORD:
            return None
        if holding("Edge", self.seen.held, "deviceSettings") is not None:
            return None
        ports = sorted(kept_ports, key=name_order)
        now = self.start
        changes = kept_through(
            now.edge.leaves,
            now.profile.leaves,
            now.after(self.before).profile.leaves,
            self.edge.model,
            ports=ports,
            own_rows=self.seen.own_port_rows,
            outlive_profile=self.observed[self.profile].outlive_profile,
        )
        if not changes:
            return None
        vlans = tuple(sorted(vlans_changed(changes, VLAN_OVERRIDES)))
        if not self._is_as_last_applied(ports, {*vlans, *moving}):
            return None
        kept = KeptPorts(tuple(ports), vlans)
        keeps = Write(
            self.key,
            "deviceSettings",
            changes,
            "build",
            one_of_two=OneOfTwo("keeps", kept),
        )
        ends = replace(
            self.write,
            changes=(*self.write.changes, *self._given_back(keeps, ports)),
            one_of_two=OneOfTwo("ends", kept),
        )
        return None if self.astray(keeps, self.before, ends) else (keeps, ends)

    def _given_back(self, keeps: Write, ports: Iterable[str]) -> Iterator[FieldChange]:
        """What the second write changes of *ports* only because the first did."""
        entries = _ports_at(ports)
        wanted, after = (
            under(with_changes(self.start.edge, write.changes).leaves, entries)
            for write in (self.write, keeps)
        )
        changed = {change.path for change in self.write.changes}
        return (c for c in differences(wanted, after) if c.path not in changed)


def _replaced(steps: ResourceSteps, write: Write, by: Write | None) -> ResourceSteps:
    """*steps* with *by* in the place of *write*, or without it."""
    swapped = () if by is None else (by,)
    build, remove = (
        tuple(new for step in phase for new in (swapped if step is write else (step,)))
        for phase in (steps.build, steps.remove)
    )
    if by is not None and by not in (*build, *remove):
        build = (*build, by)
    return replace(steps, build=build, remove=remove)


def edges_first(found: Found, inputs: ScheduleInputs, observed: Seen) -> Found:
    """*found* with each edge written first, once or twice, whose ports need that."""
    moved: Found = {}
    for key, steps in found.items():
        pair = _Pair.of(key, found, inputs, observed)
        if pair is None:
            continue
        astray = pair.astray(pair.before, pair.write)
        if astray and pair.goes_first():
            moved[key] = replace(
                _replaced(steps, pair.write, None), first=(pair.write,)
            )
        elif (writes := pair.in_two_writes(astray)) is not None:
            keeps, ends = writes
            moved[key] = replace(_replaced(steps, pair.write, ends), first=(keeps,))
            moved[pair.profile] = in_build_phase(found[pair.profile])
    return found | moved


def profiles_and_edges(found: Found, inputs: ScheduleInputs, observed: Seen) -> Found:
    """*found* with the steps of profiles and their edges in the phases they need."""
    found = freed_first(found, inputs, observed)
    found = edges_first(found, inputs, observed)
    return deleted_first(found, inputs, observed)
