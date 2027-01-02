"""What a check before a run is given."""

from collections.abc import Awaitable, Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from functools import cached_property

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.manage.checks.after_run import AfterRun
from pyvelo.manage.checks.edge_reader import EdgeReader
from pyvelo.manage.compare import Action
from pyvelo.manage.edges_first import profiles_and_edges
from pyvelo.manage.freed_vlans import vlans_given_up
from pyvelo.manage.load import Documents
from pyvelo.manage.local_vlan_waits import KeptVlan, kept_vlans_by_profile
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.plan import Plan
from pyvelo.manage.problems import Problem
from pyvelo.manage.read import Seen
from pyvelo.manage.safety import ScheduleInputs
from pyvelo.manage.schedule_cascade import (
    Found,
    add_rewrites,
    inputs_of,
    less_covered,
    steps_alone,
    users_of,
)
from pyvelo.manage.snapshot import Snapshot
from pyvelo.manage.steps import ResourceSteps, Write


@dataclass(frozen=True)
class ProposedRun:
    """A planned run, before anything is sent."""

    client: VcoClientProtocol
    documents: Documents
    snapshot: Snapshot
    seen: Seen
    plan: Plan
    after: AfterRun
    edges: EdgeReader

    @cached_property
    def _inputs(self) -> ScheduleInputs:
        return inputs_of(self.plan, self.documents, self.seen)

    @cached_property
    def _steps(self) -> Found:
        """Each resource's steps in the phases that `schedule` puts them in."""
        inputs = self._inputs
        found = less_covered(steps_alone(inputs, self.seen), inputs, self.seen)
        return profiles_and_edges(found, inputs, self.seen)

    def settings_write(self, key: ResourceKey) -> Write | None:
        """The write of the device settings of *key*, if the run changes any."""
        return self._steps.get(key, ResourceSteps()).settings_write

    @cached_property
    def _rewritten(self) -> Found:
        """The steps with each write that the change of another resource adds."""
        found = dict(self._steps)
        inputs = self._inputs
        _ = add_rewrites(found, inputs.comparisons, inputs.wanted, self.seen)
        return found

    def schedules_settings(self, key: ResourceKey) -> bool:
        """Whether the run has a write of the device settings of *key*.

        One that another resource's change adds is sent only if it changes something.
        """
        steps = self._rewritten.get(key, ResourceSteps())
        return any(
            isinstance(step, Write) and step.source == "deviceSettings"
            for step in (*steps.first, *steps.build, *steps.remove)
        )

    def gives_up(self, edge: ResourceKey) -> frozenset[int]:
        """The VLANs that *edge*'s own write settles (see `vlans_given_up`)."""
        return self._given_up.get(edge, frozenset())

    @cached_property
    def _given_up(self) -> Mapping[ResourceKey, frozenset[int]]:
        wanted = self._inputs.wanted
        return {
            key: vlans_given_up(key, self._steps, wanted, self.seen)
            for key in self._steps
        }

    def clears_its_ports(self, edge: ResourceKey) -> bool:
        """Whether a write of *edge* first lets its profile's take VLANs off its ports.

        See `edges_first`, which finds that no port then carries one unkept.
        """
        return bool(self._steps.get(edge, ResourceSteps()).first)

    def deleted_edges(self) -> Iterator[ResourceKey]:
        """Each edge that the run deletes."""
        for key, comparison in self._inputs.comparisons.items():
            if key.kind == "Edge" and comparison.action is Action.REMOVE:
                yield key

    def deletes_first(self, edge: ResourceKey, profile: ResourceKey) -> bool:
        """Whether *edge* is deleted before the device settings of *profile* change."""
        if self._steps.get(edge, ResourceSteps()).first:
            return True
        write = self.settings_write(profile)
        if write is None or write.phase == "build":
            return write is None
        return profile not in self.users_of(edge)

    def users_of(self, key: ResourceKey) -> list[ResourceKey]:
        """The resources that refer to *key* in the VCO."""
        return users_of(key, self.seen)

    def writes_first(self, edge: ResourceKey, profile: ResourceKey) -> bool:
        """Whether the device settings of *edge* are written before *profile*'s.

        A write that only removes comes after those of the resources that refer to it,
        but for one that `profiles_and_edges` moves.
        """
        steps = self._steps.get(edge, ResourceSteps())
        if steps.first and steps.keeping_write is None:
            return True
        theirs = self.settings_write(profile)
        if theirs is None or theirs.phase == "build":
            return False
        return self.settings_write(edge) is not None

    @cached_property
    def _kept_vlans(self) -> Mapping[str, Mapping[int, KeptVlan]]:
        inputs = self._inputs
        return kept_vlans_by_profile(inputs.comparisons, inputs.wanted, self.seen)

    def kept_vlans(self, profile: str) -> Mapping[int, KeptVlan]:
        """Each VLAN of *profile* that a held change keeps in the VCO, by VLAN ID."""
        return self._kept_vlans.get(profile, {})


type Check = Callable[[ProposedRun], Awaitable[Iterable[Problem]]]


def reads_nothing(find: Callable[[ProposedRun], Iterable[Problem]]) -> Check:
    """*find*, which needs no more reads, as a check."""

    async def check(run: ProposedRun) -> Iterable[Problem]:
        return find(run)

    return check
