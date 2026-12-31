"""What a check before a run is given."""

from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from functools import cached_property

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.manage.checks.after_run import AfterRun
from pyvelo.manage.checks.edge_reader import EdgeReader
from pyvelo.manage.compare import ResourceComparison
from pyvelo.manage.load import Documents
from pyvelo.manage.local_vlan_waits import KeptVlan, kept_vlans
from pyvelo.manage.model import ResourceKey, Wanted
from pyvelo.manage.plan import Plan
from pyvelo.manage.problems import Problem
from pyvelo.manage.read import Seen
from pyvelo.manage.snapshot import Snapshot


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
    def _compared(self) -> dict[ResourceKey, ResourceComparison]:
        return {found.key: found for found in self.plan.resources}

    @cached_property
    def _wanted(self) -> Wanted:
        return dict(self.documents.resources())

    def kept_vlans(self, profile: str) -> dict[int, KeptVlan]:
        """Each VLAN of *profile* that a held change keeps in the VCO, by VLAN ID."""
        comparison = self._compared.get(ResourceKey("Profile", profile))
        if comparison is None:
            return {}
        return kept_vlans(comparison, self._wanted, self.seen)


type Check = Callable[[ProposedRun], Awaitable[Iterable[Problem]]]


def reads_nothing(find: Callable[[ProposedRun], Iterable[Problem]]) -> Check:
    """*find*, which needs no more reads, as a check."""

    async def check(run: ProposedRun) -> Iterable[Problem]:
        return find(run)

    return check
