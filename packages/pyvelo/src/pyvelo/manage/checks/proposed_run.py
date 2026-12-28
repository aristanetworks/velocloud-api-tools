"""What a check before a run is given."""

from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.manage.checks.after_run import AfterRun
from pyvelo.manage.checks.edge_reader import EdgeReader
from pyvelo.manage.load import Documents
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


type Check = Callable[[ProposedRun], Awaitable[Iterable[Problem]]]


def reads_nothing(find: Callable[[ProposedRun], Iterable[Problem]]) -> Check:
    """*find*, which needs no more reads, as a check."""

    async def check(run: ProposedRun) -> Iterable[Problem]:
        return find(run)

    return check
