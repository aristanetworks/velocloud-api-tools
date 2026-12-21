"""Bound work and release only the direct outputs of verified predecessors."""

from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal

import anyio

from pyvelo.config.compiler.actions import Occurrence
from pyvelo.config.compiler.coverage import Scope
from pyvelo.config.compiler.dag import Dag, structure_issue
from pyvelo.config.compiler.issues import IssueCode
from pyvelo.config.compiler.publish import HoldCode, Output
from pyvelo.config.compiler.publish.contract import Divergence, Uncertainty

type Reason = (
    IssueCode
    | HoldCode
    | Divergence
    | Uncertainty
    | Literal[
        "lease_expired",
        "busy",
        "budget_wait",
        "connection_failed",
        "timeout",
        "canceled",
        "storage",
        "stopped",
        "prerequisite",
        "invalid_transport",
        "obligation_overdue",
    ]
)


@dataclass(frozen=True, slots=True)
class Outcome:
    """One occurrence and the immediate prerequisites that stopped it."""

    status: Literal["verified", "blocked", "refused", "uncertain", "divergent"]
    by: tuple[int, ...] = ()
    output: Output | None = None
    reason: Reason | None = None


@dataclass(frozen=True, slots=True)
class Job:
    """An admitted node with immutable, direct inputs."""

    step: Occurrence
    inputs: Mapping[int, Output]


def _writer(step: Occurrence) -> bool:
    return step.candidate.operation.variant != "wait"


def _validate(dag: Dag, capacities: Mapping[Scope, int]) -> None:
    if structure_issue(dag) or any(
        type(v) is not int or v < 1 for v in capacities.values()
    ):
        raise ValueError("Invalid dependency graph or capacity")
    for step in dag.nodes.values():
        claims = step.candidate.footprint.capacity_claims
        if (
            len(set(step.deps)) != len(step.deps)
            or len(set(claims)) != len(claims)
            or not capacities.keys() >= claims
        ):
            raise ValueError("Invalid dependencies or claims")


def _select(
    dag: Dag,
    outcomes: Mapping[int, Outcome],
    free: dict[Scope, int],
    active: set[int],
    limit: int,
) -> tuple[int, ...]:
    writer = any(_writer(dag.nodes[k]) for k in active)
    chosen: list[int] = []
    for index, node in sorted(dag.nodes.items()):
        if len(active) >= limit:
            break
        if index in outcomes or index in active or (_writer(node) and writer):
            continue
        claims = node.candidate.footprint.capacity_claims
        if not outcomes.keys() >= set(node.deps) or any(not free[c] for c in claims):
            continue
        for claim in claims:
            free[claim] -= 1
        active.add(index)
        chosen.append(index)
        writer = writer or _writer(node)
    return tuple(chosen)


def ready(
    dag: Dag, outcomes: Mapping[int, Outcome], capacities: Mapping[Scope, int]
) -> tuple[int, ...]:
    """Select a fitting batch without dispatching it."""
    _validate(dag, capacities)
    if any(o.status != "verified" for o in outcomes.values()):
        return ()
    return _select(dag, outcomes, dict(capacities), set(), len(dag.nodes))


type Handler = Callable[[Job], Awaitable[Outcome]]


class Admission:
    """One owner of active reservations and stop decisions."""

    def __init__(
        self, dag: Dag, capacities: Mapping[Scope, int], *, limit: int = 4
    ) -> None:
        """Validate all claims before starting a worker."""
        _validate(dag, capacities)
        if type(limit) is not int or limit < 1:
            raise ValueError("Invalid worker limit")
        self._dag: Dag = dag
        self._limit: int = limit
        self.free: dict[Scope, int] = dict(capacities)
        self._active: set[int] = set()

    def _release(self, index: int) -> None:
        self._active.remove(index)
        for claim in self._dag.nodes[index].candidate.footprint.capacity_claims:
            self.free[claim] += 1

    async def run(self, handler: Handler) -> dict[int, Outcome]:
        """Stop admitting after failure, drain active work and explain blocked nodes."""
        results: dict[int, Outcome] = {}
        send, receive = anyio.create_memory_object_stream[tuple[int, Outcome]](
            self._limit
        )
        stopped = False

        async def worker(job: Job) -> None:
            nonlocal stopped
            result = Outcome("uncertain", reason="canceled")
            try:
                await anyio.lowlevel.checkpoint_if_cancelled()
                result = (
                    Outcome("refused", reason="stopped")
                    if stopped
                    else await handler(job)
                )
            finally:
                if result.status != "verified":
                    stopped = True
                send.send_nowait((job.step.ordinal, result))

        try:
            async with send, receive, anyio.create_task_group() as group:
                while True:
                    if not stopped:
                        for i in _select(
                            self._dag, results, self.free, self._active, self._limit
                        ):
                            step = self._dag.nodes[i]
                            inputs = {
                                d: o for d in step.deps if (o := results[d].output)
                            }
                            group.start_soon(
                                worker, Job(step, MappingProxyType(inputs))
                            )
                    if not self._active:
                        break
                    index, outcome = await receive.receive()
                    self._release(index)
                    results[index] = outcome
        finally:
            for index in tuple(self._active):
                self._release(index)
        for i, node in sorted(self._dag.nodes.items()):
            if i not in results:
                failed = tuple(d for d in node.deps if results[d].status != "verified")
                results[i] = (
                    Outcome("blocked", failed, reason="prerequisite")
                    if failed
                    else Outcome("refused", reason="stopped")
                )
        return dict(sorted(results.items()))
