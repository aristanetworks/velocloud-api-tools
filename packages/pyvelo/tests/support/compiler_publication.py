from dataclasses import dataclass, replace
from typing import Final
from uuid import UUID

from compiler_examples import Example, limited, load_reading, positioned
from compiler_readings import CONTRACT, TENANT, RecordedReader, consistent_reader
from pyvelo.config.compiler.actions import Limits, Witness
from pyvelo.config.compiler.baseline import Baseline
from pyvelo.config.compiler.compose import Intent
from pyvelo.config.compiler.dag import Dag, to_dag
from pyvelo.config.compiler.envelopes import Reading
from pyvelo.config.compiler.ground import ground
from pyvelo.config.compiler.keys import External, Subject
from pyvelo.config.compiler.observe import observe
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.review import (
    EvidenceSet,
    ExclusiveWindow,
    PublicationPolicy,
    Review,
    review,
)
from pyvelo.config.compiler.solve import solve
from pyvelo.config.publication import GroupLimit
from pyvelo.core.identity import EdgeIdentity

WINDOW: Final = ExclusiveWindow(UUID(int=348), 1, 4_102_444_800)

CAPS: Final = replace(
    CONTRACT,
    conditional_version=True,
    transforms=frozenset({"network", "rule_id", "ref_id"}),
    variants=frozenset({"allocate_group", "edit_group", "publish_firewall"}),
)


@dataclass(frozen=True)
class Scenario:
    reader: RecordedReader
    baseline: Baseline
    dag: Dag
    plan: Review
    edges: frozenset[Subject]

    async def read(self) -> Reading:
        return replace(
            await observe(self.reader, inventory_needs(TENANT)),
            group_limits=tuple((e, 3) for e in self.edges),
        )


async def scenario() -> Scenario:
    example = await load_reading()
    return publication(example, positioned())


def publication(example: Example, intent: Intent) -> Scenario:
    graph = limited(example, 3)
    changes = reconcile(intent, graph, example.base)
    solution = solve(ground(changes, graph, CAPS), Limits())
    assert isinstance(solution, Witness)
    reader = consistent_reader()
    reader.capabilities = CAPS
    dag = to_dag(solution)
    evidence = EvidenceSet.capture(
        graph,
        CAPS,
        solution.limits,
        permissions="writer",
        policy=PublicationPolicy("restricted", WINDOW),
    )
    plan = review(intent, example.base, changes, dag, evidence)
    return Scenario(reader, example.base, dag, plan, example.edges)


def group_limits(case: Scenario) -> tuple[GroupLimit, ...]:
    return tuple(
        GroupLimit(
            edge_id=edge.resolver_identity.id,
            logical_id=edge.resolver_identity.logical_id,
            limit=3,
        )
        for edge in case.edges
        if isinstance(edge, External)
        and isinstance(edge.resolver_identity, EdgeIdentity)
    )
