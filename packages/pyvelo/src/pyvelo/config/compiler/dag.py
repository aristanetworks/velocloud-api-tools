"""Forward dependencies between verified publication occurrences."""

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from graphlib import CycleError, TopologicalSorter
from types import MappingProxyType

from pyvelo.config.compiler.actions import (
    Bind,
    Blocked,
    Counts,
    Limits,
    Occurrence,
    Physical,
    Problem,
    Requirement,
    RequireRefresh,
    Witness,
)
from pyvelo.config.compiler.coverage import Membership, Range, Scope
from pyvelo.config.compiler.issues import Issue, IssueCode
from pyvelo.config.compiler.regions import Scopes
from pyvelo.config.compiler.solve import prepare, replay


@dataclass(frozen=True, slots=True)
class Dag:
    """A partially ordered witness with its final claims and admission bounds."""

    nodes: Mapping[int, Occurrence]
    terminal_goals: tuple[Requirement, ...]
    admission_limits: Limits

    def __post_init__(self) -> None:
        """Freeze the ordinal index independently of the builder."""
        object.__setattr__(self, "nodes", MappingProxyType(dict(self.nodes)))


@dataclass(slots=True)
class _Hazards:
    scopes: Scopes
    writer: dict[Scope, int] = field(default_factory=dict)
    readers: dict[Scope, set[int]] = field(default_factory=lambda: defaultdict(set))
    last: dict[Physical, int] = field(default_factory=dict)
    outputs: dict[Bind, int] = field(default_factory=dict)
    fence: int | None = None

    def visit(self, node: Occurrence) -> Occurrence:
        action = node.candidate
        index = node.ordinal
        reads = self.scopes.expand(action.reads)
        writes = self.scopes.expand(action.writes | action.footprint.capacity_claims)
        deps = {self.writer[key] for key in reads | writes if key in self.writer}
        deps.update(
            self.outputs[key] for key in node.conditional_inputs if key in self.outputs
        )
        if node.unit in self.last:
            deps.add(self.last[node.unit])
        if self.fence is not None:
            deps.add(self.fence)
        if (
            action.footprint.opaque
            or any(isinstance(e, RequireRefresh) for e in action.effects)
            or any(isinstance(s, (Membership, Range)) for s in action.writes)
        ):
            deps.update(range(1, index))
            self.fence = index
        for key in writes:
            deps.update(self.readers.pop(key, ()))
            self.writer[key] = index
        for key in reads - writes:
            self.readers[key].add(index)
        self.last[node.unit] = index
        for binding in action.produces:
            if isinstance(binding, Bind):
                self.outputs[binding] = index
        return replace(node, deps=tuple(sorted(deps)))


def to_dag(path: Witness) -> Dag:
    """Keep the last writer, intervening readers and direct output producers."""
    hazards = _Hazards(Scopes(o.candidate for o in path.occurrences))
    nodes = {o.ordinal: hazards.visit(o) for o in path.occurrences}
    return Dag(nodes, path.terminal_goals, path.limits)


def structure_issue(dag: Dag) -> IssueCode | None:
    """Check occurrence numbering and the forward dependency graph."""
    if set(dag.nodes) != set(range(1, len(dag.nodes) + 1)):
        return "invalid_dag"
    graph = TopologicalSorter[int]()
    for i, node in dag.nodes.items():
        if node.ordinal != i or any(d not in dag.nodes or d >= i for d in node.deps):
            return "invalid_dag"
        graph.add(i, *node.deps)
    try:
        graph.prepare()
    except CycleError:
        return "invalid_dag"
    return None


def _claims(problem: Problem, dag: Dag) -> IssueCode | None:
    domain = prepare(problem, dag.admission_limits)
    if isinstance(domain, Blocked) or domain.goals != dag.terminal_goals:
        return "invalid_claim"
    path = tuple(dag.nodes[i].candidate for i in range(1, len(dag.nodes) + 1))
    allowed = frozenset(domain.candidates)
    if any(c not in allowed for c in path) or any(
        c.operation.variant == "wait" and c not in path for c in allowed
    ):
        return "invalid_claim"
    result = replay(domain, path, dag.admission_limits, Counts())
    if isinstance(result, Blocked):
        return "invalid_claim"
    for i, expected in to_dag(result).nodes.items():
        actual = dag.nodes[i]
        if not set(expected.deps).issubset(actual.deps):
            return "missing_dependency"
        if replace(actual, deps=expected.deps) != expected:
            return "invalid_claim"
    return None


def check_dag(problem: Problem, dag: Dag) -> tuple[Issue, ...]:
    """Check the serial proof, claims and every required hazard before admission."""
    code = structure_issue(dag) or _claims(problem, dag)
    return (Issue(code, (), (), ()),) if code else ()
