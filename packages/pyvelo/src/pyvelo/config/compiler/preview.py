"""Read-only inspection of a complete version 2 workspace."""

import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final, Literal

import httpx2

from pyvelo.client.exceptions import VcoError
from pyvelo.config.compiler.actions import Bind, Blocked, Limits
from pyvelo.config.compiler.baseline import Baseline
from pyvelo.config.compiler.changes import ChangeSet
from pyvelo.config.compiler.claims import ExactMembers, Missing, negative
from pyvelo.config.compiler.compose import Intent
from pyvelo.config.compiler.coverage import Need
from pyvelo.config.compiler.dag import Dag
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.execute import RefusalError
from pyvelo.config.compiler.keys import Field
from pyvelo.config.compiler.observe import observe
from pyvelo.config.compiler.queries import Reader, inventory_needs
from pyvelo.config.compiler.review import EvidenceSet, PublicationPolicy, plan_review
from pyvelo.config.compiler.source import read_metadata
from pyvelo.config.compiler.values import Known
from pyvelo.config.publication import Settings, load_intent
from pyvelo.core.identity import ResolutionError
from pyvelo.core.json import Json, is_dict

_MAX_ROUNDS: Final = 8


def _entries(pairs: list[tuple[str, Json]]) -> dict[str, Json]:
    entries = dict(pairs)
    if len(entries) != len(pairs):
        raise ValueError("Duplicate source path")
    return entries


def load_preview(directory: Path, manifest: Path) -> Intent:
    """Check the external manifest before composing any document."""
    if manifest.resolve().is_relative_to(directory.resolve()):
        raise ValueError("Expected an external manifest")
    data: Json = json.loads(
        read_metadata(manifest).decode(), object_pairs_hook=_entries
    )
    if not is_dict(data):
        raise TypeError("Expected a source manifest mapping")
    expected: dict[PurePosixPath, str] = {}
    for name, digest in data.items():
        path = PurePosixPath(name)
        if (
            path.is_absolute()
            or ".." in path.parts
            or path.as_posix() != name
            or "\\" in name
            or not isinstance(digest, str)
            or not re.fullmatch("[a-f0-9]{64}", digest)
        ):
            raise ValueError("Invalid source manifest entry")
        expected[path] = digest
    return load_intent(directory, expected=expected)


@dataclass(frozen=True, slots=True, repr=False)
class Inspection:
    """Proposed effects and dependencies without an executable approval digest."""

    changes: ChangeSet
    dag: Dag
    revision: int


@dataclass(frozen=True, slots=True)
class Preview:
    """An evaluated inspection or the reasons it could not be built."""

    exit_code: Literal[0, 1, 3, 4]
    plan: Inspection | None = None
    diagnostics: tuple[str, ...] = ()
    missing: tuple[Need, ...] = ()


def _removes(changes: ChangeSet) -> bool:
    if changes.losses.required or changes.impact.removed:
        return True
    for item in changes.decisions:
        decision = item.decision
        if item.restoration_only or decision.outcome == "release":
            return True
        if decision.wanted and isinstance(decision.wanted.predicate, ExactMembers):
            observed = decision.observed
            if (
                isinstance(observed, Known)
                and isinstance(observed.value, (tuple, frozenset))
                and set(observed.value).difference(decision.wanted.predicate.members)
            ):
                return True
    return False


_READ_FAILURES: Final = (
    VcoError,
    httpx2.HTTPError,
    TimeoutError,
    ResolutionError,
    ValueError,
)


def _preflight(
    intent: Intent, baseline: Baseline, settings: Settings | None
) -> Preview | None:
    if not intent.target or intent.issues:
        return Preview(
            1, diagnostics=tuple(i.code for i in intent.issues) or ("target_count",)
        )
    tenant = baseline.tenant
    if intent.target.connection != tenant.connection_key or (
        settings and tenant != settings.tenant
    ):
        return Preview(3, diagnostics=("tenant_mismatch",))
    if baseline.pending:
        return Preview(4, diagnostics=("pending_effect",))
    if not baseline.revision and (
        baseline != Baseline(tenant, 0)
        or any(life.ensure == "absent" for life in intent.lifecycle)
        or any(
            isinstance(c.predicate, Missing) or negative(c.predicate)
            for c in intent.claims
        )
    ):
        return Preview(3, diagnostics=("review_required",))
    return None


async def _inspect(
    intent: Intent,
    baseline: Baseline,
    reader: Reader,
    settings: Settings | None,
    needs: tuple[Need, ...],
) -> Preview | Blocked:
    reading = await observe(reader, needs)
    view = reading.identities
    if not view or not reading.coverage_complete or not reading.witnesses_match:
        return Preview(
            4,
            diagnostics=tuple(i.code for i in reading.issues)
            or ("incomplete_coverage",),
        )
    if settings:
        if settings.capabilities != reading.capabilities:
            return Preview(3, diagnostics=("stale",))
        reading = settings.with_limits(reading)
    graph = decode(reading, view)
    if any(i.blocking for i in graph.issues):
        return Preview(4, diagnostics=tuple(i.code for i in graph.issues))
    evidence = EvidenceSet.capture(
        graph,
        reading.capabilities,
        Limits(),
        permissions="read",
        policy=PublicationPolicy("inspection"),
    )
    result = plan_review(intent, baseline, graph, evidence)
    if isinstance(result, Blocked):
        return result
    if not baseline.revision and _removes(result.changes):
        return Preview(3, diagnostics=("review_required",))
    return Preview(
        0,
        Inspection(result.changes, result.dag, baseline.revision),
        tuple(i.code for i in result.admission),
    )


async def _closure(
    intent: Intent,
    baseline: Baseline,
    reader: Reader,
    settings: Settings | None,
) -> Preview:
    needs = inventory_needs(baseline.tenant)
    missing: tuple[Need, ...] = ()
    for _ in range(_MAX_ROUNDS):
        result = await _inspect(intent, baseline, reader, settings, needs)
        if isinstance(result, Preview):
            return result
        missing = result.missing
        expanded = tuple(dict.fromkeys((*needs, *missing)))
        if result.reason != "need_observation" or expanded == needs:
            return Preview(
                4 if result.reason in ("need_observation", "search_limit") else 3,
                diagnostics=tuple(
                    dict.fromkeys((result.reason, *(i.code for i in result.issues)))
                ),
                missing=missing,
            )
        needs = expanded
    return Preview(4, diagnostics=("read_budget_exhausted",), missing=missing)


async def preview(
    intent: Intent,
    baseline: Baseline,
    reader: Reader,
    *,
    settings: Settings | None = None,
) -> Preview:
    """Compile from one complete observation at a time, without storing proposals."""
    if invalid := _preflight(intent, baseline, settings):
        return invalid
    try:
        return await _closure(intent, baseline, reader, settings)
    except RefusalError as error:
        return Preview(3, diagnostics=(error.reason,))
    except _READ_FAILURES:
        return Preview(4, diagnostics=("read_failed",))
    except ExceptionGroup as errors:
        if errors.split(_READ_FAILURES)[1]:
            raise
        return Preview(4, diagnostics=("read_failed",))


def render_preview(value: Preview) -> str:
    """Report semantic decisions and symbolic operations without raw values."""
    lines: list[str] = []
    if plan := value.plan:
        lines.append("Read-only preview")
        if not plan.revision:
            lines.append("No history. Existing settings are unclaimed.")
        changes = plan.changes
        lines.append(
            f"{len(changes.protected)} protected settings, "
            f"{len(changes.impact.consumers)} consumers"
        )
        for item in changes.decisions:
            decision = item.decision
            if decision.outcome == "preserve":
                continue
            path = ".".join(t.symbol for t in item.slot.path if isinstance(t, Field))
            claim = decision.wanted or decision.previous
            origins = (
                ", ".join(f"document {o.document} line {o.line}" for o in claim.origins)
                if claim
                else ""
            )
            lines.append(
                f"{decision.outcome} {path or item.slot.facet} {origins}".rstrip()
            )
        lines.append(f"{len(plan.dag.nodes)} proposed operations")
        for ordinal, node in sorted(plan.dag.nodes.items()):
            lines.append(
                f"{ordinal} {node.candidate.operation.variant} after {node.deps}"
            )
            outputs = [
                o.output_kind for o in node.candidate.produces if isinstance(o, Bind)
            ]
            if outputs:
                lines.append(
                    "  Verify " + ", ".join(outputs) + " before dependent operations"
                )
    lines.extend(value.diagnostics)
    lines.extend(
        f"Missing {need.population} for {need.purpose}" for need in value.missing
    )
    return "\n".join(lines) + "\n"
