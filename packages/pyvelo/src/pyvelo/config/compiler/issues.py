"""Source coordinates and structured diagnostics without input bodies."""

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Literal

from pyvelo.config.compiler.keys import Address, Slot
from pyvelo.config.yaml import YamlPath

type IssueCode = Literal[
    "target_count",
    "duplicate_part",
    "disagreement",
    "missing_target",
    "lifecycle_conflict",
    "authority_conflict",
    "incomplete_authority",
    "position_conflict",
    "manifest_mismatch",
    "unstable_population",
    "incomplete_coverage",
    "read_failed",
    "read_budget_exhausted",
    "invalid_observation",
    "association_mismatch",
    "unresolved_reference",
    "unsupported_relation",
    "replaced",
    "missing_bound",
    "uncertain_create",
    "pending_effect",
    "partial_effect",
    "review_required",
    "stale",
    "no_custody",
    "name_collision",
    "tenant_mismatch",
    "retired",
    "ambiguous_binding",
    "invalid_constructor",
    "group_budget",
    "unknown_group_limit",
    "unsafe_loss",
    "missing_projection",
    "unsupported_change",
    "need_observation",
    "unsupported_transition",
    "blocked_by_policy",
    "invalid_final",
    "invalid_dag",
    "missing_dependency",
    "invalid_claim",
]


@dataclass(frozen=True, slots=True)
class Origin:
    """One contribution's exact position in a stream."""

    file: PurePosixPath
    document: int
    line: int
    column: int
    source_path: YamlPath
    part: str


def origins(values: Iterable[Origin]) -> tuple[Origin, ...]:
    """Deduplicate and order witnesses by their original positions."""
    return tuple(
        sorted(set(values), key=lambda o: (o.file, o.document, o.line, o.column))
    )


@dataclass(frozen=True, slots=True)
class _ReadingKey:
    revision: int
    ordinal: int

    def __post_init__(self) -> None:
        if any(type(n) is not int or n < 0 for n in (self.revision, self.ordinal)):
            raise ValueError("Reading keys require nonnegative integer coordinates")


@dataclass(frozen=True, slots=True)
class EvidenceId(_ReadingKey):
    """A witness in a specific reading."""


@dataclass(frozen=True, slots=True)
class ProofId(_ReadingKey):
    """A certificate in a specific reading."""


@dataclass(frozen=True, slots=True)
class Issue:
    """An attributed limitation on a set of settings."""

    code: IssueCode
    addresses: tuple[Address, ...]
    evidence_ids: tuple[EvidenceId, ...]
    origins: tuple[Origin, ...]
    blocking: bool = True
    slots: tuple[Slot, ...] = ()

    @property
    def reason(
        self,
    ) -> Literal[
        "need_observation",
        "unsupported_transition",
        "invalid_final",
        "blocked_by_policy",
    ]:
        """Classify a blocking diagnostic at its declaration boundary."""
        match self.code:
            case (
                "need_observation"
                | "incomplete_coverage"
                | "missing_projection"
                | "read_failed"
                | "read_budget_exhausted"
                | "unstable_population"
                | "invalid_observation"
                | "unknown_group_limit"
            ):
                return "need_observation"
            case (
                "unsupported_transition" | "unsupported_change" | "unsupported_relation"
            ):
                return "unsupported_transition"
            case (
                "invalid_final"
                | "invalid_constructor"
                | "group_budget"
                | "name_collision"
                | "position_conflict"
                | "disagreement"
            ):
                return "invalid_final"
            case _:
                return "blocked_by_policy"
