"""Source coordinates and structured diagnostics without input bodies."""

from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Literal

from pyvelo.config.compiler.keys import Address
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
    "invalid_observation",
    "association_mismatch",
    "unresolved_reference",
    "unsupported_relation",
    "replaced",
    "missing_bound",
    "uncertain_create",
    "review_required",
    "no_custody",
    "name_collision",
    "tenant_mismatch",
    "retired",
    "ambiguous_binding",
    "invalid_constructor",
    "group_budget",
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
