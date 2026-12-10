from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Literal

from pyvelo.engine.json import Json
from pyvelo.engine.paths import Path
from pyvelo.engine.records import DocumentError, Note

type Severity = Literal["refusal", "warning", "note"]

_NO_DATA: Mapping[str, Json] = MappingProxyType({})
_WARNINGS = frozenset({"ref_row_disagrees", "default_replaces_profile"})


@dataclass(frozen=True, slots=True)
class Finding:
    unit: Path
    path: Path
    rule: str
    severity: Severity
    data: Mapping[str, Json] = field(default=_NO_DATA)
    refused_if_stated: bool = field(default=False, compare=False, repr=False)

    @property
    def names(self) -> tuple[str, ...]:
        held = self.data.get("names")
        return tuple(str(n) for n in held) if isinstance(held, list) else ()


def of_note(unit: Path, note: Note) -> Finding:
    severity: Severity = "warning" if note.rule in _WARNINGS else "note"
    data: dict[str, Json] = {"names": list(note.names)} if note.names else {}
    if note.why:
        data["why"] = note.why
    return Finding(unit, note.path, note.rule, severity, data)


def of_error(unit: Path, error: DocumentError) -> Finding:
    return Finding(unit, error.path, error.rule, "refusal", dict(error.data))


def refusals(fs: Iterable[Finding]) -> tuple[Finding, ...]:
    return tuple(f for f in fs if f.severity == "refusal")


class PlanRefused(Exception):  # noqa: N818 (a plan that is refused, not an error in it)
    findings: tuple[Finding, ...]

    def __init__(self, findings: Iterable[Finding]) -> None:
        self.findings = tuple(findings)
        super().__init__(", ".join(f.rule for f in self.findings))
