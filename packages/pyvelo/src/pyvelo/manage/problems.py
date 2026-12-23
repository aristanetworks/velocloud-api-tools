"""Problems found in configuration files."""

from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import final, override


@dataclass(frozen=True)
class Problem:
    """One thing wrong in one file, or in the set of files."""

    file: PurePosixPath | None
    location: str
    message: str

    @override
    def __str__(self) -> str:
        """One line: file:location: message."""
        where = ":".join(part for part in (str(self.file or ""), self.location) if part)
        return f"{where}: {self.message}" if where else self.message


@final
class DocumentError(Exception):
    """Configuration files that could not be loaded, with every problem found."""

    problems: tuple[Problem, ...]

    def __init__(self, problems: tuple[Problem, ...]) -> None:
        """Hold *problems*; the message is one line per problem."""
        super().__init__("\n".join(str(problem) for problem in problems))
        self.problems = problems
