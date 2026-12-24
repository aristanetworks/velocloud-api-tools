"""A state folder's rename of one key: its refusals and the journal a stop leaves.

journal = renaming.yaml, written before a rename moves any file, removed after.
"""

from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Final

from pyvelo.manage.model import ResourceKey
from pyvelo.manage.state import Completion, ModuleKey
from pyvelo.manage.state_text import parsed, renaming_of

JOURNAL: Final = "renaming.yaml"
"""The journal's file name, in the target's folder."""


def refuse_rename(
    old: ResourceKey, new: ResourceKey, lines: Mapping[ResourceKey, int | None]
) -> None:
    """Raise `ValueError` when *old* cannot become *new* under the ids *lines*."""
    refusals = (
        (old.kind != new.kind, "a rename keeps the kind"),
        (old not in lines, f"{old.label} has no ids line"),
        (new in lines, f"{new.label} already has an ids line"),
    )
    for refused, reason in refusals:
        if refused:
            message = f"{old.label} cannot become {new.label}: {reason}"
            raise ValueError(message)


def stopped_rename_leftover(
    home: Path, root: Path, lines: Mapping[ResourceKey, int | None]
) -> ResourceKey | None:
    """The key a stopped rename left behind, the one `ids.yaml` does not keep."""
    journal = home / JOURNAL
    if not journal.exists():
        return None
    renaming = parsed(
        journal.read_text(encoding="utf-8"),
        PurePosixPath(journal.relative_to(root)),
        renaming_of,
    )
    return renaming.new if renaming.old in lines else renaming.old


def moved_completions(
    completed: Mapping[ModuleKey, Completion], old: ResourceKey, new: ResourceKey
) -> dict[ModuleKey, Completion]:
    """*old*'s completed lines, under *new*."""
    return {
        ModuleKey(new, m.module): c for m, c in completed.items() if m.resource == old
    }
