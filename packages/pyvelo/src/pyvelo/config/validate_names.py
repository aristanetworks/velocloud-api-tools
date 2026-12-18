"""Checks on names across files: the retire list and `renamed_from`."""

from collections import defaultdict
from collections.abc import Iterator

from pyvelo.config.flatten import render_path
from pyvelo.config.load import TARGET_FILE, Documents
from pyvelo.config.model import ResourceKey
from pyvelo.config.model.common import rename_message
from pyvelo.config.model.target import RETIRE_FIELDS
from pyvelo.config.plan import resource_order
from pyvelo.config.problems import Problem


def _retire_problems(documents: Documents) -> Iterator[Problem]:
    for key in sorted(documents.target.retire.keys(), key=resource_order):
        file = documents.files.get(key)
        if file is not None:
            location = render_path(("retire", RETIRE_FIELDS[key.kind]))
            yield Problem(
                TARGET_FILE, location, f"retired and still in {file}; remove one"
            )


def _rename_problems(documents: Documents) -> Iterator[Problem]:
    renamed_to = defaultdict[ResourceKey, list[str]](list)
    renames = tuple(documents.renames())
    for new, old in renames:
        renamed_to[old].append(new.name)
    retired = documents.target.retire.keys()
    for new, old in renames:
        stated = documents.get(old)
        if (
            old != new
            and stated is not None
            and stated.renamed_from not in {None, old.name}
        ):
            message = (
                f"{old.name} is itself renamed from {stated.renamed_from};"
                " rename one step per change"
            )
        elif (
            message := rename_message(
                new.name,
                old.name,
                stated_in=None if stated is None else str(documents.files[old]),
                renamed_to=renamed_to[old],
            )
        ) is None:
            if old not in retired:
                continue
            message = f"{old.name} is on the retire list; remove one"
        yield Problem(documents.files[new], "renamed_from", message)


def name_problems(documents: Documents) -> Iterator[Problem]:
    """Retire-list and rename problems across *documents*."""
    yield from _retire_problems(documents)
    yield from _rename_problems(documents)
