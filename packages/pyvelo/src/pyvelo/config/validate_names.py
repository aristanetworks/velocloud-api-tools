"""Checks on names across files: the retire list and `renamed_from`."""

from collections import defaultdict
from collections.abc import Iterator, Sequence

from pyvelo.config.flatten import render_path
from pyvelo.config.load import TARGET_FILE, Documents
from pyvelo.config.model import ResourceKey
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


def _listed(names: Sequence[str]) -> str:
    *rest, last = sorted(names)
    return (
        f"both {rest[0]} and {last}"
        if len(rest) == 1
        else f"{', '.join(rest)} and {last}"
    )


def _rename_problems(documents: Documents) -> Iterator[Problem]:
    renamed_to = defaultdict[ResourceKey, list[str]](list)
    renames = tuple(documents.renames())
    for new, old in renames:
        renamed_to[old].append(new.name)
    retired = documents.target.retire.keys()
    for new, old in renames:
        stated = documents.get(old)
        if old == new:
            message = "renamed_from is the resource's own name; drop renamed_from"
        elif stated is not None and stated.renamed_from not in {None, old.name}:
            message = (
                f"{old.name} is itself renamed from {stated.renamed_from};"
                " rename one step per change"
            )
        elif stated is not None:
            message = (
                f"{documents.files[old]} still states {old.name};"
                " remove it or drop renamed_from"
            )
        elif len(names := renamed_to[old]) > 1:
            message = f"{old.name} is renamed to {_listed(names)}"
        elif old in retired:
            message = f"{old.name} is on the retire list; remove one"
        else:
            continue
        yield Problem(documents.files[new], "renamed_from", message)


def name_problems(documents: Documents) -> Iterator[Problem]:
    """Retire-list and rename problems across *documents*."""
    yield from _retire_problems(documents)
    yield from _rename_problems(documents)
