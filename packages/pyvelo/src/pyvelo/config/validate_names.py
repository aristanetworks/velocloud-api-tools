"""Checks on names across files: the retire list and `renamed_from`."""

from collections import defaultdict
from collections.abc import Iterator

from pyvelo.config.flatten import render_path
from pyvelo.config.load import TARGET_FILE, Documents, folder_of
from pyvelo.config.model import ResourceKey
from pyvelo.config.plan import resource_order
from pyvelo.config.problems import Problem


def _retire_problems(documents: Documents) -> Iterator[Problem]:
    for key in sorted(documents.target.retire.keys(), key=resource_order):
        file = documents.files.get(key)
        if file is not None:
            location = render_path(("retire", folder_of(key.kind).name))
            yield Problem(
                TARGET_FILE, location, f"retired and still in {file}; remove one"
            )


def _rename_problems(documents: Documents) -> Iterator[Problem]:
    renamed_to: defaultdict[ResourceKey, list[str]] = defaultdict(list)
    for key, resource in documents.resources():
        if resource.renamed_from is not None:
            renamed_to[ResourceKey(key.kind, resource.renamed_from)].append(key.name)
    retired = documents.target.retire.keys()
    for key, resource in documents.resources():
        old = resource.renamed_from
        if old is None:
            continue
        old_key = ResourceKey(key.kind, old)
        stated = documents.get(old_key)
        if old == key.name:
            message = "renamed_from is the resource's own name"
        elif stated is not None and stated.renamed_from is not None:
            message = (
                f"{old} is itself renamed from {stated.renamed_from};"
                " rename one step per change"
            )
        elif stated is not None:
            message = (
                f"{documents.files.get(old_key)} still states {old};"
                " remove it or drop renamed_from"
            )
        elif len(names := renamed_to[old_key]) > 1:
            message = f"{old} is renamed to both {' and '.join(sorted(names))}"
        elif old_key in retired:
            message = f"{old} is on the retire list"
        else:
            continue
        yield Problem(documents.files.get(key), "renamed_from", message)


def name_problems(documents: Documents) -> Iterator[Problem]:
    """Retire-list and rename problems across *documents*."""
    yield from _retire_problems(documents)
    yield from _rename_problems(documents)
