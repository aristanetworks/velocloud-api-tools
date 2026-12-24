"""Checks on names across files: the lists in target.yaml and `renamed_from`."""

from collections import defaultdict
from collections.abc import Iterator

from pyvelo.manage.flatten import render_path
from pyvelo.manage.load import TARGET_FILE, Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.common import rename_message
from pyvelo.manage.model.target import LIST_FIELDS
from pyvelo.manage.plan import resource_order
from pyvelo.manage.problems import Problem


def _list_problems(documents: Documents) -> Iterator[Problem]:
    lists = documents.target.lists()
    for name, keys in lists.items():
        for key in sorted(keys, key=resource_order):
            if (file := documents.files.get(key)) is not None:
                yield Problem(
                    TARGET_FILE,
                    render_path((name, LIST_FIELDS[key.kind].name)),
                    f"listed under {name} and still in {file}; remove one",
                )
    for key in sorted(frozenset.intersection(*lists.values()), key=resource_order):
        yield Problem(
            TARGET_FILE,
            render_path(("stop_managing", LIST_FIELDS[key.kind].name, key.name)),
            f"listed under both {' and '.join(lists)}; remove one",
        )


def _rename_problems(documents: Documents) -> Iterator[Problem]:
    renamed_to = defaultdict[ResourceKey, list[str]](list)
    renames = tuple(documents.renames())
    for new, old in renames:
        renamed_to[old].append(new.name)
    lists = documents.target.lists()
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
            listed = next((name for name, keys in lists.items() if old in keys), None)
            if listed is None:
                continue
            message = f"{old.name} is on the {listed} list; remove one"
        yield Problem(documents.files[new], "renamed_from", message)


def name_problems(documents: Documents) -> Iterator[Problem]:
    """List and rename problems across *documents*."""
    yield from _list_problems(documents)
    yield from _rename_problems(documents)
