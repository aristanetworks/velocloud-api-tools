"""Reading a directory of configuration files into typed resources."""

import os
from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath
from typing import Final, NamedTuple, Self

from pydantic import ValidationError

from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.manage.file_names import document_stems, told_file_names
from pyvelo.manage.flatten import FieldPath, render_path
from pyvelo.manage.model import (
    RESOURCES,
    AddressGroup,
    Edge,
    Profile,
    Resource,
    ResourceKey,
    ServiceGroup,
    Target,
)
from pyvelo.manage.model.common import PROBLEMS, FieldProblem, is_union_tag
from pyvelo.manage.model_path import without_tags
from pyvelo.manage.ownership import Kind
from pyvelo.manage.problems import DocumentError, Problem
from pyvelo.manage.yaml import load_yaml

TARGET_FILE: Final = PurePosixPath("target.yaml")
"""The target file, under the root."""
_FOLDERS: dict[Kind, PurePosixPath] = {
    "Profile": PurePosixPath("profiles"),
    "Edge": PurePosixPath("edges"),
    "AddressGroup": PurePosixPath("objects/address-groups"),
    "ServiceGroup": PurePosixPath("objects/service-groups"),
}
_KINDS: dict[tuple[str, ...], Kind] = {
    folder.parts: kind for kind, folder in _FOLDERS.items()
}


def folder_of(kind: Kind) -> PurePosixPath:
    """The folder of the documents of *kind*, under the root."""
    return _FOLDERS[kind]


class DocumentFiles(NamedTuple):
    """The files a document may be in, under the root."""

    plain: PurePosixPath
    hashed: PurePosixPath
    """For when another document has the plain one."""


def document_files(key: ResourceKey) -> DocumentFiles:
    """The files the document of *key* may be in."""
    folder = folder_of(key.kind)
    return DocumentFiles(
        *(folder / f"{stem}.yaml" for stem in document_stems(key.name))
    )


_MISPLACED = (
    "YAML files belong in target.yaml, profiles/, edges/, objects/address-groups/"
    " or objects/service-groups/"
)

_EMPTY_KEY = "the key is empty; give a value or leave the key out"
_EMPTY_ITEM = "the list item is empty; give a value or remove the item"

_NOT_STATED: Final[Mapping[str, str]] = {
    "advertise": "not stated; write advertise: true or advertise: false",
}
"""What to say of a missing field with no default, by field name."""


class StatedRename(NamedTuple):
    """A resource the files state with `renamed_from`."""

    new: ResourceKey
    """The key the files state it under."""
    old: ResourceKey
    """The key its `renamed_from` names."""


@dataclass(frozen=True)
class Documents:
    """Every resource found under a documents root, with the file each came from."""

    target: Target
    address_groups: Mapping[str, AddressGroup]
    service_groups: Mapping[str, ServiceGroup]
    profiles: Mapping[str, Profile]
    edges: Mapping[str, Edge]
    files: Mapping[ResourceKey, PurePosixPath]

    @classmethod
    def of(
        cls,
        target: Target,
        resources: Mapping[ResourceKey, Resource],
        files: Mapping[ResourceKey, PurePosixPath],
    ) -> Self:
        """*resources*, sorted by kind."""
        return cls(
            target=target,
            address_groups=_of_kind(resources, AddressGroup),
            service_groups=_of_kind(resources, ServiceGroup),
            profiles=_of_kind(resources, Profile),
            edges=_of_kind(resources, Edge),
            files=files,
        )

    def _groups(self) -> dict[Kind, Mapping[str, Resource]]:
        return {
            "AddressGroup": self.address_groups,
            "ServiceGroup": self.service_groups,
            "Profile": self.profiles,
            "Edge": self.edges,
        }

    def resources(self) -> Iterator[tuple[ResourceKey, Resource]]:
        """Every resource with its key."""
        for kind, group in self._groups().items():
            for name, resource in group.items():
                yield ResourceKey(kind, name), resource

    def renames(self) -> Iterator[StatedRename]:
        """Each resource stating `renamed_from`, with the key it names."""
        for key, resource in self.resources():
            if resource.renamed_from is not None:
                yield StatedRename(key, ResourceKey(key.kind, resource.renamed_from))

    def get(self, key: ResourceKey) -> Resource | None:
        """The resource under *key*, or None."""
        return self._groups()[key.kind].get(key.name)

    def without(self, keys: Collection[ResourceKey]) -> Self:
        """These documents less the resources under *keys*."""

        def kept[V](kind: Kind, group: Mapping[str, V]) -> dict[str, V]:
            return {n: v for n, v in group.items() if ResourceKey(kind, n) not in keys}

        return replace(
            self,
            address_groups=kept("AddressGroup", self.address_groups),
            service_groups=kept("ServiceGroup", self.service_groups),
            profiles=kept("Profile", self.profiles),
            edges=kept("Edge", self.edges),
            files={k: f for k, f in self.files.items() if k not in keys},
        )

    def resource_names(
        self, extra: Iterable[ResourceKey] = ()
    ) -> dict[Kind, frozenset[str]]:
        """The names of the files' resources and of *extra*, by kind."""
        keys = [*(key for key, _ in self.resources()), *extra]
        return {
            kind: frozenset(k.name for k in keys if k.kind == kind)
            for kind in RESOURCES
            if any(k.kind == kind for k in keys)
        }


def _yaml_files(root: Path) -> Iterator[PurePosixPath]:
    for directory, subdirectories, names in os.walk(root):
        subdirectories[:] = sorted(d for d in subdirectories if not d.startswith("."))
        for name in sorted(names):
            if name.lower().endswith((".yaml", ".yml")):
                path = Path(directory, name).relative_to(root)
                yield PurePosixPath(*path.parts)


def field_problems(
    error: ValidationError, annotation: object
) -> Iterator[FieldProblem]:
    """Each message in *error*, with the field path it is about.

    *annotation* is that of the value refused, or object where it is not known.
    """
    for item in error.errors(include_url=False):
        parts = tuple(str(part) for part in item["loc"] if not is_union_tag(part))
        loc = without_tags(annotation, parts)
        if item["type"] == PROBLEMS:
            pairs: tuple[FieldProblem, ...] = item.get("ctx", {})["problems"]
            yield from (((*loc, *path), message) for path, message in pairs)
        elif item["type"] == "value_error":
            yield loc, item["msg"].removeprefix("Value error, ")
        elif item["type"] == "missing":
            yield loc, _NOT_STATED.get(loc[-1], item["msg"])
        else:
            yield loc, item["msg"]


def validation_problems(
    error: ValidationError, file: PurePosixPath | None, annotation: object
) -> list[Problem]:
    """One problem per message in *error*, on a value annotated *annotation*."""
    return [
        Problem(file, render_path(path), message)
        for path, message in field_problems(error, annotation)
    ]


def _empty(value: Json, path: FieldPath) -> Iterator[FieldProblem]:
    if is_dict(value):
        # A YAML key can be a number, such as 100.
        items = [(str(key), item, _EMPTY_KEY) for key, item in value.items()]
    elif is_list(value):
        items = [(str(at), item, _EMPTY_ITEM) for at, item in enumerate(value)]
    else:
        return
    for key, item, message in items:
        if item is None:
            yield (*path, key), message
        else:
            yield from _empty(item, (*path, key))


def empty_values(document: Json) -> list[FieldProblem]:
    """Each key or list item *document* states with no value, which files never do."""
    return list(_empty(document, ()))


def _mapping(
    root: Path, file: PurePosixPath, problems: list[Problem]
) -> dict[str, Json] | None:
    try:
        data = load_yaml((root / file).read_text(encoding="utf-8"), file)
    except DocumentError as error:
        problems.extend(error.problems)
        return None
    except (OSError, UnicodeDecodeError) as error:
        problems.append(Problem(file, "", f"cannot read file: {error}"))
        return None
    if not isinstance(data, dict):
        problems.append(Problem(file, "", "a file holds one mapping"))
        return None
    if empty := empty_values(data):
        problems.extend(Problem(file, render_path(p), m) for p, m in empty)
        return None
    return data


def _misfiled(name: str, file: PurePosixPath) -> Iterator[Problem]:
    """The problem of a *file* not named for *name*; none when no file can be."""
    try:
        stems = document_stems(name)
    except UnicodeEncodeError:
        return  # The model refuses such a name.
    if file.stem not in stems:
        message = (
            f"{name!r} belongs in {told_file_names(name)};"
            f" found in {file.name}; rename the file or change the name"
        )
        yield Problem(file, "name", message)


def _read(
    root: Path, file: PurePosixPath, problems: list[Problem]
) -> Target | Resource | None:
    folder_kind = _KINDS.get(file.parts[:-1])
    if file != TARGET_FILE and folder_kind is None:
        problems.append(Problem(file, "", _MISPLACED))
        return None
    data = _mapping(root, file, problems)
    if data is None:
        return None
    expected = folder_kind or "Target"
    if data.get("kind") != expected:
        found = data.get("kind")
        problems.append(
            Problem(file, "kind", f"expected {expected!r} here, found {found!r}")
        )
        return None
    name = data.get("name")
    if isinstance(name, str) and folder_kind:
        problems.extend(_misfiled(name, file))
    model = Target if folder_kind is None else RESOURCES[folder_kind]
    try:
        return model.model_validate(data)
    except ValidationError as error:
        problems.extend(validation_problems(error, file, model))
        return None


def _of_kind[R: Resource](
    found: Mapping[ResourceKey, Resource], model: type[R]
) -> dict[str, R]:
    return {key.name: r for key, r in found.items() if isinstance(r, model)}


def load_documents(root: Path) -> Documents:
    """Load every file under *root*; raises DocumentError listing all problems."""
    problems: list[Problem] = []
    target: Target | None = None
    found: dict[ResourceKey, Resource] = {}
    files: dict[ResourceKey, PurePosixPath] = {}
    first_by_folded: dict[tuple[str, str], PurePosixPath] = {}
    for file in _yaml_files(root):
        if file.suffix != ".yaml":
            problems.append(Problem(file, "", "use the .yaml extension"))
            continue
        resource = _read(root, file, problems)
        if isinstance(resource, Target):
            target = resource
        elif resource is not None:
            key = ResourceKey(resource.kind, resource.name)
            folded = (key.kind, key.name.casefold())
            if folded in first_by_folded:
                first = first_by_folded[folded]
                message = (
                    f"{key.name!r} is in {first} already"
                    if key in found
                    else f"{key.name!r} differs only in case from {first}"
                )
                problems.append(Problem(file, "name", message))
                continue
            first_by_folded[folded] = file
            found[key] = resource
            files[key] = file
    if not (root / TARGET_FILE).is_file() and not any(
        p.file == TARGET_FILE for p in problems
    ):
        problems.append(Problem(TARGET_FILE, "", "file is missing"))
    if problems or target is None:
        raise DocumentError(tuple(problems))
    return Documents.of(target, found, files)
