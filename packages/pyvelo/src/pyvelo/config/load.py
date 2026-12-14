"""Reading a directory of configuration files into typed resources."""

import os
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from pydantic import BaseModel, ValidationError

from pyvelo.config.flatten import FieldPath, parse_path, render_path
from pyvelo.config.model import (
    AddressGroup,
    Edge,
    Profile,
    Resource,
    ResourceKey,
    Target,
)
from pyvelo.config.ownership import Kind
from pyvelo.config.problems import DocumentError, Problem
from pyvelo.config.yaml import load_yaml
from pyvelo.core.json import Json

_TARGET = PurePosixPath("target.yaml")
_FOLDERS: dict[tuple[str, ...], Kind] = {
    ("profiles",): "Profile",
    ("edges",): "Edge",
    ("objects", "address-groups"): "AddressGroup",
}
_MISPLACED = (
    "YAML files belong in target.yaml, profiles/, edges/ or objects/address-groups/"
)
_MODELS: dict[str, type[BaseModel]] = {
    "Target": Target,
    "AddressGroup": AddressGroup,
    "Profile": Profile,
    "Edge": Edge,
}


@dataclass(frozen=True)
class Documents:
    """Every resource found under a documents root, with the file each came from."""

    target: Target
    address_groups: Mapping[str, AddressGroup]
    profiles: Mapping[str, Profile]
    edges: Mapping[str, Edge]
    files: Mapping[ResourceKey, PurePosixPath]

    def _groups(self) -> dict[Kind, Mapping[str, Resource]]:
        return {
            "AddressGroup": self.address_groups,
            "Profile": self.profiles,
            "Edge": self.edges,
        }

    def resources(self) -> Iterator[tuple[ResourceKey, Resource]]:
        """Every resource with its key."""
        for kind, group in self._groups().items():
            for name, resource in group.items():
                yield ResourceKey(kind, name), resource

    def get(self, key: ResourceKey) -> Resource | None:
        """The resource under *key*, or None."""
        return self._groups()[key.kind].get(key.name)


def _yaml_files(root: Path) -> Iterator[PurePosixPath]:
    for directory, subdirectories, names in os.walk(root):
        subdirectories[:] = sorted(d for d in subdirectories if not d.startswith("."))
        for name in sorted(names):
            if name.lower().endswith((".yaml", ".yml")):
                path = Path(directory, name).relative_to(root)
                yield PurePosixPath(*path.parts)


_VALUE_ERROR = "Value error, "


def _split(line: str) -> tuple[FieldPath, str]:
    start = line.find(": ")
    while start != -1:
        try:
            return parse_path(line[:start]), line[start + 2 :]
        except ValueError:
            start = line.find(": ", start + 1)
    return (), line


def validation_problems(
    error: ValidationError, file: PurePosixPath | None
) -> list[Problem]:
    """One problem per message in *error*, at its field path."""
    problems: list[Problem] = []
    for item in error.errors(include_url=False):
        loc = tuple(str(part) for part in item["loc"])
        message = item["msg"]
        if item["type"] != "value_error":
            problems.append(Problem(file, render_path(loc), message))
            continue
        message = message.removeprefix(_VALUE_ERROR)
        for line in message.split("\n"):
            path, text = _split(line)
            problems.append(Problem(file, render_path((*loc, *path)), text))
    return problems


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
    return data


def _read(root: Path, file: PurePosixPath, problems: list[Problem]) -> BaseModel | None:
    folder_kind = _FOLDERS.get(file.parts[:-1])
    if file != _TARGET and folder_kind is None:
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
    if isinstance(name, str) and file != _TARGET and name != file.stem:
        message = f"must equal the file name {file.stem!r}, found {name!r}"
        problems.append(Problem(file, "name", message))
    try:
        return _MODELS[expected].model_validate(data)
    except ValidationError as error:
        problems.extend(validation_problems(error, file))
        return None


def load_documents(root: Path) -> Documents:
    """Load every file under *root*; raises DocumentError listing all problems."""
    problems: list[Problem] = []
    target: Target | None = None
    resources: dict[ResourceKey, Resource] = {}
    files: dict[ResourceKey, PurePosixPath] = {}
    first_by_folded: dict[tuple[str, str], PurePosixPath] = {}
    for file in _yaml_files(root):
        if file.suffix != ".yaml":
            problems.append(Problem(file, "", "use the .yaml extension"))
            continue
        resource = _read(root, file, problems)
        if isinstance(resource, Target):
            target = resource
        elif isinstance(resource, AddressGroup | Profile | Edge):
            key = ResourceKey(resource.kind, resource.name)
            folded = (key.kind, key.name.casefold())
            if folded in first_by_folded:
                message = (
                    f"{key.name!r} differs only in case from {first_by_folded[folded]}"
                )
                problems.append(Problem(file, "name", message))
                continue
            first_by_folded[folded] = file
            resources[key] = resource
            files[key] = file
    if not (root / _TARGET).is_file() and not any(p.file == _TARGET for p in problems):
        problems.append(Problem(_TARGET, "", "file is missing"))
    if problems or target is None:
        raise DocumentError(tuple(problems))
    return Documents(
        target=target,
        address_groups={
            k.name: r for k, r in resources.items() if isinstance(r, AddressGroup)
        },
        profiles={k.name: r for k, r in resources.items() if isinstance(r, Profile)},
        edges={k.name: r for k, r in resources.items() if isinstance(r, Edge)},
        files=files,
    )
