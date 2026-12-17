"""Writing edits into a hand-written YAML file, keeping the rest of the file."""

import os
import stat
import tempfile
from collections.abc import Mapping
from io import StringIO
from pathlib import Path, PurePosixPath

from pydantic import BaseModel, ValidationError
from ruamel.yaml import YAML

from pyvelo.config.flatten import FieldPath, flatten, render_path
from pyvelo.config.load import validation_problems
from pyvelo.config.model_path import PathRefused
from pyvelo.config.problems import DocumentError
from pyvelo.config.yaml import load_yaml
from pyvelo.config.yaml_edit import apply_edits
from pyvelo.core.json import ABSENT, Value, is_dict, same_json


class WriteRefused(Exception):  # noqa: N818 (a refusal, not a failure)
    """A YAML file left as it was, with the field paths the refusal concerns."""

    file: Path
    paths: tuple[FieldPath, ...]
    reason: str

    def __init__(self, file: Path, paths: tuple[FieldPath, ...], reason: str) -> None:
        """Name *file*, *paths* and the reason."""
        named = ", ".join(render_path(path) for path in paths)
        super().__init__(f"{file}: {named}: {reason}" if named else f"{file}: {reason}")
        self.file = file
        self.paths = paths
        self.reason = reason


def _yaml() -> YAML:
    yaml = YAML()
    yaml.preserve_quotes = True
    yaml.indent(mapping=2, sequence=4, offset=2)
    yaml.width = 4096
    return yaml


def edited_text(
    text: str, model: type[BaseModel], edits: Mapping[FieldPath, Value]
) -> str:
    """*text* with *edits* made; comments, quotes and flow style elsewhere kept."""
    yaml = _yaml()
    root: object = yaml.load(text)
    if not isinstance(root, dict):
        raise PathRefused((), "the document is not a mapping")
    apply_edits(root, model, edits)
    stream = StringIO()
    yaml.dump(root, stream)
    return stream.getvalue()


def write_yaml(
    file: Path, model: type[BaseModel], edits: Mapping[FieldPath, Value]
) -> None:
    """Make *edits* in *file*; raises WriteRefused unless it reads back as intended.

    The edited text goes to a temporary file in the same folder, which is read
    with the strict loader and *model*. It replaces *file* only when its model
    values equal those of the file as written with *edits* made.
    """
    text = file.read_text(encoding="utf-8")
    intended = _as_written(text, file)
    if _comment_lines(edited_text(text, model, {})) != _comment_lines(text):
        reason = "ruamel.yaml would drop a comment line of this file; edit it by hand"
        raise WriteRefused(file, tuple(edits), reason)
    try:
        apply_edits(intended, model, edits)
        new_text = edited_text(text, model, edits)
    except PathRefused as error:
        raise WriteRefused(file, (error.path,), error.reason) from error
    expected = _validated(file, model, intended, tuple(edits))
    descriptor, temporary = tempfile.mkstemp(dir=file.parent, prefix=".", suffix=".tmp")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(new_text)
        written = Path(temporary)
        actual = _validated(file, model, _read_back(written, file), tuple(edits))
        differ = _differing(flatten(expected).leaves, flatten(actual).leaves)
        if differ:
            raise WriteRefused(file, differ, "the written file reads back otherwise")
        written.chmod(stat.S_IMODE(file.stat().st_mode))
        written.replace(file)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _comment_lines(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.lstrip().startswith("#")]


def _as_written(text: str, file: Path) -> dict[str, object]:
    try:
        document = load_yaml(text, PurePosixPath(file.name))
    except DocumentError as error:
        raise WriteRefused(file, (), f"the file does not load: {error}") from error
    if not is_dict(document):
        raise WriteRefused(file, (), "the document is not a mapping")
    return {**document}


def _read_back(written: Path, file: Path) -> object:
    try:
        return load_yaml(written.read_text(encoding="utf-8"), PurePosixPath(file.name))
    except DocumentError as error:
        reason = f"the written file does not load: {error}"
        raise WriteRefused(file, (), reason) from error


def _validated(
    file: Path,
    model: type[BaseModel],
    document: object,
    paths: tuple[FieldPath, ...],
) -> BaseModel:
    try:
        return model.model_validate(document)
    except ValidationError as error:
        problems = validation_problems(error, PurePosixPath(file.name))
        reason = "; ".join(f"{p.location}: {p.message}" for p in problems)
        raise WriteRefused(file, paths, f"invalid with the edits: {reason}") from error


def _differing(
    expected: Mapping[FieldPath, object], actual: Mapping[FieldPath, object]
) -> tuple[FieldPath, ...]:
    paths = sorted(expected.keys() | actual.keys())
    return tuple(
        p
        for p in paths
        if not same_json(expected.get(p, ABSENT), actual.get(p, ABSENT))
    )
