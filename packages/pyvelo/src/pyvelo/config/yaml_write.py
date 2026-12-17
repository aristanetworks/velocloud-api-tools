"""Writing edits into a hand-written YAML file, keeping the rest of the file."""

import os
import stat
import tempfile
from collections import Counter
from collections.abc import Mapping, Sequence
from io import StringIO
from pathlib import Path, PurePosixPath

from pydantic import BaseModel, ValidationError
from ruamel.yaml import YAML

from pyvelo.config.flatten import FieldPath, flatten, render_path
from pyvelo.config.load import validation_problems
from pyvelo.config.model_path import PathRefused
from pyvelo.config.problems import DocumentError
from pyvelo.config.yaml import load_yaml
from pyvelo.config.yaml_check import intended, misplaced
from pyvelo.config.yaml_edit import apply_edits, edited_spans
from pyvelo.core.json import Json, Value, is_dict

_DROPS = "ruamel.yaml would drop a comment line of this file; edit it by hand"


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
    """Make *edits* in *file*; raises WriteRefused unless it reads back as intended."""
    replace_text(file, checked_text(file, model, edits))


def read_document(file: Path) -> dict[str, Json]:
    """*file*'s document as written; raises WriteRefused if it does not load."""
    return _as_written(file.read_text(encoding="utf-8"), file)


def checked_text(
    file: Path, model: type[BaseModel], edits: Mapping[FieldPath, Value]
) -> str:
    """*file*'s text with *edits* made; raises WriteRefused unless it reads back so.

    The edited text is read with the strict loader and *model*. It is returned
    only when every leaf holds the file's value with *edits* made, and no comment
    line outside the edited nodes is lost.
    """
    text = file.read_text(encoding="utf-8")
    paths = tuple(edits)
    as_written = _as_written(text, file)
    before = flatten(_validated(file, model, as_written, (), "as written")).leaves
    if _comment_lines(edited_text(text, model, {})) != _comment_lines(text):
        raise WriteRefused(file, paths, _DROPS)
    try:
        new_text = edited_text(text, model, edits)
        kept = _comment_lines(text, outside=_spans(text, model, edits))
        wanted = intended(model, as_written, edits)
    except PathRefused as error:
        raise WriteRefused(file, (error.path,), error.reason) from error
    if Counter(kept) - Counter(_comment_lines(new_text)):
        raise WriteRefused(file, paths, _DROPS)
    after = _validated(file, model, _read_back(new_text, file), paths, "with the edits")
    expected = flatten(_validated(file, model, wanted, paths, "with the edits"))
    wrong = misplaced(model, before, expected.leaves, flatten(after).leaves, edits)
    if wrong:
        raise WriteRefused(file, wrong, "the written file reads back otherwise")
    return new_text


def replace_text(file: Path, text: str, *, moved_to: Path | None = None) -> None:
    """Replace *file* with *text* by way of a temporary file, keeping its mode.

    With *moved_to*, the text is written there and *file* is then removed.
    """
    target = file if moved_to is None else moved_to
    descriptor, name = tempfile.mkstemp(dir=target.parent, prefix=".", suffix=".tmp")
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(text)
        temporary.chmod(stat.S_IMODE(file.stat().st_mode))
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)
    # On a case-insensitive file system a move that changes only case is one file.
    if file.exists() and not file.samefile(target):
        file.unlink()


def _spans(
    text: str, model: type[BaseModel], edits: Mapping[FieldPath, Value]
) -> list[range]:
    root: object = _yaml().load(text)
    return edited_spans(root, model, edits) if isinstance(root, dict) else []


def _comment_lines(text: str, outside: Sequence[range] = ()) -> list[str]:
    return [
        line.strip()
        for at, line in enumerate(text.splitlines())
        if line.lstrip().startswith("#") and not any(at in span for span in outside)
    ]


def _as_written(text: str, file: Path) -> dict[str, Json]:
    try:
        document = load_yaml(text, PurePosixPath(file.name))
    except DocumentError as error:
        raise WriteRefused(file, (), f"the file does not load: {error}") from error
    if not is_dict(document):
        raise WriteRefused(file, (), "the document is not a mapping")
    return document


def _read_back(text: str, file: Path) -> object:
    try:
        return load_yaml(text, PurePosixPath(file.name))
    except DocumentError as error:
        reason = f"the written file does not load: {error}"
        raise WriteRefused(file, (), reason) from error


def _validated(
    file: Path,
    model: type[BaseModel],
    document: object,
    paths: tuple[FieldPath, ...],
    when: str,
) -> BaseModel:
    try:
        return model.model_validate(document)
    except ValidationError as error:
        problems = validation_problems(error, PurePosixPath(file.name))
        reason = "; ".join(f"{p.location}: {p.message}" for p in problems)
        raise WriteRefused(file, paths, f"invalid {when}: {reason}") from error
