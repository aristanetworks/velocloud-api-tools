"""Writing edits into a hand-written YAML file, keeping the rest of the file."""

import os
import stat
import tempfile
from collections import Counter
from collections.abc import Mapping, Sequence
from contextlib import ExitStack
from io import StringIO
from pathlib import Path, PurePosixPath
from typing import NamedTuple, final, override

from pydantic import BaseModel, ValidationError
from ruamel.yaml import YAML
from ruamel.yaml.emitter import RoundTripEmitter
from ruamel.yaml.error import MarkedYAMLError, YAMLError

from pyvelo.core.json import Json, Value, is_dict
from pyvelo.manage.flatten import FieldPath, flatten, render_path
from pyvelo.manage.load import empty_values, validation_problems
from pyvelo.manage.model_path import PathRefused
from pyvelo.manage.problems import DocumentError
from pyvelo.manage.yaml import load_yaml
from pyvelo.manage.yaml_check import intended, misplaced
from pyvelo.manage.yaml_comments import Key
from pyvelo.manage.yaml_edit import apply_edits, edited_spans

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


@final
class _Emitter(RoundTripEmitter):
    """ruamel.yaml's emitter, with the line end an end-of-line comment writes kept."""

    @override
    def write_post_comment(self, event: object) -> bool:
        """Write *event*'s end-of-line comment; the next item starts a new line."""
        written = super().write_post_comment(event)
        # ruamel.yaml 0.19.1 keeps "directly after the dash" set past a flow item's
        # comment when a comment opens the list, and joins the next item onto one line.
        self.no_newline = False
        return written


def _yaml() -> YAML:
    yaml = YAML()
    yaml.Emitter = _Emitter
    yaml.preserve_quotes = True
    yaml.indent(mapping=2, sequence=4, offset=2)
    yaml.width = 4096
    return yaml


class Written(NamedTuple):
    """A YAML file as read: its text and its document."""

    file: Path
    text: str
    document: dict[str, Json]


class Replacement(NamedTuple):
    """A file's new text, and where it goes: the file itself or its new path."""

    file: Path
    text: str
    destination: Path


def _root(yaml: YAML, text: str) -> dict[Key, object]:
    root: object = yaml.load(text)
    if not isinstance(root, dict):
        raise PathRefused((), "the document is not a mapping")
    return root


def _unreadable(error: YAMLError) -> str:
    """Why ruamel.yaml refused a file that the strict loader reads."""
    mark = error.problem_mark if isinstance(error, MarkedYAMLError) else None
    where = "" if mark is None else f" at line {mark.line + 1}"
    return (
        f"ruamel.yaml cannot read the file{where}; if a key there looks like a"
        " number, such as 1_000, put it in quotes"
    )


def _dumped(yaml: YAML, root: dict[Key, object]) -> str:
    stream = StringIO()
    yaml.dump(root, stream)
    return stream.getvalue()


def edited_text(
    text: str, model: type[BaseModel], edits: Mapping[FieldPath, Value]
) -> str:
    """*text* with *edits* made; comments, quotes and flow style elsewhere kept."""
    yaml = _yaml()
    root = _root(yaml, text)
    apply_edits(root, model, edits)
    return _dumped(yaml, root)


def read_written(file: Path) -> Written:
    """*file* as written; raises WriteRefused if it does not load."""
    text = file.read_text(encoding="utf-8")
    return Written(file, text, _as_written(text, file))


def checked_text(
    written: Written, model: type[BaseModel], edits: Mapping[FieldPath, Value]
) -> str:
    """*written*'s text with *edits* made; raises WriteRefused unless it reads back so.

    The edited text is read with the strict loader and *model*. It is returned
    only when every leaf holds the file's value with *edits* made, and no comment
    line outside the edited nodes is lost.
    """
    file, text, as_written = written
    paths = tuple(edits)
    before = flatten(_validated(file, model, as_written, (), "as written")).leaves
    yaml = _yaml()
    try:
        root = _root(yaml, text)
    except YAMLError as error:
        raise WriteRefused(file, paths, _unreadable(error)) from error
    if _comment_lines(_dumped(yaml, root)) != _comment_lines(text):
        raise WriteRefused(file, paths, _DROPS)
    try:
        kept = _comment_lines(text, outside=edited_spans(root, model, edits))
        apply_edits(root, model, edits)
        wanted = intended(model, as_written, edits)
    except PathRefused as error:
        raise WriteRefused(file, (error.path,), error.reason) from error
    new_text = _dumped(yaml, root)
    if Counter(kept) - Counter(_comment_lines(new_text)):
        raise WriteRefused(file, paths, _DROPS)
    after = _validated(file, model, yaml_value(new_text, file), paths, "with the edits")
    expected = flatten(_validated(file, model, wanted, paths, "with the edits"))
    wrong = misplaced(model, before, expected.leaves, flatten(after).leaves, edits)
    if wrong:
        raise WriteRefused(file, wrong, "the written file reads back otherwise")
    return new_text


def replace_files(replacements: Sequence[Replacement]) -> None:
    """Write each new text to its destination, keeping its file's mode.

    Every text is first written to a temporary file beside its destination; a
    failure there leaves every file as it was. Each is then renamed onto its
    destination, and a moved file's old path removed; a failure in that second
    pass leaves the files before it replaced. No temporary file is left.
    """
    with ExitStack() as cleanup:
        temporaries = [_temporary(one, cleanup) for one in replacements]
        for one, temporary in zip(replacements, temporaries, strict=True):
            temporary.replace(one.destination)
            # On a case-insensitive file system, a move changing only case is one file.
            if one.file.exists() and not one.file.samefile(one.destination):
                one.file.unlink()


def _temporary(one: Replacement, cleanup: ExitStack) -> Path:
    descriptor, name = tempfile.mkstemp(
        dir=one.destination.parent, prefix=".", suffix=".tmp"
    )
    temporary = Path(name)
    _ = cleanup.callback(temporary.unlink, missing_ok=True)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(one.text)
    temporary.chmod(stat.S_IMODE(one.file.stat().st_mode))
    return temporary


def _comment_lines(text: str, outside: Sequence[range] = ()) -> list[str]:
    return [
        line.strip()
        for at, line in enumerate(text.splitlines())
        if line.lstrip().startswith("#") and not any(at in span for span in outside)
    ]


def _loaded(text: str, file: Path, what: str) -> Json:
    try:
        document = load_yaml(text, PurePosixPath(file.name), text_keys=True)
    except DocumentError as error:
        raise WriteRefused(file, (), f"{what} does not load: {error}") from error
    if empty := empty_values(document):
        path, message = empty[0]
        raise WriteRefused(file, (path,), f"{what} does not load: {message}")
    return document


def _as_written(text: str, file: Path) -> dict[str, Json]:
    document = _loaded(text, file, "the file")
    if not is_dict(document):
        raise WriteRefused(file, (), "the document is not a mapping")
    return document


def yaml_value(text: str, file: Path) -> object:
    """The document in *text*, written for *file*, by the strict loader."""
    return _loaded(text, file, "the written file")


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
        problems = validation_problems(error, PurePosixPath(file.name), model)
        reason = "; ".join(f"{p.location}: {p.message}" for p in problems)
        raise WriteRefused(file, paths, f"invalid {when}: {reason}") from error
