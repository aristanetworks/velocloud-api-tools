"""The state files' text: one `name: value` line per entry."""

import json
import re
from collections.abc import Callable, Mapping
from datetime import date
from pathlib import Path, PurePosixPath
from typing import NamedTuple, final

from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.manage.flatten import FieldPath, parse_path, render_path
from pyvelo.manage.model import ResourceKey, kind_named
from pyvelo.manage.problems import DocumentError
from pyvelo.manage.state import Completion, ModuleKey, Sending, StateError
from pyvelo.manage.yaml import load_yaml
from pyvelo.wire.fills import is_filled_module

_UNSAFE = re.compile("[\x7f-\x9f\u2028\u2029\ufffe\uffff]")
_PLAIN = re.compile("[A-Za-z_][^:#\x00-\x1f\x7f-\x9f\u2028\u2029\ufffe\uffff]*")
_DAY = r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
_PLAIN_COMPLETION = re.compile(rf"[0-9][0-9A-Za-z.]* {_DAY}(?: fill {_DAY})?")
_FILL_SUFFIX = re.compile(rf" fill ({_DAY})\Z")
_KEYWORDS = frozenset({"true", "false", "null", "yes", "no", "on", "off", "y", "n"})


def key_text(text: str) -> str:
    """*text* as a line's name, quoted when plain YAML would misread it."""
    plain = (
        _PLAIN.fullmatch(text)
        and text.lower() not in _KEYWORDS
        and text == text.strip()
    )
    return text if plain else json_text(text)


def json_text(value: Json) -> str:
    """*value* as one-line JSON with control characters escaped."""
    text = json.dumps(value, sort_keys=True, ensure_ascii=False)
    return _UNSAFE.sub(lambda match: f"\\u{ord(match.group()):04x}", text)


def _dump(entries: Mapping[str, Json]) -> str:
    if not entries:
        return "{}\n"
    return "".join(
        f"{key_text(key)}: {json_text(entries[key])}\n" for key in sorted(entries)
    )


def _leaves(leaves: Mapping[FieldPath, Json]) -> dict[str, Json]:
    return {render_path(path): value for path, value in leaves.items()}


def leaves_text(leaves: Mapping[FieldPath, Json]) -> str:
    """*leaves* as a state file's text."""
    return _dump(_leaves(leaves))


@final
class BadLineError(ValueError):
    """One line of a state file that cannot be read."""

    def __init__(self, key: str, message: str) -> None:
        """Name the line *key* and what is wrong with it."""
        super().__init__(message)
        self.key = key


def read_state_file[V](
    path: Path, root: Path, build: Callable[[dict[str, Json]], V]
) -> V:
    """Read *path* under *root* through *build*, naming the file and line on error."""
    shown = path.relative_to(root)
    text = path.read_text(encoding="utf-8")
    try:
        data = load_yaml(text, PurePosixPath(shown))
    except DocumentError as error:
        raise StateError(str(error)) from error
    try:
        return build(_lines(data))
    except BadLineError as error:
        numbers = [
            at
            for at, line in enumerate(text.splitlines(), 1)
            if line.startswith(f"{key_text(error.key)}:")
        ]
        where = f":{numbers[0]}" if numbers else ""
        raise StateError(f"{shown}{where}: {error}") from error
    except (ValueError, TypeError, KeyError) as error:
        raise StateError(f"{shown}: {error}") from error


def _lines(data: Json) -> dict[str, Json]:
    if not is_dict(data):
        raise ValueError("expected one 'name: value' line per entry")
    return data


def _path(text: str) -> FieldPath:
    try:
        return parse_path(text)
    except ValueError as error:
        raise BadLineError(text, str(error)) from error


def leaves_of(data: Mapping[str, Json]) -> dict[FieldPath, Json]:
    """The leaves a state file's lines hold."""
    return {_path(text): value for text, value in data.items()}


def commit_of(data: dict[str, Json]) -> str:
    """The commit string of the applied file."""
    commit = data.get("commit")
    if not isinstance(commit, str):
        raise BadLineError("commit", "expected a commit string")
    return commit


def sending_of(data: dict[str, Json]) -> Sending:
    """The step in flight a sending file holds."""
    fields, leaves = data.get("fields"), data.get("leaves")
    if not is_list(fields) or not is_dict(leaves):
        raise ValueError("expected fields and leaves")
    paths: set[FieldPath] = set()
    for text in fields:
        if not isinstance(text, str):
            raise TypeError("expected field paths as strings")
        paths.add(_path(text))
    return Sending(frozenset(paths), leaves_of(leaves))


def sending_text(sending: Sending) -> str:
    """*sending* as a sending file's text."""
    fields: list[Json] = [*sorted(render_path(path) for path in sending.fields)]
    return (
        f"fields: {json_text(fields)}\nleaves: {json_text(_leaves(sending.leaves))}\n"
    )


def _resource_key(label: str) -> ResourceKey:
    kind, _, name = label.partition(" ")
    if not name:
        raise BadLineError(label, f"expected a kind and a name in {label!r}")
    known = kind_named(kind)
    if known is None:
        raise BadLineError(label, f"unknown kind {kind!r}")
    return ResourceKey(known, name)


def ids_of(data: dict[str, Json]) -> dict[ResourceKey, int | None]:
    """The IDs, and pending creates as `None`, an ids file holds."""
    lines: dict[ResourceKey, int | None] = {}
    for label, value in data.items():
        key = _resource_key(label)
        if value == "pending":
            lines[key] = None
        elif type(value) is int:
            lines[key] = value
        else:
            raise BadLineError(label, f"expected an ID or pending for {label!r}")
    return lines


def _completion(label: str, value: Json) -> Completion:
    text = value if isinstance(value, str) else ""
    suffix = _FILL_SUFFIX.search(text)
    if suffix is not None:
        text = text[: suffix.start()]
    release, _, on = text.rpartition(" ")
    try:
        day = date.fromisoformat(on)
        fill = None if suffix is None else date.fromisoformat(suffix[1])
    except ValueError as error:
        raise BadLineError(label, f"expected a release and a date: {error}") from error
    if not release:
        raise BadLineError(label, "expected a release before the date")
    return Completion(release, day, fill)


def completed_of(data: dict[str, Json]) -> dict[ModuleKey, Completion]:
    """The modules, and how each was completed, a completed file holds."""
    lines: dict[ModuleKey, Completion] = {}
    for label, value in data.items():
        resource, _, module = label.rpartition(" ")
        if not is_filled_module(module):
            raise BadLineError(label, f"expected a completed module in {label!r}")
        try:
            key = ModuleKey(_resource_key(resource), module)
        except BadLineError as error:
            raise BadLineError(label, str(error)) from error
        if key.resource.kind != "Profile":
            raise BadLineError(label, f"expected a profile in {label!r}")
        lines[key] = _completion(label, value)
    return lines


def completed_text(lines: Mapping[ModuleKey, Completion]) -> str:
    """*lines* as a completed file's text, one sorted line per module."""
    entries = {
        f"{key.resource.label} {key.module}": completion
        for key, completion in lines.items()
    }
    return "".join(
        f"{key_text(label)}: {_completion_text(entries[label])}\n"
        for label in sorted(entries)
    )


def _completion_text(completion: Completion) -> str:
    text = f"{completion.release} {completion.on.isoformat()}"
    if completion.fill_captured is not None:
        text += f" fill {completion.fill_captured.isoformat()}"
    return text if _PLAIN_COMPLETION.fullmatch(text) else json_text(text)


class Renaming(NamedTuple):
    """A rename in progress: the key it moves from and the key it moves to."""

    old: ResourceKey
    new: ResourceKey


def renaming_text(renaming: Renaming) -> str:
    """*renaming* as a renaming file's one line."""
    return f"{key_text(renaming.old.label)}: {key_text(renaming.new.label)}\n"


def renaming_of(data: dict[str, Json]) -> Renaming:
    """The rename a renaming file holds."""
    if len(data) != 1:
        raise ValueError("expected one line: the old key, then the new key")
    [(label, value)] = data.items()
    if not isinstance(value, str):
        raise BadLineError(label, f"expected the new key after {label!r}")
    return Renaming(_resource_key(label), _resource_key(value))
