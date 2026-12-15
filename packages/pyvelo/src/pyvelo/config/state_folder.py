"""A folder per target: applied.yaml, ids.yaml, resources/, building/ and sending/."""

import json
import os
import re
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path, PurePosixPath
from typing import cast, final

from pyvelo.config.flatten import FieldPath, Flat, parse_path, render_path
from pyvelo.config.load import folder_of
from pyvelo.config.model import RESOURCES, ResourceKey
from pyvelo.config.ownership import Kind
from pyvelo.config.plan import resource_order
from pyvelo.config.problems import DocumentError
from pyvelo.config.state import EMPTY, Building, Sending, State
from pyvelo.config.yaml import load_yaml
from pyvelo.core.json import Json, is_dict, is_list

_KINDS: dict[str, Kind] = {kind: kind for kind in RESOURCES}
_UNSAFE = re.compile("[\x7f-\x9f\u2028\u2029]")
_PLAIN = re.compile("[A-Za-z_][^:#\x00-\x1f\x7f-\x9f\u2028\u2029]*")
_KEYWORDS = frozenset({"true", "false", "null", "yes", "no", "on", "off", "y", "n"})


class StateError(ValueError):
    """A malformed state file, named with its path and line."""


def _key(text: str) -> str:
    plain = (
        _PLAIN.fullmatch(text)
        and text.lower() not in _KEYWORDS
        and text == text.strip()
    )
    return text if plain else _json(text)


def _json(value: Json) -> str:
    text = json.dumps(value, sort_keys=True, ensure_ascii=False)
    return _UNSAFE.sub(lambda match: f"\\u{ord(match.group()):04x}", text)


def _dump(entries: Mapping[str, Json]) -> str:
    if not entries:
        return "{}\n"
    return "".join(f"{_key(key)}: {_json(entries[key])}\n" for key in sorted(entries))


def _leaves(leaves: Mapping[FieldPath, Json]) -> dict[str, Json]:
    return {render_path(path): value for path, value in leaves.items()}


def _atomic(path: Path, text: str) -> bool:
    if path.exists() and path.read_text(encoding="utf-8") == text:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)  # noqa: PTH105  # atomic swap, patched in tests
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise
    return True


@final
class _BadLineError(ValueError):
    def __init__(self, key: str, message: str) -> None:
        super().__init__(message)
        self.key = key


def _read[V](path: Path, root: Path, build: Callable[[dict[str, Json]], V]) -> V:
    shown = path.relative_to(root)
    text = path.read_text(encoding="utf-8")
    try:
        data = load_yaml(text, PurePosixPath(shown))
    except DocumentError as error:
        raise StateError(str(error)) from error
    try:
        return build(_lines(data))
    except _BadLineError as error:
        numbers = [
            at
            for at, line in enumerate(text.splitlines(), 1)
            if line.startswith(f"{_key(error.key)}:")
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
        raise _BadLineError(text, str(error)) from error


def _paths(data: Mapping[str, Json]) -> dict[FieldPath, Json]:
    return {_path(text): value for text, value in data.items()}


def _commit(data: dict[str, Json]) -> str:
    commit = data.get("commit")
    if not isinstance(commit, str):
        raise _BadLineError("commit", "expected a commit string")
    return commit


def _sending(data: dict[str, Json]) -> Sending:
    fields, leaves = data["fields"], data["leaves"]
    if not is_list(fields) or not is_dict(leaves):
        raise ValueError("expected fields and leaves")
    return Sending(
        frozenset(_path(cast("str", text)) for text in fields), _paths(leaves)
    )


def _sending_text(sending: Sending) -> str:
    fields = sorted(render_path(path) for path in sending.fields)
    leaves = _leaves(sending.leaves)
    return f"fields: {_json(cast('Json', fields))}\nleaves: {_json(leaves)}\n"


def _ids(data: dict[str, Json]) -> dict[ResourceKey, int | None]:
    lines: dict[ResourceKey, int | None] = {}
    for label, value in data.items():
        kind, _, name = label.partition(" ")
        known = _KINDS.get(kind)
        if known is None:
            raise _BadLineError(label, f"unknown kind {kind!r}")
        if value != "pending" and type(value) is not int:
            raise _BadLineError(label, f"expected an ID or pending for {label!r}")
        lines[ResourceKey(known, name)] = (
            None if value == "pending" else cast("int", value)
        )
    return lines


@final
class FolderStore:
    """The `StateStore` kept as files under `root / target`."""

    def __init__(self, root: Path, target: str) -> None:
        """Keep the state of *target* under *root*."""
        self._root = root
        self._home = root / target
        self._lines: dict[ResourceKey, int | None] | None = None
        self._changed = False

    @property
    def changed(self) -> bool:
        """Whether any write changed a byte."""
        return self._changed

    def _write(self, path: Path, text: str) -> None:
        self._changed = _atomic(path, text) or self._changed

    def _drop(self, *paths: Path) -> None:
        for path in paths:
            if path.exists():
                path.unlink()
                self._changed = True

    def _file(self, part: str, key: ResourceKey) -> Path:
        return self._home / part / folder_of(key.kind) / f"{key.name}.yaml"

    def _read_ids(self) -> dict[ResourceKey, int | None]:
        path = self._home / "ids.yaml"
        return _read(path, self._root, _ids) if path.exists() else {}

    def _id_lines(self) -> dict[ResourceKey, int | None]:
        if self._lines is None:
            self._lines = self._read_ids()
        return self._lines

    def _save_ids(self) -> None:
        lines = self._id_lines()
        path = self._home / "ids.yaml"
        if not lines:
            self._drop(path)
            return
        text = "".join(
            f"{_key(f'{key.kind} {key.name}')}: "
            f"{'pending' if lines[key] is None else lines[key]}\n"
            for key in sorted(lines, key=resource_order)
        )
        self._write(path, text)

    def load(self) -> State:
        """The stored state, or `EMPTY`."""
        if not self._home.is_dir():
            return EMPTY
        applied = self._home / "applied.yaml"
        commit = _read(applied, self._root, _commit) if applied.exists() else None
        lines = self._read_ids()
        self._lines = dict(lines)
        return State(
            commit,
            {key: vco_id for key, vco_id in lines.items() if vco_id is not None},
            frozenset(key for key, vco_id in lines.items() if vco_id is None),
            self._read_resources(),
            self._read_building(),
        )

    def _files(self, part: str) -> dict[ResourceKey, Path]:
        return {
            ResourceKey(kind, path.name.removesuffix(".yaml")): path
            for kind in RESOURCES
            for path in sorted((self._home / part / folder_of(kind)).glob("*.yaml"))
        }

    def _read_resources(self) -> dict[ResourceKey, Flat]:
        return {
            key: Flat(_read(path, self._root, _paths), frozenset())
            for key, path in self._files("resources").items()
        }

    def _read_building(self) -> dict[ResourceKey, Building]:
        readings = self._files("building")
        sendings = self._files("sending")
        return {
            key: Building(
                _read(readings[key], self._root, _paths) if key in readings else {},
                _read(sendings[key], self._root, _sending) if key in sendings else None,
            )
            for key in readings.keys() | sendings.keys()
        }

    def set_pending(self, key: ResourceKey) -> None:
        """Record a create about to be sent."""
        self._id_lines()[key] = None
        self._save_ids()

    def set_id(self, key: ResourceKey, vco_id: int) -> None:
        """Record the ID the VCO gave *key*."""
        self._id_lines()[key] = vco_id
        self._save_ids()

    def drop_id(self, key: ResourceKey) -> None:
        """Forget *key*'s ID or pending line."""
        self._id_lines().pop(key, None)
        self._save_ids()

    def write_resource(self, key: ResourceKey, flat: Flat) -> None:
        """Replace *key*'s state."""
        self._write(self._file("resources", key), _dump(_leaves(flat.leaves)))

    def drop_resource(self, key: ResourceKey) -> None:
        """Remove *key*'s state."""
        self._drop(self._file("resources", key))

    def write_building(self, key: ResourceKey, building: Building) -> None:
        """Replace *key*'s building files."""
        self._write(self._file("building", key), _dump(_leaves(building.reading)))
        sending = self._file("sending", key)
        if building.sending is None:
            self._drop(sending)
        else:
            self._write(sending, _sending_text(building.sending))

    def drop_building(self, key: ResourceKey) -> None:
        """Remove *key*'s building files."""
        self._drop(self._file("building", key), self._file("sending", key))

    def set_applied(self, commit: str) -> None:
        """Record the commit last applied."""
        self._write(self._home / "applied.yaml", f"commit: {json.dumps(commit)}\n")
