"""A target's state kept as text files in a folder, saved whole or not at all.

The folder holds enterprise.yaml, applied.yaml, ids.yaml, completed.yaml, resources/,
building/ and sending/. journal = saving.json, which holds every change of a save of
several files from before the first until after the last, so that a stopped save can be
finished. run.lock is empty and stays: see `state_lock`.
"""

import os
import tempfile
import uuid
from collections.abc import Callable, Generator, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePath, PurePosixPath
from typing import Final, final

from pyvelo.core.json import Json
from pyvelo.manage.durable_folders import make_folder, sync_folder
from pyvelo.manage.file_names import state_stem
from pyvelo.manage.flatten import Flat
from pyvelo.manage.load import folder_of
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.state import (
    EMPTY,
    NO_LINE,
    Building,
    Completion,
    ModuleKey,
    State,
    StateError,
    has_line,
    lacks_enterprise,
    unfinished_fault,
)
from pyvelo.manage.state_lock import run_lock, save_lock
from pyvelo.manage.state_store import Store, saving
from pyvelo.manage.state_text import (
    BadLineError,
    IdLines,
    commit_of,
    commit_text,
    completed_of,
    completed_text,
    enterprise_of,
    enterprise_text,
    ids_of,
    ids_text,
    journal_of,
    journal_text,
    leaves_of,
    leaves_text,
    parsed,
    sending_of,
    sending_text,
)

type _Texts = Mapping[str, str]
"""Each file's text, by its path under the target's folder."""
type _Changes = Mapping[str, str | None]
"""Each changed file's new text, or None for a file that goes."""

_JOURNAL: Final = "saving.json"
_ENTERPRISE: Final = "enterprise.yaml"
_APPLIED: Final = "applied.yaml"
_IDS: Final = "ids.yaml"
_COMPLETED: Final = "completed.yaml"
_RESOURCES: Final = "resources"
_BUILDING: Final = "building"
_SENDING: Final = "sending"


@contextmanager
def opened_store(root: Path, target: str) -> Generator[Store]:
    """The store of *target*, kept under `root / target`; finishes a stopped save.

    Refused while another run has it open.
    """
    home = root / target
    with run_lock(home):
        texts = _texts_in(home, target)
        journal = _journal(texts, target)
        state = _state_of(_laid_over(texts, journal), target)
        stopped = _JOURNAL in texts
        with saving(), save_lock(home, shared=False):
            if stopped:
                _sync_leftovers(home, journal)
            _sweep(home)
            if stopped:
                _finish(home, journal)
        yield Store(state, _FolderLayer(home))


def read_state(root: Path, target: str) -> State:
    """The state of *target* under *root*, a stopped save included; writes nothing."""
    home = root / target
    try:
        with save_lock(home, shared=True):
            texts = _texts_in(home, target)
    except FileNotFoundError:
        return EMPTY
    except OSError as error:
        raise _unreadable(target, PurePath(), error) from error
    return _state_of(_laid_over(texts, _journal(texts, target)), target)


@final
class _FolderLayer:
    """The `Layer` that keeps a state in the folder *home*."""

    def __init__(self, home: Path) -> None:
        self._home = home

    def save(self, before: State, after: State) -> None:
        """Change the files that differ, through a journal when there are several."""
        changes = dict(_changes(before, after))
        with save_lock(self._home, shared=False):
            if len(changes) > 1:
                _write(self._home / _JOURNAL, journal_text(changes))
                _finish(self._home, changes)
            else:
                _carry_out(self._home, changes)


@dataclass(frozen=True)
class _Listing[V]:
    """A file that lists one part of the state, if that part has a text."""

    name: str
    held: Callable[[State], V]
    text: Callable[[V], str | None]

    def changes(self, before: State, after: State) -> Iterator[tuple[str, str | None]]:
        held = self.held(after)
        if held != self.held(before):
            yield self.name, self.text(held)


@dataclass(frozen=True)
class _Part[V]:
    """A folder with one file for each resource that has a text there."""

    folder: str
    held: Callable[[State], Mapping[ResourceKey, V]]
    text: Callable[[V], str | None]

    def changes(self, before: State, after: State) -> Iterator[tuple[str, str | None]]:
        old, new = self.held(before), self.held(after)
        for key in {**old, **new}:
            was, now = old.get(key), new.get(key)
            if was is now:
                continue
            text = None if now is None else self.text(now)
            if text != (None if was is None else self.text(was)):
                yield _file(self.folder, key), text


def _enterprise_text(logical_id: uuid.UUID | None) -> str | None:
    return None if logical_id is None else enterprise_text(logical_id)


def _applied_text(commit: str | None) -> str | None:
    return None if commit is None else commit_text(commit)


def _leaves_text(flat: Flat) -> str:
    return leaves_text(flat.leaves)


def _reading_text(building: Building) -> str:
    return leaves_text(building.reading)


def _sending_text(building: Building) -> str | None:
    return None if building.sending is None else sending_text(building.sending)


_LISTINGS: Final = (
    _Listing(_ENTERPRISE, lambda state: state.enterprise, _enterprise_text),
    _Listing(_APPLIED, lambda state: state.applied, _applied_text),
    _Listing(
        _IDS,
        lambda state: IdLines(
            state.ids, state.pending, state.unfinished, state.claimed
        ),
        lambda lines: ids_text(lines) or None,
    ),
    _Listing(
        _COMPLETED,
        lambda state: state.completed,
        lambda completed: completed_text(completed) or None,
    ),
)
_PARTS: Final = (
    _Part(_RESOURCES, lambda state: state.previous, _leaves_text),
    _Part(_BUILDING, lambda state: state.building, _reading_text),
    _Part(_SENDING, lambda state: state.building, _sending_text),
)


def _file(folder: str, key: ResourceKey) -> str:
    return str(folder / folder_of(key.kind) / f"{state_stem(key.name)}.yaml")


def _changes(before: State, after: State) -> Iterator[tuple[str, str | None]]:
    for kept in (*_LISTINGS, *_PARTS):
        yield from kept.changes(before, after)


def _unreadable(target: str, name: PurePath, error: OSError) -> StateError:
    return StateError(f"{PurePosixPath(target, name)}: {error.strerror}")


def _yaml_files(home: Path, folder: str, target: str) -> Iterator[Path]:
    def refuse(error: OSError) -> None:
        if not isinstance(error, FileNotFoundError):
            name = Path(error.filename).relative_to(home)
            raise _unreadable(target, name, error) from error

    # A glob skips a folder it may not list, and the state would lose what is in it.
    for place, _, names in (home / folder).walk(on_error=refuse):
        yield from (place / name for name in names if name.endswith(".yaml"))


def _texts_in(home: Path, target: str) -> dict[str, str]:
    paths = [
        *(home / name for name in (_JOURNAL, *(listing.name for listing in _LISTINGS))),
        *(path for part in _PARTS for path in _yaml_files(home, part.folder, target)),
    ]
    texts: dict[str, str] = {}
    for path in paths:
        name = path.relative_to(home)
        try:
            texts[name.as_posix()] = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            continue
        except OSError as error:
            raise _unreadable(target, name, error) from error
        except UnicodeDecodeError as error:
            raise StateError(f"{target}/{name.as_posix()}: {error}") from error
    return texts


def _journal(texts: _Texts, target: str) -> _Changes:
    if _JOURNAL not in texts:
        return {}
    return parsed(texts[_JOURNAL], PurePosixPath(target, _JOURNAL), journal_of)


def _laid_over(texts: _Texts, changes: _Changes) -> dict[str, str]:
    return {
        name: text for name, text in {**texts, **changes}.items() if text is not None
    }


@dataclass(frozen=True)
class _Reader:
    """Reads the parts of a state from *texts*, the files of *target*."""

    texts: _Texts
    target: str

    def listing[V](
        self, name: str, build: Callable[[dict[str, Json]], V], missing: V
    ) -> V:
        if name not in self.texts:
            return missing
        return parsed(self.texts[name], PurePosixPath(self.target, name), build)

    def part[V](
        self,
        folder: str,
        build: Callable[[dict[str, Json]], V],
        lines: Iterable[ResourceKey],
    ) -> dict[ResourceKey, V]:
        named = {_file(folder, key): key for key in lines}
        found: dict[ResourceKey, V] = {}
        for name, text in self.texts.items():
            if not name.startswith(f"{folder}/"):
                continue
            shown = PurePosixPath(self.target, name)
            if name not in named:
                raise StateError(f"{shown}: {NO_LINE}")
            found[named[name]] = parsed(text, shown, build)
        return found


def _state_of(texts: _Texts, target: str) -> State:
    reader = _Reader(texts, target)

    def id_lines(data: dict[str, Json]) -> IdLines:
        held = ids_of(data)
        recorded = {key for key in held.ids if _file(_RESOURCES, key) in texts}
        for key in (k for k in held.ids if k in held.unfinished):
            fault = unfinished_fault(key, ids=held.ids, recorded=recorded)
            if fault is not None:
                raise BadLineError(key.label, fault)
        return held

    ids, pending, unfinished, claimed = reader.listing(
        _IDS, id_lines, IdLines({}, frozenset(), frozenset(), frozenset())
    )
    lines = ids.keys() | pending

    def completions(data: dict[str, Json]) -> dict[ModuleKey, Completion]:
        completed = completed_of(data)
        for module in completed:
            if not has_line(module.resource, lines):
                raise BadLineError(module.label, NO_LINE)
        return completed

    values = reader.part(_RESOURCES, leaves_of, lines)
    readings = reader.part(_BUILDING, leaves_of, lines)
    sendings = reader.part(_SENDING, sending_of, lines)
    state = State(
        reader.listing(_APPLIED, commit_of, None),
        ids,
        pending,
        {key: Flat(leaves, frozenset()) for key, leaves in values.items()},
        {
            key: Building(readings.get(key, {}), sendings.get(key))
            for key in {**readings, **sendings}
        },
        reader.listing(_COMPLETED, completions, {}),
        reader.listing(_ENTERPRISE, enterprise_of, None),
        unfinished,
        claimed,
    )
    if lacks_enterprise(state):
        raise StateError(
            f"{PurePosixPath(target, _ENTERPRISE)} is missing, so this state cannot be"
            " checked against the enterprise; restore that file from a backup or"
            " version control"
        )
    return state


def _finish(home: Path, changes: _Changes) -> None:
    """Carry out the *changes* the journal holds, then drop it."""
    _carry_out(home, changes)
    _remove(home / _JOURNAL)


def _sync_leftovers(home: Path, changes: _Changes) -> None:
    """Sync the folders a stop may have left unsynced: the journal's and the files'."""
    folders = {home}
    for name, text in changes.items():
        if text is not None:
            folders.update(home / parent for parent in PurePosixPath(name).parents)
    for folder in folders:
        if folder.exists():
            sync_folder(folder)


def _carry_out(home: Path, changes: _Changes) -> None:
    # Removals first: where names ignore case, one could remove a file just written.
    for name, text in changes.items():
        if text is None:
            _remove(home / name)
    for name, text in changes.items():
        if text is not None:
            _write(home / name, text)


def _sweep(home: Path) -> None:
    for leftover in [*home.rglob(".tmp-*")]:
        leftover.unlink(missing_ok=True)


def _write(path: Path, text: str) -> None:
    make_folder(path.parent)
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)  # noqa: PTH105  # atomic swap, patched in tests
        sync_folder(path.parent)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise


def _remove(path: Path) -> None:
    path.unlink(missing_ok=True)
    if path.parent.exists():
        sync_folder(path.parent)
