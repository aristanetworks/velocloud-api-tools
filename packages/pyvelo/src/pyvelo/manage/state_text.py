"""The state files' text: one `name: value` line per entry."""

import json
import re
import uuid
from collections.abc import Callable, Mapping
from datetime import date
from pathlib import PurePosixPath
from typing import Final, NamedTuple, final

from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.manage.flatten import (
    FieldPath,
    Leaves,
    entry_of,
    parse_path,
    render_path,
)
from pyvelo.manage.model import ResourceKey, kind_named
from pyvelo.manage.model.common import LAG_NAMES, VLAN_ID_PATTERN
from pyvelo.manage.model.edge_overrides import PORT_OVERRIDES, VLAN_MAPS
from pyvelo.manage.plan import resource_order
from pyvelo.manage.problems import DocumentError
from pyvelo.manage.state import (
    Completion,
    ModuleKey,
    Sending,
    StateError,
    is_completable,
    shared_id,
)
from pyvelo.manage.yaml import load_yaml
from pyvelo.wire.fills import is_filled_module

_UNSAFE = re.compile("[\x7f-\x9f\u2028\u2029\ufffe\uffff]")
_PLAIN = re.compile("[A-Za-z_][^:#\x00-\x1f\x7f-\x9f\u2028\u2029\ufffe\uffff]*")
_DAY = r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
_PLAIN_COMPLETION = re.compile(rf"[0-9][0-9A-Za-z.]* {_DAY}(?: fill {_DAY})?")
_FILL_SUFFIX = re.compile(rf" fill ({_DAY})\Z")
_LONGEST_KEY: Final = 1024
"""The longest key PyYAML reads back, counted with its quotes and escapes."""
_MARKED_ID = re.compile("(0|-?[1-9][0-9]*) (unfinished|claimed)")
_VLAN_ID = re.compile(VLAN_ID_PATTERN)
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


def check_key(text: str) -> None:
    """Raise `ValueError` when *text* is too long to be read back as a key."""
    length = len(json_text(text))
    if length > _LONGEST_KEY:
        raise ValueError(
            f"a key of {length} characters as written is over {_LONGEST_KEY}"
        )


def _dump(entries: Mapping[str, Json]) -> str:
    if not entries:
        return "{}\n"
    return "".join(
        f"{key_text(key)}: {json_text(entries[key])}\n" for key in sorted(entries)
    )


def _leaves(leaves: Leaves) -> dict[str, Json]:
    return {render_path(path): value for path, value in leaves.items()}


def leaves_text(leaves: Leaves) -> str:
    """*leaves* as a state file's text."""
    return _dump(_leaves(leaves))


@final
class BadLineError(ValueError):
    """One line of a state file that cannot be read."""

    def __init__(self, key: str, message: str) -> None:
        """Name the line *key* and what is wrong with it."""
        super().__init__(message)
        self.key = key


def parsed[V](
    text: str, shown: PurePosixPath, build: Callable[[dict[str, Json]], V]
) -> V:
    """*text* through *build*, naming the file as *shown* and the line on error."""
    try:
        data = load_yaml(text, shown)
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


def _is_earlier_lag(path: FieldPath) -> bool:
    """Whether *path* is of a LAG recorded among the ports, before it had a section."""
    match path:
        case (
            ("models", _, "interfaces", port, *_)
            | ("overrides", "interfaces", port, *_)
            | ("interfaces", port, *_)
        ):
            return port in LAG_NAMES
        case _:
            return False


def _through_vlan_key(path: FieldPath) -> FieldPath | None:
    """*path* up to and with the key of the VLAN it lies in, if it lies in one."""
    for at in VLAN_MAPS:
        if entry_of(path, at) is not None:
            return path[: len(at) + 1]
    match entry_of(path, PORT_OVERRIDES), path[len(PORT_OVERRIDES) + 1 :]:
        case str(), ("vlans", _):
            return path
        case _:
            return None


def _port_settings(path: FieldPath, value: Json) -> Mapping[str, Json]:
    """The settings, by name, of the port that *value* is recorded for, if it is."""
    match path:
        case ("models", _, "interfaces", _) if is_dict(value):
            return value
        case (*at, _, setting) if tuple(at) == PORT_OVERRIDES:
            return {setting: value}
        case _:
            return {}


def _names_vlan(port: Mapping[str, Json]) -> bool:
    """Whether the settings *port* hold a VLAN's name; an untagged drop is none."""
    vlans, untagged = port.get("vlans"), port.get("untagged")
    carried = [port.get("vlan"), *(vlans if is_list(vlans) else [])]
    if untagged != "drop":
        carried.append(untagged)
    return any(isinstance(vlan, str) for vlan in carried)


def _is_vlan_by_name(text: str, path: FieldPath, value: Json) -> bool:
    """Whether line *text*, read as *path*, records a VLAN by its name, not its ID."""
    keyed = _through_vlan_key(path)
    if keyed is None:
        return _names_vlan(_port_settings(path, value))
    # A name of digits was written in quotes, which parse_path does not keep.
    is_id = _VLAN_ID.fullmatch(keyed[-1]) and text.startswith(render_path(keyed))
    return not is_id or path[len(keyed) :] == ("vlan_id",)


def _current_path(text: str, value: Json = None) -> FieldPath:
    """The path of line *text*, refused when it records a VLAN by name."""
    path = _path(text)
    if _is_vlan_by_name(text, path, value):
        raise BadLineError(
            text,
            f"{text}: recorded with VLAN names as keys, which this version does not"
            " read",
        )
    return path


def leaves_of(data: Mapping[str, Json]) -> dict[FieldPath, Json]:
    """The leaves a state file's lines hold, less those of a LAG among the ports."""
    leaves = {_current_path(text, value): value for text, value in data.items()}
    return {p: v for p, v in leaves.items() if not _is_earlier_lag(p)}


def commit_text(commit: str) -> str:
    """The applied file's text."""
    return f"commit: {json_text(commit)}\n"


def commit_of(data: dict[str, Json]) -> str:
    """The commit string of the applied file."""
    commit = data.get("commit")
    if not isinstance(commit, str):
        raise BadLineError("commit", "expected a commit string")
    return commit


def enterprise_text(logical_id: uuid.UUID) -> str:
    """The enterprise file's text."""
    return f"logical_id: {logical_id}\n"


def enterprise_of(data: dict[str, Json]) -> uuid.UUID:
    """The enterprise's logical ID the enterprise file holds."""
    logical_id = data.get("logical_id")
    try:
        return uuid.UUID(logical_id if isinstance(logical_id, str) else "")
    except ValueError as error:
        raise BadLineError("logical_id", "expected a logical ID, a UUID") from error


def sending_of(data: dict[str, Json]) -> Sending:
    """The step in flight a sending file holds."""
    fields, leaves = data.get("fields"), data.get("leaves")
    if not is_list(fields) or not is_dict(leaves):
        raise ValueError("expected fields and leaves")
    paths: set[FieldPath] = set()
    for text in fields:
        if not isinstance(text, str):
            raise TypeError("expected field paths as strings")
        paths.add(_current_path(text))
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


class IdLines(NamedTuple):
    """What an ids file holds: each ID, and the pending, unfinished and claimed."""

    ids: Mapping[ResourceKey, int]
    pending: frozenset[ResourceKey]
    unfinished: frozenset[ResourceKey]
    claimed: frozenset[ResourceKey]


def ids_of(data: dict[str, Json]) -> IdLines:
    """The lines an ids file holds."""
    ids: dict[ResourceKey, int] = {}
    pending: set[ResourceKey] = set()
    unfinished: set[ResourceKey] = set()
    claimed: set[ResourceKey] = set()
    for label, value in data.items():
        key = _resource_key(label)
        if value == "pending":
            pending.add(key)
        elif type(value) is int:
            ids[key] = value
        elif isinstance(value, str) and (marked := _MARKED_ID.fullmatch(value)):
            ids[key] = int(marked[1])
            unfinished.add(key)
            if marked[2] == "claimed":
                claimed.add(key)
        else:
            raise BadLineError(
                label,
                "expected an ID, an ID marked unfinished or claimed, or pending for"
                f" {label!r}",
            )
    if (shared := shared_id(ids.items())) is not None:
        raise BadLineError(shared.key.label, shared.reason)
    return IdLines(ids, frozenset(pending), frozenset(unfinished), frozenset(claimed))


def ids_text(lines: IdLines) -> str:
    """*lines* as an ids file's text, in the order plans list resources."""

    def line(key: ResourceKey) -> str:
        if key in lines.pending:
            return "pending"
        if key in lines.claimed:
            return f"{lines.ids[key]} claimed"
        mark = " unfinished" if key in lines.unfinished else ""
        return f"{lines.ids[key]}{mark}"

    return "".join(
        f"{key_text(key.label)}: {line(key)}\n"
        for key in sorted(lines.ids.keys() | lines.pending, key=resource_order)
    )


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
        if not is_completable(key):
            raise BadLineError(label, f"expected a profile in {label!r}")
        lines[key] = _completion(label, value)
    return lines


def completed_text(lines: Mapping[ModuleKey, Completion]) -> str:
    """*lines* as a completed file's text, one sorted line per module."""
    entries = {key.label: completion for key, completion in lines.items()}
    return "".join(
        f"{key_text(label)}: {_completion_text(entries[label])}\n"
        for label in sorted(entries)
    )


def _completion_text(completion: Completion) -> str:
    text = f"{completion.release} {completion.on.isoformat()}"
    if completion.fill_captured is not None:
        text += f" fill {completion.fill_captured.isoformat()}"
    return text if _PLAIN_COMPLETION.fullmatch(text) else json_text(text)


def journal_text(files: Mapping[str, str | None]) -> str:
    """*files* as a journal's text: each file's new text, or null when it goes."""
    return f"{json_text({'files': dict(files)})}\n"


def journal_of(data: dict[str, Json]) -> dict[str, str | None]:
    """Each file a journal holds, by its path under the target's folder."""
    files = data.get("files")
    if not is_dict(files):
        raise ValueError("expected files")
    changes: dict[str, str | None] = {}
    for name, text in files.items():
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or not path.parts:
            raise ValueError(f"{name!r} is not a file in the target's folder")
        if text is not None and not isinstance(text, str):
            raise ValueError(f"expected the text of {name!r}, or null")
        changes[name] = text
    return changes
