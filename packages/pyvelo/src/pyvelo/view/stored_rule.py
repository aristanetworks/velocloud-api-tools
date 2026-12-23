"""A stored rule being put into words, one field at a time.

left = what no words have been found for yet; at the end that is what a reader is told
is not understood, so no field can go missing without a word.
"""

from collections.abc import Callable, Iterator, Mapping
from typing import Final, NamedTuple, final

from pyvelo.core.json import ABSENT, Absent, Json, is_dict, is_list, same_json
from pyvelo.core.narrowing import is_int
from pyvelo.manage.state_text import json_text
from pyvelo.view.answer import clipped, shown_name

type RulePath = tuple[str | int, ...]


class Problem(NamedTuple):
    """A field that is not understood, in full and as a line gives it."""

    path: RulePath
    said: str

    @property
    def field(self) -> str:
        """The field's path as text."""
        return _path_text(self.path)

    @property
    def full(self) -> str:
        """The field and all of its value."""
        return f"{self.field} is {self.said}"

    @property
    def short(self) -> str:
        """The field and as much of its value as a line has room for."""
        return f"{self.field} is {clipped(self.said, _LONGEST_VALUE)}"


type Say = Callable[[Json], str | None]
"""The words for a value: none ("") for a usual one, None for one not understood."""

_LONGEST_VALUE: Final = 160


def _leaves(value: Json, at: RulePath) -> Iterator[tuple[RulePath, Json]]:
    if is_dict(value) and value:
        for key, item in value.items():
            yield from _leaves(item, (*at, key))
    elif is_list(value) and value:
        for index, item in enumerate(value):
            yield from _leaves(item, (*at, index))
    else:
        yield at, value


def _inside(value: Json, step: str | int) -> Json | Absent:
    if isinstance(step, str):
        return value.get(step, ABSENT) if is_dict(value) else ABSENT
    return value[step] if is_list(value) and step < len(value) else ABSENT


def _path_text(path: RulePath) -> str:
    steps = [f"[{s}]" if isinstance(s, int) else f".{shown_name(s)}" for s in path]
    return "".join(steps).removeprefix(".")


@final
class StoredRule:
    """A rule's row, and which of its fields have been put into words."""

    def __init__(self, row: Mapping[str, Json]) -> None:
        """Start with every field of *row* left to put into words."""
        self._row = dict(row)
        self._all = dict(_leaves(self._row, ()))
        self._left = dict(self._all)
        self._missing: dict[RulePath, None] = {}

    def value(self, *path: str | int) -> Json | Absent:
        """What the row holds at *path*."""
        found: Json = self._row
        for step in path:
            inner = _inside(found, step)
            if isinstance(inner, Absent):
                return ABSENT
            found = inner
        return found

    def done(self, *path: str | int) -> None:
        """Count everything at and under *path* as put into words."""
        for at in [at for at in self._left if at[: len(path)] == path]:
            del self._left[at]

    def need(self, *path: str | int) -> None:
        """Have the reader told if the row holds nothing at *path*."""
        if self.value(*path) is ABSENT:
            self._missing[path] = None

    def take(self, *path: str | int, say: Say) -> str:
        """The words *say* has for the value at *path*, which is then done."""
        value = self.value(*path)
        if isinstance(value, Absent):
            return ""
        if (words := say(value)) is None:
            return ""
        self.done(*path)
        return words

    def is_left(self, *path: str | int) -> bool:
        """Whether something at or under *path* has not been put into words."""
        return any(at[: len(path)] == path for at in self._left)

    def problems(self, *under: str) -> list[Problem]:
        """Each field in one of the parts *under* that is missing or still left.

        A list is one field where nothing in it has been put into words.
        """
        missing = [Problem(at, "not stated") for at in self._missing_in(under)]
        left = dict.fromkeys(self._whole(at) for at in self._left if at[0] in under)
        return missing + [
            Problem(at, json_text(value))
            for at in left
            if not isinstance(value := self.value(*at), Absent)
        ]

    def _whole(self, at: RulePath) -> RulePath:
        """The outermost list around *at* that is left whole, or *at* itself."""
        for depth, step in enumerate(at):
            if isinstance(step, int) and all(
                one in self._left for one in self._all if one[:depth] == at[:depth]
            ):
                return at[:depth]
        return at

    def _missing_in(self, under: tuple[str, ...]) -> list[RulePath]:
        return [at for at in self._missing if at[0] in under]

    @property
    def parts(self) -> tuple[str, ...]:
        """The keys of the row itself."""
        return tuple(self._row)


def usual(*values: Json) -> Say:
    """No words for one of *values*; any other is not understood."""
    return lambda value: "" if any(same_json(value, one) for one in values) else None


def number(words: str, *, none: int = -1, most: int | None = None) -> Say:
    """*words* with a number up to *most* put in for `{}`; nothing for *none*."""

    def say(value: Json) -> str | None:
        if not is_int(value) or (value < 0 and value != none):
            return None
        if most is not None and value > most:
            return None
        return "" if value == none else words.format(value)

    return say


def text(words: str, *none: Json) -> Say:
    """*words* with the text put in for `{}`; nothing for one of *none*."""

    def say(value: Json) -> str | None:
        if any(same_json(value, one) for one in none):
            return ""
        if not isinstance(value, str) or not value:
            return None
        return words.format(shown_name(value))

    return say


def flag(*, on: str = "", off: str = "") -> Say:
    """The words *on* for true and *off* for false."""
    return lambda value: (on if value else off) if isinstance(value, bool) else None


def one_of(words: Mapping[str, str]) -> Say:
    """The words of a value that is one of a closed set."""
    return lambda value: words.get(value) if isinstance(value, str) else None
