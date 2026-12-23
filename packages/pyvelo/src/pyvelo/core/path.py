"""Paths into a configuration document: the parts of a path, and its text form."""

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import ClassVar, Self, override

type KeyScalar = str | int | float | bool
"""One part of a key."""
type KeyValue = KeyScalar | tuple[KeyScalar, ...]
"""A key: one part, or the tuple of the parts of a composite key."""


@dataclass(frozen=True, slots=True)
class Key:
    """A keyed-list item, identified by its ``KeyField`` value.

    The value is a tuple for a composite key.
    """

    value: KeyValue


type PathPart = str | Key | int
"""``str`` is a field or object key, ``Key`` a keyed item, ``int`` a list position."""

_BARE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_BARE_KEY = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]*")
_JSON_SCALAR = re.compile(
    r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?|true|false|NaN|-?Infinity"
)
_INTEGER = re.compile(r"-?[0-9]+")
_POSITION = re.compile(r"[0-9]+")
_UNQUOTED_PART = re.compile(r'[^,\]"]+')


def _is_bare_key(value: str) -> bool:
    """Whether a ``str`` key is written without quotes.

    Not when it would read as another JSON value: ``123`` (an ``int`` key),
    ``true``, ``1e-07`` and the like are quoted, so ``Key("true")`` and
    ``Key(True)`` render differently.
    """
    return (
        _BARE_KEY.fullmatch(value) is not None
        and not value.isdigit()
        and _JSON_SCALAR.fullmatch(value) is None
    )


def _render_key(value: KeyScalar) -> str:
    if isinstance(value, str) and _is_bare_key(value):
        return value
    return json.dumps(value)


def key_text(value: KeyValue) -> str:
    """A key as ``Path`` writes it inside the brackets.

    One part is bare when it can be, JSON otherwise; the parts of a composite
    key are each so written, joined by commas:
    ``"10.0.0.0",24,"192.168.1.1",GE3``. ``parse_key_text`` reads it back.
    """
    if isinstance(value, tuple):
        return ",".join(_render_key(part) for part in value)
    return _render_key(value)


def _render(parts: tuple[PathPart, ...]) -> str:
    out: list[str] = []
    for part in parts:
        if isinstance(part, Key):
            out.append(f"[{key_text(part.value)}]")
        elif isinstance(part, str):
            name = part if _BARE_NAME.fullmatch(part) else json.dumps(part)
            out.append(f".{name}" if out else name)
        elif part < 0:
            raise ValueError(f"list position cannot be negative: {part}")
        else:
            out.append(f"[#{part}]")
    return "".join(out)


def _malformed(text: str, index: int, why: str, what: str = "path") -> ValueError:
    return ValueError(f"malformed {what} {text!r} at {index}: {why}")


def _decode_string(text: str, index: int, what: str = "path") -> tuple[str, int]:
    """The JSON string literal that starts at *index*, and where it ends."""
    try:
        decoded: tuple[object, int] = json.JSONDecoder().raw_decode(text, index)
    except ValueError:
        raise _malformed(text, index, "bad quoted string", what) from None
    value, end = decoded
    if not isinstance(value, str):  # the caller found a double quote here
        raise _malformed(text, index, "not a quoted string", what)
    return value, end


def _scalar(content: str) -> bool | int | float:
    """The value of text that ``_JSON_SCALAR`` matched."""
    if content in ("true", "false"):
        return content == "true"
    if _INTEGER.fullmatch(content):
        return int(content)
    return float(content)  # also NaN, Infinity


def _parse_name(text: str, index: int) -> tuple[str, int]:
    if text.startswith('"', index):
        return _decode_string(text, index)
    found = _BARE_NAME.match(text, index)
    if found is None:
        raise _malformed(text, index, "expected a name")
    return found.group(), found.end()


def _parse_key_part(text: str, index: int, what: str) -> tuple[KeyScalar, int]:
    """The one key part that starts at *index*, and where it ends."""
    if text.startswith('"', index):
        return _decode_string(text, index, what)
    found = _UNQUOTED_PART.match(text, index)
    content = "" if found is None else found.group()
    value: KeyScalar
    if _JSON_SCALAR.fullmatch(content):
        value = _scalar(content)
    elif _BARE_KEY.fullmatch(content) and not content.isdigit():
        value = content
    else:
        raise _malformed(text, index, "bad key", what)
    return value, index + len(content)


def _parse_key_parts(
    text: str, index: int, what: str
) -> tuple[tuple[KeyScalar, ...], int]:
    """The comma-separated key parts that start at *index*, and where they end."""
    parts: list[KeyScalar] = []
    while True:
        part, index = _parse_key_part(text, index, what)
        parts.append(part)
        if not text.startswith(",", index):
            return tuple(parts), index
        index += 1


def _parse_bracket(text: str, index: int) -> tuple[PathPart, int]:
    """The part in the brackets that open at *index*, and where it ends."""
    start = index + 1
    part: PathPart
    if text.startswith("#", start):
        end = text.find("]", start)
        if end < 0:
            raise _malformed(text, index, "unclosed '['")
        if _POSITION.fullmatch(text, start + 1, end) is None:
            raise _malformed(text, start, "bad list position")
        part = int(text[start + 1 : end])
    else:
        parts, end = _parse_key_parts(text, start, "path")
        part = Key(parts[0] if len(parts) == 1 else parts)
    if not text.startswith("]", end):
        raise _malformed(text, end, "expected ']'")
    return part, end + 1


class Path(str):
    """A change location. Compares and hashes as its rendered text.

    ``.parts`` is the structure. Names are bare when they are identifiers and
    JSON strings otherwise, joined with ``.``; keyed items are ``[key]`` (the
    key as ``key_text`` writes it, so a static route's key is
    ``["10.0.0.0","24","192.168.1.1",GE3]``) and list positions ``[#0]``:
    ``segments["Corp.Guest v2"].rules[r1].port``.
    """

    __slots__: ClassVar[tuple[str, ...]] = ("parts",)
    parts: tuple[PathPart, ...]

    def __new__(cls, parts: Iterable[PathPart]) -> Self:
        """The path of *parts*; ``TypeError`` for text, which ``Path.parse`` reads."""
        if isinstance(parts, str):
            raise TypeError("Path takes parts; use Path.parse() for text")
        parts = tuple(parts)
        self = super().__new__(cls, _render(parts))
        self.parts = parts
        return self

    @override
    def __getnewargs__(self) -> tuple[tuple[PathPart, ...]]:  # pyright: ignore[reportIncompatibleMethodOverride]
        return (self.parts,)

    @classmethod
    def parse(cls, text: str) -> Self:
        """The path that renders as *text*. Raises ``ValueError`` if there is none."""
        parts: list[PathPart] = []
        index = 0
        while index < len(text):
            if text[index] == "[":
                part, index = _parse_bracket(text, index)
            else:
                if parts:
                    if text[index] != ".":
                        raise _malformed(text, index, "expected '.' or '['")
                    index += 1
                part, index = _parse_name(text, index)
            parts.append(part)
        return cls(parts)

    def child(self, part: PathPart) -> Self:
        """This path with *part* appended."""
        return type(self)((*self.parts, part))


type KeyForm = str | tuple[str, ...]
"""A key in string form: how keys are compared (``"10"`` is the key ``10``)."""


def key_form(key: KeyValue | None) -> KeyForm | None:
    """*key* in string form, part by part for a composite key; None for no key."""
    if key is None:
        return None
    if isinstance(key, tuple):
        return tuple(str(part) for part in key)
    return str(key)


def parse_key_text(text: str) -> tuple[KeyScalar, ...]:
    """The parts of the key that ``key_text`` writes as *text*.

    There is one part for a single key.

    Raises ``ValueError`` if *text* is not what ``key_text`` writes.
    """
    parts, end = _parse_key_parts(text, 0, "key")
    if end != len(text):
        raise _malformed(text, end, "expected ',' or the end", "key")
    return parts


type ItemPart = Key | int
"""How a keyed-list item is named.

It is named by its key, or by its position where the key repeats or is absent.
"""
