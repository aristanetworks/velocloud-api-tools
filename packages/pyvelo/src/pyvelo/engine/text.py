import json
import re
from collections.abc import Sequence
from dataclasses import dataclass

type KeyScalar = str | int | float | bool
type KeyValue = KeyScalar | tuple[KeyScalar, ...]


@dataclass(frozen=True, slots=True)
class Name:
    value: str


@dataclass(frozen=True, slots=True)
class Bracket:
    key: KeyValue


@dataclass(frozen=True, slots=True)
class Position:
    index: int


type Token = Name | Bracket | Position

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
    ``true``, ``1e-07`` and the like are quoted, so ``"true"`` and ``True``
    render differently.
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
    """A key as a path writes it inside the brackets.

    One part is bare when it can be, JSON otherwise; the parts of a composite
    key are each so written, joined by commas:
    ``"10.0.0.0",24,"192.168.1.1",GE3``. ``parse_key_text`` reads it back.
    """
    if isinstance(value, tuple):
        return ",".join(_render_key(part) for part in value)
    return _render_key(value)


def render_tokens(tokens: Sequence[Token]) -> str:
    out: list[str] = []
    for token in tokens:
        match token:
            case Bracket(key):
                out.append(f"[{key_text(key)}]")
            case Name(value):
                name = value if _BARE_NAME.fullmatch(value) else json.dumps(value)
                out.append(f".{name}" if out else name)
            case Position(index):
                if index < 0:
                    raise ValueError(f"list position cannot be negative: {index}")
                out.append(f"[#{index}]")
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


def _parse_name(text: str, index: int) -> tuple[Name, int]:
    if text.startswith('"', index):
        value, end = _decode_string(text, index)
        return Name(value), end
    found = _BARE_NAME.match(text, index)
    if found is None:
        raise _malformed(text, index, "expected a name")
    return Name(found.group()), found.end()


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


def parse_key_text(text: str) -> tuple[KeyScalar, ...]:
    """The parts of the key that ``key_text`` writes as *text*.

    There is one part for a single key.

    Raises ``ValueError`` if *text* is not what ``key_text`` writes.
    """
    parts, end = _parse_key_parts(text, 0, "key")
    if end != len(text):
        raise _malformed(text, end, "expected ',' or the end", "key")
    return parts


def _parse_bracket(text: str, index: int) -> tuple[Bracket | Position, int]:
    """The token in the brackets that open at *index*, and where it ends."""
    start = index + 1
    token: Bracket | Position
    if text.startswith("#", start):
        end = text.find("]", start)
        if end < 0:
            raise _malformed(text, index, "unclosed '['")
        if _POSITION.fullmatch(text, start + 1, end) is None:
            raise _malformed(text, start, "bad list position")
        token = Position(int(text[start + 1 : end]))
    else:
        parts, end = _parse_key_parts(text, start, "path")
        token = Bracket(parts[0] if len(parts) == 1 else parts)
    if not text.startswith("]", end):
        raise _malformed(text, end, "expected ']'")
    return token, end + 1


def parse_tokens(text: str) -> tuple[Token, ...]:
    tokens: list[Token] = []
    index = 0
    while index < len(text):
        token: Token
        if text[index] == "[":
            token, index = _parse_bracket(text, index)
        else:
            if tokens:
                if text[index] != ".":
                    raise _malformed(text, index, "expected '.' or '['")
                index += 1
            token, index = _parse_name(text, index)
        tokens.append(token)
    return tuple(tokens)
