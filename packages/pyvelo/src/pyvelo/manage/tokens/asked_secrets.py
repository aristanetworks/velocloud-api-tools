"""Asking the user for a password or an API token."""

import getpass
import sys
import warnings
from typing import Final, NamedTuple

from pydantic import SecretStr

from pyvelo.manage.tokens.messages import (
    refusal,
)

_LONGEST_SECRET: Final = 4096


class SecretKind(NamedTuple):
    """A secret that a command asks for."""

    name: str
    prompt: str
    option: str
    """The option to read it from standard input."""
    stripped: bool
    """Whether blanks around it are no part of it."""


PASSWORD: Final = SecretKind(
    "password", "Password: ", "--password-stdin", stripped=False
)
API_TOKEN: Final = SecretKind(
    "API token", "API token: ", "--token-stdin", stripped=True
)


def asked_secret(kind: SecretKind, *, piped: bool) -> SecretStr:
    """The secret, from standard input if *piped*, else asked for at the terminal."""
    text = _piped(kind.name) if piped else _typed(kind)
    if kind.stripped:
        text = text.strip()
    if not text:
        raise refusal(f"the {kind.name} is empty")
    return SecretStr(text)


def _typed(kind: SecretKind) -> str:
    """What is typed at the terminal, which does not show it."""
    try:
        with warnings.catch_warnings():
            # The warning comes before anything is typed.
            warnings.simplefilter("error", getpass.GetPassWarning)
            return getpass.getpass(kind.prompt)
    except getpass.GetPassWarning as error:
        raise refusal(
            f"this terminal would show the {kind.name} while it is typed; use another"
            f" one, or {kind.option}"
        ) from error
    except EOFError:
        return ""
    except UnicodeDecodeError:
        raise refusal(f"the {kind.name} is not text this terminal can send") from None


def _piped(what: str) -> str:
    """The one line on standard input, without its line end; *what* names it."""
    if sys.stdin is None:  # pyright: ignore[reportUnnecessaryComparison]  # it is None when the process starts with it closed
        raise refusal("standard input is closed")
    piped = sys.stdin.buffer.read(_LONGEST_SECRET + len("\r\n") + 1)
    line, ended, more = piped.partition(b"\n")
    if ended:
        line = line.removesuffix(b"\r")
    if len(line) > _LONGEST_SECRET:
        raise refusal(f"the {what} is longer than {_LONGEST_SECRET} bytes")
    if more:
        raise refusal(f"standard input holds more than the one line of the {what}")
    try:
        return line.decode()
    except UnicodeDecodeError:
        raise refusal(f"the {what} is not UTF-8 text") from None
