"""What the token commands tell the user, without a secret in it."""

import os
import sys
from contextlib import suppress
from typing import Final, NamedTuple, TextIO

from pydantic import ValidationError

from pyvelo.client.exceptions import VcoHttpError, VcoOperationError
from pyvelo.core.errors import VcoError
from pyvelo.core.json import Json
from pyvelo.manage.command_line import PROGRAM
from pyvelo.manage.exit_codes import REFUSED
from pyvelo.manage.tokens.vco.calls import UnreadableAnswerError


class CommandEndedError(Exception):
    """Ends a token command with an exit status; the message is for the user."""

    def __init__(self, status: int, message: str) -> None:
        """The end with *status*, told as *message*, which holds no secret."""
        self.status: int = status
        super().__init__(message)


def refusal(message: str) -> CommandEndedError:
    """The end of a command that is refused before anything changed."""
    return CommandEndedError(REFUSED, f"refused: {message}")


def to_copy(command: str) -> str:
    """*command* of this command line as a line of its own that can be run as it is."""
    return f"  {PROGRAM} {command}"


VCO_FAILURES: Final = (
    OSError,
    VcoError,
    UnreadableAnswerError,
    ValidationError,
)
"""What a login or a client can raise when a call fails."""


def told(error: Exception) -> str:
    """One of `VCO_FAILURES` as text that quotes no request, and escapes the VCO's."""
    match error:
        case VcoHttpError():
            return f"the VCO answered with HTTP {error.status_code}"
        case ValidationError():
            return "an answer of the VCO cannot be read"
        case VcoOperationError():
            # Built again, because its text has line breaks that are not the VCO's.
            shown = VcoOperationError(
                error.operation,
                printable(error.error),
                code=error.code,
                data=_printable_json(error.data),
            )
            return str(shown)
        case _:
            return printable(str(error))


def _printable_json(value: Json) -> Json:
    if isinstance(value, str):
        return printable(value)
    if isinstance(value, list):
        return [_printable_json(one) for one in value]
    if isinstance(value, dict):
        return {name: _printable_json(one) for name, one in value.items()}
    return value


def printable(name: str) -> str:
    """*name* with its line breaks, escape sequences and the like escaped."""
    return "".join(
        one if one.isprintable() else one.encode("unicode_escape").decode()
        for one in name
    )


class Unwritten(NamedTuple):
    """Why a text could not be written."""

    reason: str
    reader_gone: bool = False


def unwritten(stream: TextIO | None, text: str) -> Unwritten | None:
    """Write *text* to *stream* at once; why that failed, or None.

    What *stream* cannot encode is escaped.
    """
    if stream is None:
        return Unwritten("it is closed")
    encoding = stream.encoding or "utf-8"
    try:
        _ = stream.write(text.encode(encoding, "backslashreplace").decode(encoding))
        stream.flush()
    except OSError as error:
        # The text is still in the buffer, and Python writes that again when it ends.
        with suppress(OSError), open(os.devnull, "wb") as nowhere:  # noqa: PTH123  # not a path of ours
            _ = os.dup2(nowhere.fileno(), stream.fileno())
        return Unwritten(
            error.strerror or type(error).__name__,
            reader_gone=isinstance(error, BrokenPipeError),
        )
    return None


def note(text: str) -> None:
    """Write *text* to standard error, if there is one."""
    _ = unwritten(sys.stderr, text)


def conclude(text: str) -> None:
    """Write *text* to standard output, or to standard error if that is not possible."""
    if unwritten(sys.stdout, text) is not None:
        note(text)
