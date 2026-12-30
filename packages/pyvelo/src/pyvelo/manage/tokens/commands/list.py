"""`token list`: show which API tokens are saved, without their values."""

import os
import sys
from datetime import UTC, datetime

from pyvelo.manage.exit_codes import FAILED
from pyvelo.manage.tokens.endings import Progress, carried_out
from pyvelo.manage.tokens.messages import CommandEndedError, printable, unwritten
from pyvelo.manage.tokens.saved.choice import tokens_of_every_host
from pyvelo.manage.tokens.saved.file import SavedToken, read_tokens, tokens_path


def list_tokens() -> int:
    """Show every saved token, and contact nobody; the exit status."""
    return carried_out(_show, Progress(nothing="nothing was shown"))


def _show() -> None:
    failure = unwritten(sys.stdout, f"{_table() or 'no tokens are saved'}\n")
    if failure is not None and not failure.reader_gone:
        raise CommandEndedError(
            FAILED, f"the list cannot be written to standard output: {failure.reason}"
        )


def _table() -> str:
    now = datetime.now(UTC)
    tokens = read_tokens(tokens_path(os.environ))
    rows = [
        (host, one.whose, printable(one.token.user), _validity(one.token, now))
        for host, one in tokens_of_every_host(tokens)
    ]
    widths = [max(map(len, column)) for column in zip(*rows, strict=True)]
    return "\n".join(
        "  ".join(
            cell.ljust(width) for cell, width in zip(row, widths, strict=True)
        ).rstrip()
        for row in rows
    )


def _validity(token: SavedToken, now: datetime) -> str:
    word = "valid until" if token.expires > now else "expired"
    return f"{word} {token.expires.date()}"
