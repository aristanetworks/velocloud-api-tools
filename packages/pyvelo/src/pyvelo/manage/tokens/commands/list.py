"""`token list`: show which API tokens are saved, without their values."""

import os
import sys
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime

from pyvelo.manage.tokens.endings import Progress, carried_out
from pyvelo.manage.tokens.messages import CommandEndedError, printable, unwritten
from pyvelo.manage.tokens.saved.file import (
    SavedToken,
    VcoTokens,
    read_tokens,
    tokens_path,
)


def list_tokens() -> int:
    """Show every saved token, and contact nobody; the exit status."""
    return carried_out(_show, Progress(nothing="nothing was shown"))


def _show() -> None:
    failure = unwritten(sys.stdout, f"{_table() or 'no tokens are saved'}\n")
    if failure is not None and not failure.reader_gone:
        raise CommandEndedError(
            1, f"the list cannot be written to standard output: {failure.reason}"
        )


def _table() -> str:
    now = datetime.now(UTC)
    vcos = sorted(read_tokens(tokens_path(os.environ)).vcos.items())
    rows = [
        (host, whose, printable(token.user), _validity(token, now))
        for host, kept in vcos
        for whose, token in _by_level(kept)
    ]
    widths = [max(map(len, column)) for column in zip(*rows, strict=True)]
    return "\n".join(
        "  ".join(
            cell.ljust(width) for cell, width in zip(row, widths, strict=True)
        ).rstrip()
        for row in rows
    )


def _by_level(kept: VcoTokens) -> Iterator[tuple[str, SavedToken]]:
    """The tokens of one VCO, each with whose it is."""
    if kept.operator is not None:
        yield "operator", kept.operator
    for level, tokens in (("MSP", kept.msps), ("enterprise", kept.enterprises)):
        times = Counter(token.name for token in tokens.values())
        for owner_id, token in sorted(
            tokens.items(), key=lambda item: (item[1].name.casefold(), item[0])
        ):
            by_id = f" (ID {owner_id})" if times[token.name] > 1 else ""
            yield f"{level} {printable(token.name)}{by_id}", token


def _validity(token: SavedToken, now: datetime) -> str:
    word = "valid until" if token.expires > now else "expired"
    return f"{word} {token.expires.date()}"
