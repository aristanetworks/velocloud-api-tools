"""How a token command ends: what it did, told in lines, and its exit status."""

import asyncio
import signal
from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from pathlib import Path
from typing import Final, NamedTuple

from pyvelo.manage.ending_signals import ending_like_ctrl_c
from pyvelo.manage.exit_codes import NOT_DONE, STOPPED
from pyvelo.manage.tokens.messages import (
    VCO_FAILURES,
    CommandEndedError,
    conclude,
    note,
    printable,
    refusal,
    told,
)
from pyvelo.manage.tokens.saved.file import SavedToken, TokenFileError
from pyvelo.manage.tokens.vco.login import LoginRefused


@dataclass
class Progress:
    """What a command did so far; it is told however the command ends."""

    nothing: str
    """What is told when the command is stopped and there is nothing else to tell."""
    unsaved: str | None = None
    """What is told beside a failure, as long as nothing was saved."""
    result: str | None = None
    status: int = 0
    """The exit status when no error ends the command."""
    old: SavedToken | None = None
    """The saved token that the one of this command is to replace."""
    replaced: SavedToken | None = None
    """An old token that is out of the file and may still work."""
    ended: SavedToken | None = None
    """The old token once it does not work any more."""
    ended_before: bool = False
    """Whether that was so before the command."""
    not_revoked: str | None = None
    """Why the revoke of the token that is left failed, if it was tried."""

    def lines(self) -> list[str]:
        """What there is to tell, one sentence a line."""
        lines = [] if self.result is None else [self.result]
        if self.replaced is not None:
            until = f", valid until {self.replaced.expires.date()}"
            old = _old(self.replaced, until)
            lines.append(f"{old} may still work: {self.by_hand()}")
        if self.ended is not None:
            lines += self.about_ended(self.ended)
        return lines

    def about_ended(self, old: SavedToken) -> list[str]:
        """What there is to tell about the *old* token, which does not work any more."""
        how = "did not work any more" if self.ended_before else "was revoked"
        return [f"{_old(old)} {how}"]

    @property
    def so_far(self) -> str:
        """What there is to tell when the command is stopped now."""
        return "\n".join(self.lines() or [self.nothing])

    def done(self, result: str) -> None:
        """Keep that the user has the token, and that the old one is left to revoke."""
        self.result = result
        self.replaced = self.old

    def may_be_saved(self, path: Path, new: SavedToken) -> None:
        """Keep that nobody knows whether *path* has *new* or what it had before."""
        if self.old is None:
            self.done(f"{self.new_token} may be saved in {path}: see token list")
            return
        self.done(
            f"{path} has one of these two tokens, and which one is not known:\n"
            f"  {_with_id(self.new_token, new)}\n"
            f"  {_with_id('the old token', self.old)}\n"
            "look for the token_id in the file, and revoke the one that is not there in"
            " the VCO's web interface"
        )
        # A line of its own would have the user revoke it, saved or not.
        self.replaced = None

    @property
    def new_token(self) -> str:
        """The token of this command, as a line names it."""
        return "the new token"

    def by_hand(self) -> str:
        """What the user does about the token that is left."""
        by_hand = "revoke it in the VCO's web interface"
        if self.not_revoked is None:
            return by_hand
        return f"{by_hand}; the command could not: {' '.join(self.not_revoked.split())}"

    @property
    def something_left(self) -> bool:
        """Whether a token is left that the user has to see to."""
        return self.replaced is not None


def _with_id(named: str, token: SavedToken) -> str:
    return f"{named} (ID {token.token_id}, valid until {token.expires.date()})"


def _old(token: SavedToken, more: str = "") -> str:
    user = printable(token.user)
    return f"the old token (ID {token.token_id}, made for {user}{more})"


def carried_out(
    work: Callable[[], None], progress: Progress, *, only_notes: bool = False
) -> int:
    """Do *work*, which keeps *progress*, and tell how it ended; the exit status.

    With *only_notes* nothing is told on standard output. An error that no command
    foresees is raised, after what there is to tell.
    """
    with ending_like_ctrl_c() as came:
        try:
            end = ended(work, progress)
            tell = note if only_notes or end.status == 1 else conclude
            if end.text:
                tell(end.text)
        except KeyboardInterrupt:
            note(f"stopped: {progress.so_far}\n")
            return STOPPED + (came[0] if came else signal.SIGINT)
        except Exception:
            note(f"{progress.so_far}\n")
            raise
        return end.status


class End(NamedTuple):
    """How a piece of work ended."""

    status: int
    text: str
    """What there is to tell, in whole lines."""


def ended(work: Callable[[], None], progress: Progress) -> End:
    """Do *work*, which keeps *progress*; how it ended, with its failure as text."""
    status, lines = 0, list[str]()
    try:
        work()
        status = progress.status
    except CommandEndedError as ended:
        status, lines = ended.status, [str(ended)]
    except (LoginRefused, TokenFileError) as error:
        ended = refusal(str(error))
        status, lines = ended.status, [str(ended)]
    except VCO_FAILURES as error:
        status, lines = 1, [told(error)]
    if progress.something_left:
        status = NOT_DONE
    lines += progress.lines()
    if status == 1 and progress.result is None and progress.unsaved is not None:
        lines.append(progress.unsaved)
    return End(status, "".join(f"{line}\n" for line in lines))


AWAITED_REVOKE: Final = "waiting for the answer to the revoke, which can take 5 seconds"
"""What Ctrl-C waits for while a token revokes itself."""


async def telling_when_stopped[T](
    work: Coroutine[object, object, T], waiting: str
) -> T:
    """The result of *work*; on Ctrl-C, say at once what its end is *waiting* for."""
    task = asyncio.create_task(work)
    try:
        _ = await asyncio.wait({task})
    except asyncio.CancelledError:
        note(f"stopping: {waiting}\n")
        _ = task.cancel()
        _ = await asyncio.gather(task, return_exceptions=True)
        raise
    return task.result()
