"""The saved tokens of a VCO with their levels, and the choice of one of them."""

import shlex
from collections import Counter
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final, NamedTuple

from pyvelo.manage.printable import printable
from pyvelo.manage.tokens.messages import CommandEndedError, refusal, to_copy
from pyvelo.manage.tokens.opening import looked_up
from pyvelo.manage.tokens.saved.file import (
    SavedToken,
    TokenFile,
    VcoTokens,
    changing_tokens,
)
from pyvelo.manage.tokens.saved.saving import CHANGED_MEANWHILE, Place, tell_waiting
from pyvelo.manage.tokens.vco.levels import (
    OWNER_KINDS,
    SHOWN,
    Level,
    LevelWord,
    OperatorLevel,
    OwnedLevel,
    OwnerKind,
    owner_shown,
    saved_token,
    token_of,
    who_has,
)

SOON_DAYS: Final = 7
"""A token that expires within so many days is to be renewed."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SavedTokenOrder:
    """Which saved token a command line names."""

    host: str
    level: LevelWord
    name: str | None
    """The name or ID of the MSP or enterprise; None for the only one."""
    trust: str | None


class ChosenToken(NamedTuple):
    """A saved token and its level."""

    level: Level
    token: SavedToken
    by_id: bool = False
    """Whether another MSP or enterprise has the same name, so that the ID is shown."""

    @property
    def whose(self) -> str:
        """The operator, or the MSP or enterprise, as `token list` shows it."""
        if isinstance(self.level, OperatorLevel):
            return self.level.shown
        return owner_shown(self.level, by_id=self.by_id)

    @property
    def who(self) -> str:
        """The user with the MSP or enterprise, as a message names them."""
        return who_has(self.level, self.token.user, by_id=self.by_id)

    def named(self, host: str) -> str:
        """The token, saved for *host*, as a message names it."""
        return f"the {token_of(self.level, self.token.user, host, by_id=self.by_id)}"

    def misfiled(self, host: str, owner: str) -> CommandEndedError:
        """The refusal of the token, saved for *host*, as one for *owner* in truth."""
        who = who_has(self.level, self.token.user, by_id=True)
        return refusal(
            f"the token saved for {who} on {host} is one for {owner}; save it under its"
            f" present owner with:\n{to_copy(f'token add {shlex.quote(host)}')}"
        )


def saved_tokens(kept: VcoTokens) -> list[ChosenToken]:
    """Every token *kept* for a VCO: the operator's, the MSPs', the enterprises'."""
    operators = [] if kept.operator is None else [kept.operator]
    return [
        *(ChosenToken(OperatorLevel(), token) for token in operators),
        *(one for kind in OWNER_KINDS.values() for one in _owned(kind, kept)),
    ]


def _owned(kind: OwnerKind, kept: VcoTokens) -> list[ChosenToken]:
    saved = kept.owned(kind.section)
    times = Counter(token.name for token in saved.values())
    return [
        ChosenToken(
            OwnedLevel(kind=kind, owner_id=id_, name=token.name, user_id=token.user_id),
            token,
            by_id=times[token.name] > 1,
        )
        for id_, token in sorted(
            saved.items(), key=lambda item: (item[1].name.casefold(), item[0])
        )
    ]


def tokens_of_every_host(tokens: TokenFile) -> list[tuple[str, ChosenToken]]:
    """Every token in the file with its VCO's host, in the order of the hosts."""
    return [
        (host, one)
        for host, kept in sorted(tokens.vcos.items())
        for one in saved_tokens(kept)
    ]


def expires_soon(token: SavedToken, now: datetime) -> bool:
    """Whether *token* has at most `SOON_DAYS` left, or has expired."""
    return token.expires <= now + timedelta(days=SOON_DAYS)


def renew_command(host: str, level: Level, kept: VcoTokens) -> str:
    """The command for the token of *level*, with the ID if *kept* has several."""
    command = f"token renew {shlex.quote(host)} {level.word}"
    same = [one for one in saved_tokens(kept) if one.level.word == level.word]
    if isinstance(level, OwnedLevel) and len(same) > 1:
        return f"{command} {level.owner_id}"
    return command


def _chosen_token(
    host: str, kept: VcoTokens, level: LevelWord, name: str | None
) -> ChosenToken:
    """The one token *kept* for *host* at *level* that *name* fits.

    *name* can be an ID, or None for the only one. Refuses when that is not one token.
    """
    # What was typed is never repeated: it can be a secret.
    if level == "operator" and name is not None:
        raise refusal("the token of an operator has no NAME: leave it out")
    owner = SHOWN[level]
    saved = [one for one in saved_tokens(kept) if one.level.word == level]
    if not saved:
        raise refusal(f"no token of an {owner} is saved for {host}: see token list")
    fitting = saved if name is None else _fitting(saved, name)
    if not fitting:
        raise refusal(
            f"no {owner} with this name or ID has a token saved for {host}: see token"
            " list"
        )
    if len(fitting) > 1:
        first = (
            f"{len(fitting)} {owner}s have a token saved for {host}; name one, or give"
            " its ID:"
            if name is None
            else f"{len(fitting)} {owner}s with a token saved for {host} have this as"
            " name or ID; give a name or ID that only one of them has:"
        )
        lines = [
            f"  {printable(one.level.name)} (ID {one.level.owner_id})"
            for one in fitting
            if isinstance(one.level, OwnedLevel)
        ]
        raise refusal("\n".join([first, *lines]))
    return fitting[0]


def _fitting(saved: list[ChosenToken], name: str) -> list[ChosenToken]:
    """Those that have *name* as name or ID; the ID decides between equal names."""
    owned = [(one, one.level) for one in saved if isinstance(one.level, OwnedLevel)]
    wanted = name.casefold()
    named = [one for one, level in owned if level.name.casefold() == wanted]
    with_id = [one for one, level in owned if str(level.owner_id) == name]
    if any(one in named for one in with_id):
        return with_id
    return [one for one in saved if one in named or one in with_id]


def _chosen_again(kept: VcoTokens, first: ChosenToken) -> ChosenToken:
    """The token *kept* by now for the same operator, MSP or enterprise as *first*.

    Raises `CommandEndedError` when there is none.
    """
    now = saved_token(kept, first.level)
    for one in saved_tokens(kept):
        if one.token is now:
            return one
    raise refusal(CHANGED_MEANWHILE)


@contextmanager
def chosen_place(order: SavedTokenOrder) -> Generator[tuple[Place, ChosenToken]]:
    """Hold the tokens file for a change of the one token that *order* names.

    The token is chosen before the VCO is contacted, and again once the file is held.
    """
    found = looked_up(order.host)
    first = _chosen_token(found.host, found.kept, order.level, order.name)
    host, path, certificate = found.opened(trust=order.trust)
    with changing_tokens(path, waiting=tell_waiting) as file:
        chosen = _chosen_again(file.tokens.kept_for(host), first)
        yield Place(file, host, certificate), chosen
