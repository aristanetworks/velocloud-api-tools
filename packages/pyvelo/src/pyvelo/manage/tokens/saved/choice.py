"""The saved tokens of a VCO with their levels, and the choice of one of them."""

from collections import Counter
from collections.abc import Generator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Final, Literal, NamedTuple

from pyvelo.manage.tokens.messages import printable, refusal
from pyvelo.manage.tokens.opening import opened
from pyvelo.manage.tokens.saved.file import (
    OwnedToken,
    SavedToken,
    TokenFile,
    VcoTokens,
    changing_tokens,
)
from pyvelo.manage.tokens.saved.saving import CHANGED_MEANWHILE, Place, tell_waiting
from pyvelo.manage.tokens.vco.levels import (
    EnterpriseLevel,
    Level,
    MspLevel,
    OperatorLevel,
    OwnedLevel,
    owner_shown,
    saved_token,
    token_of,
    who_has,
)

type LevelWord = Literal["operator", "msp", "enterprise"]
"""A level as the command line names it."""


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
            return self.level.kind
        return owner_shown(self.level, by_id=self.by_id)

    @property
    def who(self) -> str:
        """The user with the MSP or enterprise, as a message names them."""
        return who_has(self.level, self.token.user, by_id=self.by_id)

    def named(self, host: str) -> str:
        """The token, saved for *host*, as a message names it."""
        return f"the {token_of(self.level, self.token.user, host, by_id=self.by_id)}"


def saved_tokens(kept: VcoTokens) -> list[ChosenToken]:
    """Every token *kept* for a VCO: the operator's, the MSPs', the enterprises'."""
    operators = [] if kept.operator is None else [kept.operator]
    return [
        *(ChosenToken(OperatorLevel(), token) for token in operators),
        *_owned(MspLevel, kept.msps),
        *_owned(EnterpriseLevel, kept.enterprises),
    ]


def _owned(
    level: type[MspLevel | EnterpriseLevel], saved: Mapping[int, OwnedToken]
) -> list[ChosenToken]:
    times = Counter(token.name for token in saved.values())
    return [
        ChosenToken(
            level(owner_id=id_, name=token.name, user_id=token.user_id),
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


_LEVELS: Final[Mapping[LevelWord, type[Level]]] = {
    "operator": OperatorLevel,
    "msp": MspLevel,
    "enterprise": EnterpriseLevel,
}


def level_word(level: Level) -> LevelWord:
    """*level* as the command line names it."""
    return next(word for word, type_ in _LEVELS.items() if type(level) is type_)


def chosen_token(
    host: str, kept: VcoTokens, level: LevelWord, name: str | None
) -> ChosenToken:
    """The one token *kept* for *host* at *level* that *name* fits.

    *name* is that of the MSP or enterprise in any case, or its ID, or None for the only
    one. Raises `CommandEndedError` when that is not one token.
    """
    # What was typed is never repeated: it can be a secret.
    if level == "operator" and name is not None:
        raise refusal("the token of an operator has no NAME: leave it out")
    type_ = _LEVELS[level]
    owner = type_.kind
    saved = [one for one in saved_tokens(kept) if type(one.level) is type_]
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


def chosen_again(kept: VcoTokens, first: ChosenToken) -> ChosenToken:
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

    def choice(host: str, kept: VcoTokens) -> ChosenToken:
        return chosen_token(host, kept, order.level, order.name)

    host, path, certificate, kept = opened(order.host, trust=order.trust, check=choice)
    first = choice(host, kept)
    with changing_tokens(path, waiting=tell_waiting) as file:
        chosen = chosen_again(file.tokens.kept_for(host), first)
        yield Place(file, host, certificate), chosen
