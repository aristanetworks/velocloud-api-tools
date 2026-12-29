"""The saved tokens of a VCO with their levels, and the choice of one of them."""

from collections import Counter
from collections.abc import Mapping
from typing import Final, Literal, NamedTuple

from pyvelo.manage.tokens.messages import printable, refusal
from pyvelo.manage.tokens.saved.file import OwnedToken, SavedToken, TokenFile, VcoTokens
from pyvelo.manage.tokens.saved.saving import CHANGED_MEANWHILE
from pyvelo.manage.tokens.vco.levels import (
    EnterpriseLevel,
    Level,
    MspLevel,
    OperatorLevel,
    OwnedLevel,
    owner_shown,
    saved_token,
    who_has,
)

type LevelWord = Literal["operator", "msp", "enterprise"]
"""A level as the command line names it."""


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
            return "operator"
        return owner_shown(self.level, by_id=self.by_id)

    @property
    def who(self) -> str:
        """The user with the MSP or enterprise, as a message names them."""
        return who_has(self.level, self.token.user, by_id=self.by_id)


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


class _LevelText(NamedTuple):
    type_: type[Level]
    owner: str


_LEVELS: Final[Mapping[LevelWord, _LevelText]] = {
    "operator": _LevelText(OperatorLevel, "operator"),
    "msp": _LevelText(MspLevel, "MSP"),
    "enterprise": _LevelText(EnterpriseLevel, "enterprise"),
}


def level_word(level: Level) -> LevelWord:
    """*level* as the command line names it."""
    return next(word for word, one in _LEVELS.items() if isinstance(level, one.type_))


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
    type_, owner = _LEVELS[level]
    saved = [one for one in saved_tokens(kept) if isinstance(one.level, type_)]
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
