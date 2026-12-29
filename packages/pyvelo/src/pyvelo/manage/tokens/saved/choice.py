"""The choice of one saved token by its level and the name of its MSP or enterprise."""

from collections.abc import Mapping
from typing import Literal, NamedTuple

from pyvelo.manage.tokens.messages import CommandEndedError, printable, refusal
from pyvelo.manage.tokens.saved.file import OwnedToken, SavedToken, VcoTokens
from pyvelo.manage.tokens.vco.levels import (
    EnterpriseLevel,
    Level,
    MspLevel,
    OperatorLevel,
    by_name,
)

type LevelWord = Literal["operator", "msp", "enterprise"]
"""A level as the command line names it."""


class ChosenToken(NamedTuple):
    """A saved token and its level."""

    level: Level
    token: SavedToken


def chosen_token(
    host: str, kept: VcoTokens, level: LevelWord, name: str | None
) -> ChosenToken:
    """The one token *kept* for *host* at *level* that *name* fits.

    *name* is that of the MSP or enterprise in any case, or its ID where no name fits,
    or None for the only one. Raises `CommandEndedError` when that is not one token.
    """
    match level:
        case "operator":
            if name is not None:
                # What was typed is never repeated: it can be a secret.
                raise refusal("the token of an operator has no NAME: leave it out")
            if kept.operator is None:
                raise _none_saved(host, "operator")
            return ChosenToken(OperatorLevel(), kept.operator)
        case "msp":
            id_, token = _only_one(host, "MSP", kept.msps, name)
            msp = MspLevel(owner_id=id_, name=token.name, user_id=token.user_id)
            return ChosenToken(msp, token)
        case "enterprise":
            id_, token = _only_one(host, "enterprise", kept.enterprises, name)
            enterprise = EnterpriseLevel(
                owner_id=id_, name=token.name, user_id=token.user_id
            )
            return ChosenToken(enterprise, token)


def _only_one(
    host: str,
    owner: Literal["MSP", "enterprise"],
    saved: Mapping[int, OwnedToken],
    name: str | None,
) -> tuple[int, OwnedToken]:
    if not saved:
        raise _none_saved(host, owner)
    fitting = by_name(saved if name is None else _named(saved, name))
    if not fitting:
        raise refusal(
            f"no {owner} with this name or ID has a token saved for {host}: see token"
            " list"
        )
    if len(fitting) > 1:
        which, how = (
            ("", "name one, or give its ID")
            if name is None
            else (" of this name", "give the ID")
        )
        first = f"{len(fitting)} {owner}s{which} have a token saved for {host}; {how}:"
        lines = [f"  {printable(one.name)} (ID {id_})" for id_, one in fitting]
        raise refusal("\n".join([first, *lines]))
    return fitting[0]


def _named(saved: Mapping[int, OwnedToken], name: str) -> Mapping[int, OwnedToken]:
    wanted = name.casefold()
    named = {id_: one for id_, one in saved.items() if one.name.casefold() == wanted}
    return named or {id_: one for id_, one in saved.items() if str(id_) == name}


def _none_saved(
    host: str, owner: Literal["operator", "MSP", "enterprise"]
) -> CommandEndedError:
    return refusal(f"no token of an {owner} is saved for {host}: see token list")
