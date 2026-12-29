"""`token renew`: make a new API token with an old one, which then ends itself."""

import asyncio
import os
import shlex
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final, NamedTuple

from pydantic import SecretStr

from pyvelo.client.credentials import get_vco_credentials
from pyvelo.client.exceptions import (
    VcoCredentialsError,
    VcoOperationError,
    is_dead_token,
)
from pyvelo.manage.exit_codes import NOT_DONE
from pyvelo.manage.tokens.certificate import checking
from pyvelo.manage.tokens.endings import (
    Progress,
    carried_out,
    ended,
    telling_when_stopped,
)
from pyvelo.manage.tokens.hosts import client_host
from pyvelo.manage.tokens.messages import conclude, note, printable, refusal, told
from pyvelo.manage.tokens.opening import opened
from pyvelo.manage.tokens.saved.choice import (
    ChosenToken,
    LevelWord,
    chosen_again,
    chosen_token,
    level_word,
    saved_tokens,
    tokens_of_every_host,
)
from pyvelo.manage.tokens.saved.file import (
    SavedToken,
    VcoTokens,
    changing_tokens,
    read_tokens,
    tokens_path,
)
from pyvelo.manage.tokens.saved.saving import Place, described, save_token, tell_waiting
from pyvelo.manage.tokens.vco.calls import signed_in
from pyvelo.manage.tokens.vco.identity import (
    asked_owner,
    days_made_for,
    refuse_unsendable,
    same_token,
)
from pyvelo.manage.tokens.vco.levels import (
    Level,
    OperatorLevel,
    OwnedLevel,
    saved_token,
    token_entry,
    who_has,
)
from pyvelo.manage.tokens.vco.making import (
    CreationProgress,
    TokenMaker,
    TokenOrder,
    print_token,
    refuse_closed_output,
)

_SOON_DAYS: Final = 7


@dataclass(frozen=True, slots=True, kw_only=True)
class RenewOrder:
    """What the command line of `renew` asks for one saved token."""

    host: str
    level: LevelWord
    name: str | None
    days: int | None
    """None for as many as the old token was made for."""
    trust: str | None


def renew_token(order: RenewOrder) -> int:
    """Renew a saved token as *order* asks, and tell how it ended; the exit status."""
    progress = _new_progress()
    return carried_out(lambda: _choose_and_renew(order, progress), progress)


def renew_printed(days: int | None, trust: str | None) -> int:
    """Renew the token in `VCO_TOKEN` and print the new one; the exit status."""
    progress = _new_progress()
    return carried_out(
        lambda: _renew_and_print(days, trust, progress), progress, only_notes=True
    )


def renew_expiring() -> int:
    """Renew every saved token that expires soon, telling each; the exit status."""
    progress = Progress(nothing="nothing was sent")
    return carried_out(lambda: _renew_each(progress), progress)


def refuse_unnamed() -> int:
    """Refuse a `renew` that does not say which token; the exit status."""

    def refuse() -> None:
        raise refusal(
            "say which token to renew: a saved one with HOST and its level, those that"
            " expire soon with --expiring, or the one in VCO_HOST and VCO_TOKEN with"
            " --print"
        )

    return carried_out(refuse, _new_progress())


def _new_progress() -> CreationProgress:
    return CreationProgress(nothing="nothing was sent", tells_ended=False)


class _OldToken(NamedTuple):
    """The token to renew, and what is told when it cannot be."""

    host: str
    certificate: str | None
    token: SecretStr
    days: int | None
    """How long the new one is made for; None for as long as this one was."""
    dead: str
    malformed: str
    command: str
    """The command that renews this token, up to its options."""

    def creation_refused(self, error: VcoOperationError) -> str:
        """What is told when the VCO refuses to make the new one."""
        if is_dead_token(error):
            return self.dead
        return (
            f"{told(error)}\n"
            f"if the lifetime is the reason, run: {self.command} --days N"
        )


def _renewed(
    old: _OldToken,
    progress: CreationProgress,
    *,
    check: Callable[[Level, str], None],
    hand_over: Callable[[Level, SavedToken], None],
) -> None:
    """Make a new token with *old*, *hand_over* it, and let *old* revoke itself.

    *check* gets the level and the user that the VCO names for *old*, and can refuse
    before anything is made.
    """
    refuse_unsendable(old.token, malformed=old.malformed)
    progress.nothing = "the token was not renewed"
    asyncio.run(
        telling_when_stopped(
            _make(old, progress, check, hand_over),
            "waiting for the VCO, which can take 10 seconds",
        )
    )


async def _make(
    old: _OldToken,
    progress: CreationProgress,
    check: Callable[[Level, str], None],
    hand_over: Callable[[Level, SavedToken], None],
) -> None:
    verify = checking(old.certificate)
    async with signed_in(old.host, old.token, verify=verify, read_only=False) as sender:
        level, details = await asked_owner(
            sender, dead=old.dead, malformed=old.malformed
        )
        user = details.owner.username
        check(level, user)
        days = days_made_for(details) if old.days is None else old.days
        progress.old = token_entry(level, old.token, details, lifetime_days=days)
        order = TokenOrder(
            level=level,
            username=user,
            user_is="the user of the old token",
            days=days,
            refused=old.creation_refused,
        )
        maker = TokenMaker(old.host, order, progress, verify=verify)
        await maker.make(sender, lambda new: hand_over(level, new))


def _choose_and_renew(order: RenewOrder, progress: CreationProgress) -> None:
    def choice(host: str, kept: VcoTokens) -> ChosenToken:
        return chosen_token(host, kept, order.level, order.name)

    host, path, certificate, kept = opened(order.host, trust=order.trust, check=choice)
    first = choice(host, kept)
    with changing_tokens(path, waiting=tell_waiting) as file:
        chosen = chosen_again(file.tokens.kept_for(host), first)
        _renew_saved(Place(file, host, certificate), chosen, order.days, progress)


def _renew_saved(
    place: Place, chosen: ChosenToken, days: int | None, progress: CreationProgress
) -> None:
    """Put a new token in the *place* of the *chosen* one."""
    host = place.host
    by_id = chosen._replace(by_id=True)

    def check(level: Level, user: str) -> None:
        if not _same_owner(level, chosen.level):
            raise refusal(
                f"the token saved for {by_id.who} on {host} is one for"
                f" {who_has(level, user, by_id=True)}; save it under its present owner"
                f" with:\n  token add {shlex.quote(host)}"
            )

    def hand_over(level: Level, new: SavedToken) -> None:
        made = described(host, level, new, by_id=chosen.by_id)
        save_token(place, level, new, progress, result=f"renewed the {made}")

    anew = (
        f"make a new one with:\n  {_create_command(host, chosen)}\n"
        "or save one made in the VCO's web interface with:\n"
        f"  token add {shlex.quote(host)} --replace"
    )
    named = f"the token for {chosen.who} on {host}"
    old = _OldToken(
        host=host,
        certificate=place.certificate,
        token=chosen.token.token,
        days=chosen.token.lifetime_days if days is None else days,
        dead=f"{named} does not work any more; {anew}",
        malformed=f"what is saved as {named} is no API token; {anew}",
        command=_renew_command(host, chosen.level, place.file.tokens.kept_for(host)),
    )
    _renewed(old, progress, check=check, hand_over=hand_over)


def _same_owner(one: Level, other: Level) -> bool:
    if isinstance(one, OwnedLevel) and isinstance(other, OwnedLevel):
        return (type(one), one.owner_id) == (type(other), other.owner_id)
    return type(one) is type(other)


def _create_command(host: str, chosen: ChosenToken) -> str:
    user = printable(shlex.quote(chosen.token.user))
    operator = " --operator" if isinstance(chosen.level, OperatorLevel) else ""
    return f"token create {shlex.quote(host)} --username {user}{operator} --replace"


def _renew_command(host: str, level: Level, kept: VcoTokens) -> str:
    """The command for the token of *level*, with the ID if *kept* has several."""
    command = f"token renew {shlex.quote(host)} {level_word(level)}"
    same = [one for one in saved_tokens(kept) if type(one.level) is type(level)]
    if isinstance(level, OwnedLevel) and len(same) > 1:
        return f"{command} {level.owner_id}"
    return command


def _renew_and_print(
    days: int | None, trust: str | None, progress: CreationProgress
) -> None:
    refuse_closed_output()
    try:
        named, value = get_vco_credentials()
    except VcoCredentialsError as error:
        raise refusal(str(error)) from error
    token = SecretStr(value)
    host, _, certificate, kept = opened(
        client_host(named, variable="VCO_HOST"), trust=trust, changes=False
    )

    def check(level: Level, _user: str) -> None:
        saved = saved_token(kept, level)
        if saved is not None and same_token(saved.token, token):
            raise refusal(
                "this token is in the tokens file too, which would keep one that does"
                " not work; renew it there with:\n"
                f"  {_renew_command(host, level, kept)}"
            )

    def hand_over(level: Level, new: SavedToken) -> None:
        print_token(new.token)
        progress.done(f"renewed the {described(host, level, new)}; it is not saved")

    old = _OldToken(
        host=host,
        certificate=certificate,
        token=token,
        days=days,
        dead=(
            "the VCO does not accept the token in VCO_TOKEN: it has expired, was"
            " revoked, or was made on another VCO; make a new one with:\n"
            f"  token create {shlex.quote(host)} --username USER --print\n"
            "and with --operator if the user is an operator's"
        ),
        malformed="VCO_TOKEN is not a complete API token",
        command="token renew --print",
    )
    _renewed(old, progress, check=check, hand_over=hand_over)


def _renew_each(progress: Progress) -> None:
    """Renew the saved tokens that expire soon; *progress* is that of all of them."""
    path = tokens_path(os.environ)
    tokens = read_tokens(path)
    saved = tokens_of_every_host(tokens)
    if not saved:
        progress.result = f"no tokens are saved in {path}"
        return
    limit = datetime.now(UTC) + timedelta(days=_SOON_DAYS)
    soon = [
        _Expiring(host, one, _renew_command(host, one.level, tokens.kept_for(host)))
        for host, one in saved
        if one.token.expires <= limit
    ]
    if not soon:
        progress.result = f"no token expires within {_SOON_DAYS} days"
        return
    progress.status = _status_of_all([_told_renewal(one, progress) for one in soon])


class _Expiring(NamedTuple):
    """A saved token that expires soon."""

    host: str
    chosen: ChosenToken
    command: str
    """The command that renews this token alone."""

    @property
    def named(self) -> str:
        return f"the token for {self.chosen.who} on {printable(self.host)}"


def _told_renewal(expiring: _Expiring, all_: Progress) -> int:
    """Renew one token and tell how that ended; its exit status.

    When a signal ends it, *all_* gets what there is to tell.
    """
    progress = _new_progress()
    try:
        end = ended(lambda: _renew_unchanged(expiring, progress), progress)
        if end.status == 0:
            conclude(end.text)
        else:
            note(f"{expiring.named}:\n{end.text}")
    except KeyboardInterrupt:
        all_.result = f"{expiring.named}:\n{progress.so_far}"
        raise
    all_.nothing = "no other token was renewed"
    return end.status


def _renew_unchanged(expiring: _Expiring, progress: CreationProgress) -> None:
    """Renew a token, unless another command has changed it by now."""
    host, chosen, command = expiring
    opening = opened(host, trust=None, again=command)
    with changing_tokens(opening.path, waiting=tell_waiting) as file:
        now = saved_token(file.tokens.kept_for(host), chosen.level)
        if now is None or now.token != chosen.token.token:
            progress.result = (
                f"{expiring.named} was changed by another command meanwhile; it is left"
                " alone"
            )
            return
        _renew_saved(Place(file, host, opening.certificate), chosen, None, progress)


def _status_of_all(statuses: Sequence[int]) -> int:
    if not any(statuses):
        return 0
    return NOT_DONE if 0 in statuses or NOT_DONE in statuses else 1
