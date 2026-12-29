"""`token create`: log in with a password, make an API token, and save or print it."""

import asyncio
from contextlib import nullcontext
from dataclasses import dataclass

from pydantic import SecretStr

from pyvelo.client.exceptions import VcoOperationError
from pyvelo.manage.tokens.asked_secrets import PASSWORD, asked_secret
from pyvelo.manage.tokens.certificate import checking
from pyvelo.manage.tokens.endings import carried_out, telling_when_stopped
from pyvelo.manage.tokens.messages import refusal, told
from pyvelo.manage.tokens.opening import Opening, opened
from pyvelo.manage.tokens.saved.file import (
    OpenTokenFile,
    SavedToken,
    VcoTokens,
    changing_tokens,
)
from pyvelo.manage.tokens.saved.saving import (
    Place,
    described,
    refuse_second,
    save_token,
    tell_waiting,
)
from pyvelo.manage.tokens.vco.levels import OperatorLevel, login_level, saved_token
from pyvelo.manage.tokens.vco.login import logged_in
from pyvelo.manage.tokens.vco.making import (
    CreationProgress,
    TokenMaker,
    TokenOrder,
    print_token,
    refuse_closed_output,
)


@dataclass(frozen=True, slots=True, kw_only=True)
class CreateOrder:
    """What the command line of `create` asks for."""

    host: str
    username: str
    operator: bool
    password_stdin: bool
    days: int
    name: str | None
    replace: bool
    printed: bool
    trust: str | None


def create_token(order: CreateOrder) -> int:
    """Make a token as *order* asks, and tell how that ended; the exit status."""
    progress = CreationProgress(nothing="nothing was sent")
    return carried_out(
        lambda: _make_and_keep(order, progress), progress, only_notes=order.printed
    )


def _make_and_keep(order: CreateOrder, progress: CreationProgress) -> None:
    if order.printed:
        refuse_closed_output()
    opening = opened(
        order.host,
        trust=order.trust,
        changes=not order.printed,
        check=lambda host, kept: _refuse_second_operator(order, host, kept),
    )
    password = asked_secret(PASSWORD, piped=order.password_stdin)
    with (
        nullcontext()
        if order.printed
        else changing_tokens(opening.path, waiting=tell_waiting) as file
    ):
        if file is not None:
            kept = file.tokens.kept_for(opening.host)
            _refuse_second_operator(order, opening.host, kept)
        progress.nothing = "no token was made"
        # The lock is taken outside: waiting for it inside would hold off Ctrl-C.
        asyncio.run(
            telling_when_stopped(
                _create(order, opening, file, password, progress),
                "the session is being closed, which can take 15 seconds",
            )
        )


def _refuse_second_operator(order: CreateOrder, host: str, kept: VcoTokens) -> None:
    # The level of any other login is known only once it is open.
    if order.operator and not order.printed:
        refuse_second(host, OperatorLevel(), kept, replace=order.replace)


async def _create(
    order: CreateOrder,
    opening: Opening,
    file: OpenTokenFile | None,
    password: SecretStr,
    progress: CreationProgress,
) -> None:
    """Make one token with a login, and save it in *file*, or print it without one."""
    host, certificate = opening.host, opening.certificate
    verify = checking(certificate)
    async with logged_in(
        host, order.username, password, operator=order.operator, verify=verify
    ) as session:
        try:
            level = await login_level(session, order.username, operator=order.operator)
        except VcoOperationError as error:
            raise refusal(told(error)) from error
        if file is not None:
            kept = file.tokens.kept_for(host)
            refuse_second(host, level, kept, replace=order.replace)
            progress.old = saved_token(kept, level)

        def hand_over(new: SavedToken) -> None:
            made = described(host, level, new)
            if file is None:
                print_token(new.token)
                progress.done(f"made a {made}; {progress.new_token} is not saved")
                return
            place = Place(file, host, certificate)
            save_token(place, level, new, progress, result=f"saved a {made}")

        wanted = TokenOrder(
            level=level,
            username=order.username,
            user_is="the user that logged in",
            days=order.days,
            name=order.name,
        )
        maker = TokenMaker(host, wanted, progress, verify=verify)
        await maker.make(session, hand_over)
