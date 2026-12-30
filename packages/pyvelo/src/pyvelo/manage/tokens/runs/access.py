"""How a run reaches its VCO: with the environment's token or a saved one."""

import asyncio
import os
import shlex
from collections.abc import Coroutine, Generator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Final, NamedTuple

from pydantic import SecretStr

from pyvelo.client import VcoClient
from pyvelo.client.credentials import get_vco_credentials
from pyvelo.client.exceptions import (
    VcoCredentialsError,
    VcoOperationError,
    is_access_refusal,
)
from pyvelo.manage.exit_codes import FAILED
from pyvelo.manage.model import Target
from pyvelo.manage.rights import Right
from pyvelo.manage.tokens.certificate import accepted_certificate, checking
from pyvelo.manage.tokens.hosts import client_host
from pyvelo.manage.tokens.messages import (
    VCO_FAILURES,
    CommandEndedError,
    note,
    printable,
    refusal,
    to_copy,
    told,
)
from pyvelo.manage.tokens.opening import KnownHost, looked_up
from pyvelo.manage.tokens.runs.choice import Trial, token_for_run, token_lines
from pyvelo.manage.tokens.runs.enterprises import (
    ListedEnterprise,
    enterprise_named,
    listed_enterprises,
)
from pyvelo.manage.tokens.saved.choice import (
    expires_soon,
    renew_command,
    saved_tokens,
    tokens_of_every_host,
)
from pyvelo.manage.tokens.saved.file import TokenFileError, read_tokens, tokens_path
from pyvelo.manage.tokens.vco.calls import Sender, signed_in
from pyvelo.manage.tokens.vco.levels import (
    ENTERPRISE,
    MSP,
    NoOwnerError,
    own_owner,
)

_VARIABLES: Final = ("VCO_HOST", "VCO_TOKEN")


class Access(NamedTuple):
    """What a run signs its calls with, and what is told about that."""

    host: str
    token: SecretStr
    certificate: str | None
    """The one certificate to accept, as PEM; None for normal checking."""
    enterprise_id: int | None
    """What the calls have to name; None for a token of the enterprise itself."""
    lines: str
    """Whose token it is and why, for the start of the plan, without a last break."""
    another: bool
    """Whether it is not the enterprise's own token, or one was passed over."""
    author: str | None
    """The author of the comments that the run adds; None when it is not known."""
    rights: frozenset[Right] | None
    """The rights that the token has; None when they were not compared."""

    def client(self, *, read_only: bool) -> VcoClient:
        """A client that signs with the token."""
        return _client(
            self.host,
            self.token,
            self.certificate,
            self.enterprise_id,
            read_only=read_only,
        )


@contextmanager
def access(target: Target, *, trial: Trial | None) -> Generator[Access]:
    """The token for a run on *target*: the environment's, or else a saved one.

    *trial* is None for a command that only reads. Enter it outside an event loop.
    Raises `CommandEndedError`, before any contact when there is no token.
    """
    if any(os.environ.get(name) for name in _VARIABLES):
        yield _from_variables(target.enterprise)
    else:
        yield _from_file(target, trial)


def _answered[T](work: Coroutine[object, object, T]) -> T:
    """The result of *work*, whose `VCO_FAILURES` end the command."""
    try:
        return asyncio.run(work)
    except VCO_FAILURES as error:
        failure = told(error)
    # Raised outside the handler: a validation error holds what the VCO answered.
    raise CommandEndedError(FAILED, failure)


def _client(
    host: str,
    token: SecretStr,
    certificate: str | None,
    enterprise_id: int | None,
    *,
    read_only: bool,
) -> VcoClient:
    return VcoClient(
        host,
        token.get_secret_value(),
        enterprise_id=enterprise_id,
        verify_ssl=checking(certificate),
        read_only=read_only,
    )


def _from_variables(enterprise: str) -> Access:
    try:
        named, value = get_vco_credentials()
    except VcoCredentialsError as error:
        raise CommandEndedError(
            FAILED, f"{error} To run with a saved token, set neither."
        ) from error
    host, token = client_host(named, variable="VCO_HOST"), SecretStr(value)
    enterprise_id = _answered(_enterprise_to_name(host, token, enterprise))
    return Access(
        host=host,
        token=token,
        certificate=None,
        enterprise_id=enterprise_id,
        lines="token: the one in VCO_TOKEN",
        another=enterprise_id is not None,
        author=None,
        rights=None,
    )


async def _enterprise_to_name(host: str, token: SecretStr, name: str) -> int | None:
    """The ID of the enterprise *name*; None if the token is an enterprise's own."""
    async with signed_in(host, token, verify=True, read_only=True) as sender:
        try:
            kind, _ = await own_owner(sender, (ENTERPRISE, MSP))
        except NoOwnerError as error:
            rows = await _listed_for_the_operator(sender, error)
        else:
            if kind is ENTERPRISE:
                return None
            rows = await listed_enterprises(sender, "msp")
    found = enterprise_named(rows, name)
    if found is None:
        raise refusal(
            f"the token in VCO_TOKEN sees no enterprise named {printable(name)}"
        )
    return found.enterprise_id


async def _listed_for_the_operator(
    sender: Sender, no_owner: NoOwnerError
) -> list[ListedEnterprise]:
    """Every enterprise of the VCO; *no_owner* is why the token is of no other level."""
    try:
        return await listed_enterprises(sender, "operator")
    except VcoOperationError as error:
        if not is_access_refusal(error):
            raise
        reasons = "\n  ".join([*no_owner.refusals, told(error)])
        raise CommandEndedError(
            FAILED,
            f"the VCO does not tell whose the token in VCO_TOKEN is:\n  {reasons}",
        ) from error


def _from_file(target: Target, trial: Trial | None) -> Access:
    try:
        known = _known(target.vco)
    except TokenFileError as error:
        raise refusal(str(error)) from error
    host, kept, now = known.host, known.kept, datetime.now(UTC)
    certificate = accepted_certificate(
        host, saved=kept.certificate, given=None, again=_renewal(known, now)
    )

    def connect(token: SecretStr, enterprise_id: int | None) -> VcoClient:
        return _client(host, token, certificate, enterprise_id, read_only=True)

    choice = asyncio.run(
        token_for_run(kept, target.enterprise, connect, trial=trial, now=now)
    )
    chosen = choice.chosen
    if expires_soon(chosen.token, now):
        note(
            f"{chosen.named(host)} expires on {chosen.token.expires.date()}; renew it"
            f" with:\n{to_copy(renew_command(host, chosen.level, kept))}\n"
        )
    return Access(
        host=host,
        token=chosen.token.token,
        certificate=certificate,
        enterprise_id=choice.enterprise_id,
        lines=token_lines(choice),
        another=bool(choice.passed_over),
        author=chosen.token.user,
        rights=choice.rights,
    )


def _known(vco: str) -> KnownHost:
    """The VCO that target.yaml names, which has a saved token."""
    try:
        host = client_host(vco, variable="vco in target.yaml")
    except CommandEndedError as error:
        raise _without_token(error.status, str(error), "HOST") from error
    known = looked_up(host, changes=False)
    if not saved_tokens(known.kept):
        why = f"no API token is saved for {host}, the vco in target.yaml"
        raise _without_token(FAILED, why, shlex.quote(host))
    return known


def _without_token(status: int, why: str, host: str) -> CommandEndedError:
    """The end for *why*, with what the user can do; *host* is for a command to copy."""
    path = tokens_path(os.environ)
    hosts = dict.fromkeys(name for name, _ in tokens_of_every_host(read_tokens(path)))
    saved = f"tokens are saved for {', '.join(hosts)}" if hosts else "no token is saved"
    return CommandEndedError(
        status,
        f"{why}\n{saved} in {path}\n"
        "give the VCO's host name in target.yaml, and save a token for it with:\n"
        f"{to_copy(f'token create {host} --username USER')}\n"
        "or set VCO_HOST and VCO_TOKEN",
    )


def _renewal(known: KnownHost, now: datetime) -> str:
    """The command that can accept another certificate: it renews a saved token."""
    saved = saved_tokens(known.kept)
    # The least privileged come last; one that has expired cannot be renewed.
    working = [one for one in saved if one.token.expires > now]
    return renew_command(known.host, (working or saved)[-1].level, known.kept)
