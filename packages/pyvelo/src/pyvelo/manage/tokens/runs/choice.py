"""The choice of the saved token for a run: the least privileged that can do it."""

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from typing import NamedTuple

from pydantic import SecretStr

from pyvelo.client import VcoClient
from pyvelo.client.exceptions import (
    VcoOperationError,
    is_access_refusal,
    is_credential_refusal,
    is_dead_token,
)
from pyvelo.client.groups.role import RoleGroup
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.role import GetSessionPrivileges
from pyvelo.manage.exit_codes import FAILED
from pyvelo.manage.needed_rights import EVERY_RIGHT, READ_RIGHTS
from pyvelo.manage.printable import printable
from pyvelo.manage.rights import Right, held_rights, lacking
from pyvelo.manage.tokens.messages import VCO_FAILURES, CommandEndedError, refusal, told
from pyvelo.manage.tokens.runs.enterprises import (
    can_read,
    enterprise_named,
    listed_enterprises,
)
from pyvelo.manage.tokens.saved.choice import ChosenToken, saved_tokens
from pyvelo.manage.tokens.saved.file import VcoTokens
from pyvelo.manage.tokens.vco.calls import Sender, TokenSession
from pyvelo.manage.tokens.vco.levels import (
    ENTERPRISE,
    MSP,
    OWNER_KINDS,
    NoOwnerError,
    OperatorLevel,
    OwnedLevel,
    Owner,
    OwnerKind,
    OwnOwner,
    own_owner,
    owner_shown,
)

type Connect = Callable[[SecretStr], VcoClient]
"""Makes a read-only client that signs with a token."""
type Trial = Callable[[VcoClientProtocol], Awaitable[frozenset[Right]]]
"""Plans the run on a copy of the state, for the rights that its steps need.

They are none when that plan is refused, also because something could not be read: the
token is then taken, and the run itself tells the refusal or the failure.
"""


class PassedOver(NamedTuple):
    """A token that is not the one for the run."""

    whose: str
    reason: str


class TokenForRun(NamedTuple):
    """The saved token that a run uses."""

    chosen: ChosenToken
    enterprise_id: int | None
    """What the calls have to name; None for a token of the enterprise itself."""
    passed_over: tuple[PassedOver, ...]
    """The less privileged tokens that were not taken."""
    rights: frozenset[Right] | None
    """The rights that the token has; None when they were not compared."""


def client_for(whole: VcoClient, enterprise_id: int | None) -> VcoClientProtocol:
    """The client of a run, for the enterprise that its calls have to name, if any."""
    return whole if enterprise_id is None else whole.for_enterprise(enterprise_id)


async def token_for_run(
    kept: VcoTokens,
    name: str,
    connect: Connect,
    *,
    trial: Trial | None,
    now: datetime,
) -> TokenForRun:
    """The least privileged token of *kept* that can do a run in the enterprise *name*.

    *trial* is None for a command that only reads. Raises `CommandEndedError`: a
    refusal when no token can do the run or when one has another owner than its entry,
    and a failure when the VCO does not answer as it should.
    """
    try:
        return await _chosen(kept, name, connect, trial, now)
    except VCO_FAILURES as error:
        failure = told(error)
    # Raised outside the handler: a validation error holds what the VCO answered.
    raise CommandEndedError(FAILED, failure)


def candidates_for_run(kept: VcoTokens, name: str) -> list[ChosenToken]:
    """The tokens of *kept* for a run in the enterprise *name*, in the order of trial.

    Its own come first, then those of the MSPs and of the operator.
    """
    saved = saved_tokens(kept)
    return [
        *(
            one
            for one in saved
            if isinstance(one.level, OwnedLevel)
            and one.level.kind is ENTERPRISE
            and one.level.name == name
        ),
        *(one for one in saved if one.level.word == MSP.word),
        *(one for one in saved if one.level.word == OperatorLevel.word),
    ]


def token_lines(choice: TokenForRun) -> str:
    """Whose token a run uses, and why no less privileged one, without a last break."""
    first = f"token: {choice.chosen.who}"
    if not choice.passed_over:
        return first
    return "\n".join([f"{first}, because", *_reasons(choice.passed_over)])


def _reasons(passed: Sequence[PassedOver]) -> list[str]:
    return [f"  {one.whose}: {one.reason}" for one in passed]


class _UnfitError(Exception):
    """Why a token is passed over."""


async def _chosen(
    kept: VcoTokens,
    name: str,
    connect: Connect,
    trial: Trial | None,
    now: datetime,
) -> TokenForRun:
    candidates = candidates_for_run(kept, name)
    has_own = any(one.level.word == ENTERPRISE.word for one in candidates)
    alone = sum(one.token.expires > now for one in candidates) == 1
    search = _Search(name, connect, trial, now, compares=not alone)
    passed: list[PassedOver] = []
    if not has_own:
        whose = f"the {ENTERPRISE.shown} {printable(name)}"
        passed.append(PassedOver(whose, "no token is saved"))
    for one in candidates:
        try:
            enterprise_id, rights = await search.fit(one)
        except _UnfitError as unfit:
            reason = str(unfit)
        except VcoOperationError as error:
            if is_dead_token(error):
                reason = "does not work any more"
            elif is_access_refusal(error):
                reason = told(error)
            else:
                raise
        else:
            return TokenForRun(one, enterprise_id, tuple(passed), rights)
        passed.append(PassedOver(one.who, reason))
    lines = [
        f"no saved token can do this in the enterprise {printable(name)}:",
        *_reasons(passed),
    ]
    if kept.enterprises and not has_own:
        lines.append(
            "if the enterprise was renamed, token renew saves its token under the new"
            " name"
        )
    raise refusal("\n".join(lines))


class _Fit(NamedTuple):
    """What a token that can do the run is used with."""

    enterprise_id: int | None
    rights: frozenset[Right] | None


@dataclass(frozen=True, slots=True)
class _Search:
    """What a run asks with each token that it tries."""

    name: str
    """That of the enterprise."""
    connect: Connect
    trial: Trial | None
    now: datetime
    compares: bool
    """Whether the rights are looked at; not so when there is only one token."""

    async def fit(self, one: ChosenToken) -> _Fit:
        """How the token is used; raises `_UnfitError` when it cannot do the run."""
        if one.token.expires <= self.now:
            raise _UnfitError(f"expired on {one.token.expires.date()}")
        number = await self._enterprise(one)
        rights = await self._rights(one, number) if self.compares else None
        return _Fit(_scope(one, number), rights)

    async def _enterprise(self, one: ChosenToken) -> int:
        """The ID of the enterprise, which the token has to see."""
        level = one.level
        async with self.connect(one.token.token) as client:
            sender = TokenSession(client.host, client)
            if isinstance(level, OperatorLevel):
                rows = await listed_enterprises(sender, "operator")
            else:
                owner = await _checked_owner(sender, one, level, client.host)
                if level.kind is ENTERPRISE:
                    if owner.name != self.name:
                        raise _UnfitError(
                            f"the VCO names it {printable(owner.name)} now; put that"
                            " name in target.yaml, and save it with token renew"
                        )
                    return owner.id_
                rows = await listed_enterprises(sender, "msp")
        found = enterprise_named(rows, self.name)
        if found is None:
            raise _UnfitError("sees no enterprise of this name")
        return found.enterprise_id

    async def _rights(
        self, one: ChosenToken, enterprise_id: int
    ) -> frozenset[Right] | None:
        """The token's rights, which are enough; None for an operator's."""
        async with self.connect(one.token.token) as client:
            sender = TokenSession(client.host, client)
            if isinstance(one.level, OperatorLevel):
                if not await can_read(sender, enterprise_id):
                    raise _UnfitError("has no access to the enterprise")
                return None
            held = held_rights(
                await sender.send(
                    RoleGroup.get_session_privileges, GetSessionPrivileges()
                )
            )
            _check(held, READ_RIGHTS)
            if self.trial is not None and lacking(held, EVERY_RIGHT):
                scoped = client_for(client, _scope(one, enterprise_id))
                _check(held, await self.trial(scoped))
            return held


def _scope(one: ChosenToken, enterprise_id: int) -> int | None:
    """The ID that calls with the token name; none for the enterprise's own token."""
    return None if one.level.word == ENTERPRISE.word else enterprise_id


def _check(held: frozenset[Right], needed: frozenset[Right]) -> None:
    if missing := lacking(held, needed):
        raise _UnfitError(f"lacks {', '.join(map(str, missing))}")


async def _checked_owner(
    sender: Sender, one: ChosenToken, level: OwnedLevel, host: str
) -> Owner:
    """The MSP or enterprise of the token; refuses the run if its entry has another."""
    kind, owner = await _owner_told(sender, level.kind)
    if (kind, owner.id_) != (level.kind, level.owner_id):
        present = replace(level, kind=kind, owner_id=owner.id_, name=owner.name)
        raise one.misfiled(host, f"the {owner_shown(present, by_id=True)}")
    return owner


async def _owner_told(sender: Sender, kind: OwnerKind) -> OwnOwner:
    """The sender's own MSP or enterprise, of *kind* if the VCO names one.

    Raises the refusal for *kind* when the VCO names none of another kind either.
    """
    try:
        return OwnOwner(kind, await kind.own(sender))
    except VcoOperationError as refused:
        if is_credential_refusal(refused):
            raise
        others = [other for other in OWNER_KINDS.values() if other is not kind]
        try:
            return await own_owner(sender, others)
        except NoOwnerError:
            raise refused from None
