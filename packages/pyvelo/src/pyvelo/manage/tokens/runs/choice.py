"""The choice of the saved token for a run: the least privileged that can do it."""

from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from itertools import chain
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
from pyvelo.manage.rights import Right, held_rights, lacking
from pyvelo.manage.tokens.messages import (
    VCO_FAILURES,
    CommandEndedError,
    printable,
    refusal,
    told,
)
from pyvelo.manage.tokens.runs.enterprises import (
    ListedEnterprise,
    WantedEnterprise,
    can_read,
    listed_enterprises,
    wanted_among,
)
from pyvelo.manage.tokens.saved.choice import ChosenToken, saved_tokens
from pyvelo.manage.tokens.saved.file import VcoTokens
from pyvelo.manage.tokens.vco.calls import Sender, TokenSession, reached
from pyvelo.manage.tokens.vco.levels import (
    ENTERPRISE,
    MSP,
    OWNER_KINDS,
    NoOwnerError,
    OperatorLevel,
    OwnedLevel,
    OwnerKind,
    OwnOwner,
    own_owner,
    owner_shown,
)

type Connect = Callable[[SecretStr, int | None], VcoClient]
"""Makes a read-only client that signs with a token.

The number is the ID of the enterprise that its calls are for; it is None for a token
of the enterprise itself, and for the calls that find the enterprise.
"""
type Trial = Callable[[VcoClientProtocol], Awaitable[frozenset[Right]]]
"""Plans the run on a copy of the state, for the rights that its steps need.

They are none when that plan is refused, so that the run itself tells the refusal.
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


async def token_for_run(
    kept: VcoTokens,
    wanted: WantedEnterprise,
    connect: Connect,
    *,
    trial: Trial | None,
    now: datetime,
) -> TokenForRun:
    """The least privileged token of *kept* that can do a run in the *wanted* one.

    *trial* is None for a command that only reads. Raises `CommandEndedError`: a
    refusal when no token can do the run, when it is not certain which enterprise is
    meant or when a token has another owner than its entry, and a failure when the VCO
    does not answer as it should.
    """
    try:
        return await _chosen(kept, wanted, connect, trial, now)
    except VCO_FAILURES as error:
        failure = told(error)
    # Raised outside the handler: a validation error holds what the VCO answered.
    raise CommandEndedError(FAILED, failure)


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
    wanted: WantedEnterprise,
    connect: Connect,
    trial: Trial | None,
    now: datetime,
) -> TokenForRun:
    saved = saved_tokens(kept)
    own = {
        one.level.owner_id: one
        for one in saved
        if isinstance(one.level, OwnedLevel)
        and one.level.kind is ENTERPRISE
        and one.level.name == wanted.name
    }
    saved_id = None
    if wanted.logical_id is None:
        _refuse_several(wanted, own.items())
        saved_id = next(iter(own), None)
    stronger = [
        [one for one in saved if one.level.word == word]
        for word in (MSP.word, OperatorLevel.word)
    ]
    in_order = [*own.values(), *chain.from_iterable(stronger)]
    alone = sum(one.token.expires > now for one in in_order) == 1
    search = _Search(wanted, saved_id, connect, trial, now)
    passed: list[PassedOver] = []
    if not own:
        whose = f"the {ENTERPRISE.shown} {printable(wanted.name)}"
        passed.append(PassedOver(whose, "no token is saved"))
    # When nothing tells which enterprise is meant, only the lists of all MSPs show
    # whether there are two of the name.
    which_is_known = saved_id is not None or wanted.logical_id is not None
    for group in [[one] for one in in_order] if which_is_known else stronger:
        found = [
            (one, await _or_passed_over(one, search.enterprises(one))) for one in group
        ]
        _refuse_several(
            wanted,
            (
                (row.enterprise_id, one)
                for one, rows in found
                if not isinstance(rows, PassedOver)
                for row in rows
            ),
        )
        for one, rows in found:
            if isinstance(rows, PassedOver):
                passed.append(rows)
                continue
            number = rows[0].enterprise_id
            enterprise_id = None if one.level.word == ENTERPRISE.word else number
            rights = None
            if not alone:
                rights = await _or_passed_over(one, search.rights(one, number))
            if isinstance(rights, PassedOver):
                passed.append(rights)
                continue
            return TokenForRun(one, enterprise_id, tuple(passed), rights)
    lines = [
        f"no saved token can do this in the enterprise {printable(wanted.name)}:",
        *_reasons(passed),
    ]
    if kept.enterprises and not own:
        lines.append(
            "if the enterprise was renamed, token renew saves its token under the new"
            " name"
        )
    raise refusal("\n".join(lines))


def _refuse_several(
    wanted: WantedEnterprise, seen: Iterable[tuple[int, ChosenToken]]
) -> None:
    """Refuse when *seen*, each with its ID and a token that sees it, are several."""
    by_id = dict(seen)
    if len(by_id) <= 1:
        return
    first = (
        f"{len(by_id)} enterprises have the name {printable(wanted.name)}, and nothing"
        " tells which one is meant:"
    )
    ids = [f"  ID {id_}: {one.who}" for id_, one in sorted(by_id.items())]
    last = (
        "for the first apply, give a token of the one that is meant in VCO_TOKEN, with"
        " VCO_HOST: the state then knows it"
    )
    raise refusal("\n".join([first, *ids, last]))


async def _or_passed_over[T](one: ChosenToken, asked: Awaitable[T]) -> T | PassedOver:
    """What is *asked* with the token, or why the token is passed over.

    An error that is neither of the token nor of its rights is raised.
    """
    try:
        return await asked
    except _UnfitError as unfit:
        reason = str(unfit)
    except VcoOperationError as error:
        if is_dead_token(error):
            reason = "does not work any more"
        elif is_access_refusal(error):
            reason = told(error)
        else:
            raise
    return PassedOver(one.who, reason)


@dataclass(frozen=True, slots=True)
class _Search:
    """What a run asks with each token that it tries."""

    wanted: WantedEnterprise
    saved_id: int | None
    """The enterprise's ID by its own token's entry, when the state does not tell it."""
    connect: Connect
    trial: Trial | None
    now: datetime

    async def enterprises(self, one: ChosenToken) -> list[ListedEnterprise]:
        """Those that the token sees and that can be the wanted one, at least one."""
        if one.token.expires <= self.now:
            raise _UnfitError(f"expired on {one.token.expires.date()}")
        async with self.connect(one.token.token, None) as client:
            rows = await _listed(TokenSession(client.host, client), one, client.host)
        named = wanted_among(rows, self.wanted._replace(logical_id=None))
        fitting = wanted_among(named, self.wanted)
        if self.saved_id is not None:
            fitting = [row for row in named if row.enterprise_id == self.saved_id]
        if fitting:
            return fitting
        if named:
            meant = (
                "in the state"
                if self.saved_id is None
                else f"with ID {self.saved_id}, whose token is saved"
            )
            raise _UnfitError(
                f"sees an enterprise of this name, but not the one {meant}"
            )
        if one.level.word == ENTERPRISE.word:
            raise _UnfitError(
                f"the VCO names it {printable(rows[0].name)} now; put that name in"
                " target.yaml, and save it with token renew"
            )
        raise _UnfitError("sees no enterprise of this name")

    async def rights(
        self, one: ChosenToken, enterprise_id: int
    ) -> frozenset[Right] | None:
        """The token's rights, which are enough; None for an operator's."""
        scope = None if one.level.word == ENTERPRISE.word else enterprise_id
        async with self.connect(one.token.token, scope) as client:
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
                _check(held, await reached(client.host, self.trial(client)))
            return held


def _check(held: frozenset[Right], needed: frozenset[Right]) -> None:
    if missing := lacking(held, needed):
        raise _UnfitError(f"lacks {', '.join(map(str, missing))}")


async def _listed(
    sender: Sender, one: ChosenToken, host: str
) -> list[ListedEnterprise]:
    """The enterprises that the token sees; refuses the run if it is misfiled."""
    level = one.level
    if isinstance(level, OperatorLevel):
        return await listed_enterprises(sender, "operator")
    kind, owner = await _owner_told(sender, level.kind)
    if (kind, owner.id_) != (level.kind, level.owner_id):
        present = replace(level, kind=kind, owner_id=owner.id_, name=owner.name)
        raise one.misfiled(host, f"the {owner_shown(present, by_id=True)}")
    if kind is ENTERPRISE:
        return [ListedEnterprise(owner.id_, owner.name, owner.logical_id)]
    return await listed_enterprises(sender, "msp")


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
