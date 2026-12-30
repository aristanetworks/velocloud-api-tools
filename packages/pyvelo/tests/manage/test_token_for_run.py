import logging
from collections.abc import Callable, Collection, Mapping
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Final, NamedTuple, final

import httpx2
import pytest
from execute_helpers import edit_group, group_applied, u1_applied, writes
from fake_vco import PROFILES, FakeVco, client_of
from lab_vco import ENTERPRISE
from manage_testing import RpcError
from pydantic import SecretStr
from pyvelo.client import VcoClient
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.manage.exit_codes import FAILED, REFUSED
from pyvelo.manage.load import Documents
from pyvelo.manage.needed_rights import EVERY_RIGHT, READ_RIGHTS, rights_of
from pyvelo.manage.plan_run import Planned, plan_unwritten, selected
from pyvelo.manage.rights import Right
from pyvelo.manage.run import full_schedule
from pyvelo.manage.run_report import RunReport
from pyvelo.manage.selection import NOTHING_CHOSEN, Named
from pyvelo.manage.state import State
from pyvelo.manage.state_store import Store
from pyvelo.manage.tokens.messages import CommandEndedError
from pyvelo.manage.tokens.runs.choice import (
    TokenForRun,
    Trial,
    token_for_run,
    token_lines,
)
from pyvelo.manage.tokens.saved.file import VcoTokens
from schedule_documents import DOCS, GROUP_ONLY, with_guest_lease, with_profile
from schedule_helpers import GROUP, SPOKE, SPOKE_1
from state_helpers import stored
from tls_support import LostAnswerError
from token_command_helpers import with_saved
from token_vco import (
    CREATED,
    LEVELS,
    LIFETIME,
    MSP_LIST,
    OPERATOR_LIST,
    OWN_ENTERPRISE,
    OWNER_NAMES,
    REFRESHED,
    REVOKED,
    SESSION_RIGHTS,
    LevelName,
    Msp,
    Token,
    TokenVco,
    leaked,
)

ID: Final = LEVELS["enterprise"].owner_id
OLD_ID: Final = 5
OWN_MSP: Final = "enterpriseProxy/getEnterpriseProxy"
MSP_ID: Final = LEVELS["msp"].owner_id
OTHER_MSP_ID: Final = 17
OTHER_MSP: Final = "Second Partner"
UPDATE_EDGE: Final = Right("UPDATE", "EDGE")
NO_LONGER: Final = timedelta(0)

OWN: Final = f"the enterprise {ENTERPRISE} ({LEVELS['enterprise'].username})"
PARTNER: Final = f"the MSP {OWNER_NAMES['msp']} ({LEVELS['msp'].username})"
SECOND: Final = f"the MSP {OTHER_MSP} ({LEVELS['msp'].username})"
OPERATOR: Final = f"the operator {LEVELS['operator'].username}"
NONE_SAVED: Final = f"the enterprise {ENTERPRISE}: no token is saved"
EXPIRED: Final = f"{OWN}: expired on {CREATED.date()}"
DEAD: Final = "does not work any more"
UNSEEN: Final = "sees no enterprise of this name"
LACKS: Final = "lacks UPDATE:EDGE"


@final
class Saved:
    def __init__(self, enterprise: FakeVco | None = None) -> None:
        self.vco = TokenVco(enterprise or FakeVco(enterprise_id=ID))
        self.kept = VcoTokens()
        self.tokens: dict[str, Token] = {}

    def add(  # noqa: PLR0913 (what differs between the cases)
        self,
        level: LevelName,
        *,
        lacks: Collection[Right] = (),
        lifetime: timedelta = LIFETIME,
        owner_id: int | None = None,
        saved_as: int | None = None,
        name: str | None = None,
    ) -> Token:
        token = self.vco.add_token(level, lifetime=lifetime, owner_id=owner_id)
        token.rights -= set(lacks)
        names = {**OWNER_NAMES, "enterprise": ENTERPRISE}
        self.kept = with_saved(
            self.kept,
            level,
            token,
            owner_id=token.owner_id if saved_as is None else saved_as,
            name=names[level] if name is None else name,
        )
        return token

    def add_all(self) -> tuple[Token, Token, Token]:
        return self.add("enterprise"), self.add("msp"), self.add("operator")

    def add_second_msp(self) -> Token:
        self.vco.msps[OTHER_MSP_ID] = Msp(OTHER_MSP, set())
        return self.add("msp", owner_id=OTHER_MSP_ID, name=OTHER_MSP)

    def _answer(self, request: httpx2.Request) -> httpx2.Response:
        try:
            return self.vco(request)
        except LostAnswerError as lost:
            raise httpx2.ReadError("lost", request=request) from lost

    def connect(self, token: SecretStr, enterprise_id: int | None) -> VcoClient:
        return client_of(
            self._answer,
            token.get_secret_value(),
            enterprise_id=enterprise_id,
            read_only=True,
        )

    async def choose(
        self, name: str = ENTERPRISE, trial: Trial | None = None
    ) -> TokenForRun:
        return await token_for_run(
            self.kept, name, self.connect, trial=trial, now=CREATED
        )

    async def refusal(
        self,
        name: str = ENTERPRISE,
        trial: Trial | None = None,
        *,
        status: int = REFUSED,
    ) -> str:
        with pytest.raises(CommandEndedError) as ended:
            _ = await self.choose(name, trial)
        assert ended.value.status == status
        return str(ended.value)

    @property
    def asked(self) -> set[str]:
        """The levels of the tokens that something was sent with."""
        of = {v: t.level for t in self.vco.tokens.values() for v in t.values}
        return {of[one.credential or ""] for one in self.vco.arrived}


def told(chosen: str, *passed: str) -> str:
    if not passed:
        return f"token: {chosen}"
    return "\n  ".join([f"token: {chosen}, because", *passed])


@final
class Tried:
    """A trial as a command makes it, and the clients it was given."""

    def __init__(self, docs: Documents, state: State, *named: Named) -> None:
        self.docs = docs
        self.state = state
        self.named = named
        self.needed: list[frozenset[Right]] = []

    async def __call__(self, client: VcoClientProtocol) -> frozenset[Right]:
        rolled_back = NOTHING_CHOSEN
        if self.named:
            found = await selected(
                self.docs, client, self.state, self.named, verb="rollback"
            )
            if isinstance(found, RunReport):
                return frozenset()
            rolled_back = found.chosen
        planned = await plan_unwritten(
            self.docs, client, self.state, rolled_back=rolled_back
        )
        needed = frozenset[Right]()
        if isinstance(planned, Planned):
            needed = rights_of(full_schedule(planned).steps)
        self.needed.append(needed)
        return needed


SPOKE_1_RENAMED: Final = replace(
    DOCS,
    edges={
        **{name: edge for name, edge in DOCS.edges.items() if name != SPOKE_1.name},
        "ut1-spoke-9": DOCS.edges[SPOKE_1.name].model_copy(
            update={"name": "ut1-spoke-9", "renamed_from": SPOKE_1.name}
        ),
    },
)
LONGER_LEASE: Final = with_profile(
    DOCS, with_guest_lease(DOCS.profiles[SPOKE.name], 12)
)


async def saved_and_applied(tmp_path: Path) -> tuple[Saved, FakeVco, State]:
    fake, root = await u1_applied(tmp_path)
    fake.enterprise_id = ID
    return Saved(fake), fake, stored(root)


class Planning(NamedTuple):
    docs: Documents
    enterprise_lacks: frozenset[Right]
    msp_lacks: frozenset[Right]
    expected: str
    trials: int


@pytest.mark.parametrize(
    "case",
    [
        pytest.param(
            Planning(SPOKE_1_RENAMED, frozenset(), frozenset(), told(OWN), 0),
            id="every right",
        ),
        pytest.param(
            Planning(
                SPOKE_1_RENAMED,
                frozenset({UPDATE_EDGE}),
                frozenset(),
                told(PARTNER, f"{OWN}: {LACKS}"),
                1,
            ),
            id="an edge changes",
        ),
        pytest.param(
            Planning(LONGER_LEASE, frozenset({UPDATE_EDGE}), frozenset(), told(OWN), 1),
            id="only a profile changes",
        ),
        pytest.param(
            Planning(
                SPOKE_1_RENAMED,
                frozenset({UPDATE_EDGE}),
                frozenset({UPDATE_EDGE}),
                told(OPERATOR, f"{OWN}: {LACKS}", f"{PARTNER}: {LACKS}"),
                2,
            ),
            id="only the operator can",
        ),
    ],
)
async def test_the_least_privileged_token_that_can_do_the_plan_is_chosen(
    tmp_path: Path, case: Planning
) -> None:
    saved, _, state = await saved_and_applied(tmp_path)
    _ = saved.add("enterprise", lacks=case.enterprise_lacks)
    _ = saved.add("msp", lacks=case.msp_lacks)
    _ = saved.add("operator")
    trial = Tried(case.docs, state)
    choice = await saved.choose(trial=trial)
    assert token_lines(choice) == case.expected
    assert len(trial.needed) == case.trials
    own = choice.chosen.level.word == "enterprise"
    assert choice.enterprise_id == (None if own else ID)
    held = {
        "enterprise": EVERY_RIGHT - case.enterprise_lacks,
        "msp": EVERY_RIGHT - case.msp_lacks,
        "operator": None,
    }
    assert choice.rights == held[choice.chosen.level.word]


async def test_a_token_that_only_reads_does_for_a_command_that_only_reads() -> None:
    saved = Saved()
    own, _, _ = saved.add_all()
    own.rights = READ_RIGHTS
    choice = await saved.choose()
    assert (token_lines(choice), choice.rights) == (told(OWN), READ_RIGHTS)
    assert saved.asked == {"enterprise"}


async def test_a_token_that_cannot_read_everything_is_passed_over() -> None:
    saved = Saved()
    own, _, _ = saved.add_all()
    own.rights -= {Right("READ", "NETWORK_SERVICE"), Right("READ", "EDGE")}
    lacks = "lacks READ:EDGE, READ:NETWORK_SERVICE"
    assert token_lines(await saved.choose()) == told(PARTNER, f"{OWN}: {lacks}")


async def test_an_expired_token_is_passed_over_without_a_call() -> None:
    saved = Saved()
    _ = saved.add("enterprise", lifetime=NO_LONGER)
    _, _ = saved.add("msp"), saved.add("operator")
    assert token_lines(await saved.choose()) == told(PARTNER, EXPIRED)
    assert saved.asked == {"msp"}


@pytest.mark.parametrize("dead", [REVOKED, REFRESHED])
async def test_a_token_that_works_no_more_is_passed_over(dead: RpcError) -> None:
    saved = Saved()
    saved.add_all()[0].dead = dead
    expected = told(PARTNER, f"{OWN}: {DEAD}")
    assert token_lines(await saved.choose()) == expected


async def test_the_operator_is_taken_when_no_msp_has_the_enterprise() -> None:
    saved = Saved()
    _ = saved.add("enterprise", lifetime=NO_LONGER)
    _, _ = saved.add("msp"), saved.add("operator")
    saved.vco.msps[MSP_ID].hidden.add(ID)
    choice = await saved.choose()
    assert token_lines(choice) == told(OPERATOR, EXPIRED, f"{PARTNER}: {UNSEEN}")
    assert (choice.enterprise_id, choice.rights) == (ID, None)


async def test_a_run_that_no_token_can_do_is_refused_with_what_each_lacks(
    tmp_path: Path,
) -> None:
    saved, _, state = await saved_and_applied(tmp_path)
    _ = saved.add("msp", lacks=frozenset({UPDATE_EDGE}))
    _ = saved.add("operator")
    saved.vco.closed_to_the_operator.add(ID)
    assert await saved.refusal(trial=Tried(SPOKE_1_RENAMED, state)) == (
        f"refused: no saved token can do this in the enterprise {ENTERPRISE}:\n"
        f"  {NONE_SAVED}\n"
        f"  {PARTNER}: {LACKS}\n"
        f"  {OPERATOR}: has no access to the enterprise"
    )


async def test_the_first_apply_works_with_only_the_token_of_an_msp() -> None:
    saved = Saved()
    _ = saved.add("msp")
    trial = Tried(DOCS, Store().state)
    choice = await saved.choose(trial=trial)
    assert token_lines(choice) == told(PARTNER, NONE_SAVED)
    assert (choice.enterprise_id, choice.rights, trial.needed) == (ID, None, [])


async def test_of_two_msps_that_with_the_enterprise_is_taken() -> None:
    saved = Saved()
    _, _ = saved.add("msp"), saved.add_second_msp()
    saved.vco.msps[MSP_ID].hidden.add(ID)
    choice = await saved.choose()
    assert token_lines(choice) == told(SECOND, NONE_SAVED, f"{PARTNER}: {UNSEEN}")
    assert choice.enterprise_id == ID


async def test_a_failure_of_the_first_msp_ends_the_command() -> None:
    saved = Saved()
    first, _ = saved.add("msp"), saved.add_second_msp()
    saved.vco.failing(MSP_LIST, "HTTP error")
    assert "HTTP 500" in await saved.refusal(status=FAILED)
    assert {one.credential for one in saved.vco.arrived} == {first.value}


async def test_an_enterprise_that_was_built_again_is_found_by_its_newer_token() -> None:
    saved = Saved()
    saved.add("enterprise", saved_as=OLD_ID).dead = REVOKED
    _, _ = saved.add("enterprise"), saved.add("msp")
    older, newer = (
        f"the enterprise {ENTERPRISE} (ID {id_}) ({LEVELS['enterprise'].username})"
        for id_ in (OLD_ID, ID)
    )
    assert token_lines(await saved.choose()) == told(newer, f"{older}: {DEAD}")


async def test_an_enterprise_that_was_built_again_is_found_by_its_msp() -> None:
    saved = Saved()
    saved.add("enterprise", saved_as=OLD_ID).dead = REVOKED
    _ = saved.add("msp")
    choice = await saved.choose()
    assert token_lines(choice) == told(PARTNER, f"{OWN}: {DEAD}")
    assert choice.enterprise_id == ID


@pytest.mark.parametrize("other", ["enterprise", "MSP", "level"])
async def test_a_token_of_another_owner_than_its_entry_refuses_the_run(
    other: str,
) -> None:
    saved = Saved()
    if other == "enterprise":
        _, _ = saved.add("enterprise", saved_as=99), saved.add("msp")
        entry, owner = f"the enterprise {ENTERPRISE} (ID 99)", "enterprise"
        named = f"the enterprise {ENTERPRISE} (ID {ID})"
    elif other == "MSP":
        _ = saved.add("msp", saved_as=99)
        entry, owner = f"the MSP {OWNER_NAMES['msp']} (ID 99)", "msp"
        named = f"the MSP {OWNER_NAMES['msp']} (ID {MSP_ID})"
    else:
        token = saved.vco.add_token("enterprise")
        saved.kept = with_saved(
            saved.kept, "msp", token, owner_id=MSP_ID, name=OWNER_NAMES["msp"]
        )
        entry, owner = f"the MSP {OWNER_NAMES['msp']} (ID {MSP_ID})", "msp"
        named = f"the enterprise {ENTERPRISE} (ID {ID})"
    _ = saved.add("operator")
    assert await saved.refusal() == (
        f"refused: the token saved for {entry} ({LEVELS[owner].username}) on"
        f" vco.example.invalid is one for {named}; save it under its present owner"
        " with:\n  python -m pyvelo.manage token add vco.example.invalid"
    )
    assert saved.asked == {"msp" if other == "MSP" else "enterprise"}


FAILURES: Final[Mapping[str, tuple[Callable[[TokenVco, str], None], str]]] = {
    "HTTP 500": (
        lambda vco, method: vco.failing(method, "HTTP error"),
        "the VCO answered with HTTP 500",
    ),
    "lost": (lambda vco, method: vco.failing(method, "lost"), "closed the connection"),
    "another VCO error": (
        lambda vco, method: vco.failing(method, RpcError(-32603, "internal error")),
        "internal error",
    ),
}


@pytest.mark.parametrize("failure", FAILURES)
@pytest.mark.parametrize("method", [OWN_ENTERPRISE, SESSION_RIGHTS])
async def test_a_failure_of_the_vco_is_no_reason_for_a_stronger_token(
    failure: str, method: str
) -> None:
    saved = Saved()
    _ = saved.add_all()
    fail, reason = FAILURES[failure]
    fail(saved.vco, method)
    assert reason in await saved.refusal(status=FAILED)
    assert saved.asked == {"enterprise"}


async def test_a_failure_while_the_operator_is_tried_ends_the_command() -> None:
    saved = Saved()
    _ = saved.add("msp", lifetime=NO_LONGER)
    _ = saved.add("enterprise")
    saved.vco.tokens[102].dead = REVOKED
    _ = saved.add("operator")
    saved.vco.failing(PROFILES, "HTTP error")
    assert "HTTP 500" in await saved.refusal(status=FAILED)


async def test_a_trial_that_cannot_read_leaves_the_failure_to_the_run(
    tmp_path: Path,
) -> None:
    saved, fake, state = await saved_and_applied(tmp_path)
    _ = saved.add("enterprise", lacks={UPDATE_EDGE})
    _ = saved.add("msp")
    fake.lose_next(PROFILES)
    trial = Tried(SPOKE_1_RENAMED, state)
    assert token_lines(await saved.choose(trial=trial)) == told(OWN)
    assert trial.needed == [frozenset()]
    assert saved.asked == {"enterprise"}


@pytest.mark.parametrize(
    ("level", "expected", "calls"),
    [
        ("enterprise", told(OWN), [OWN_ENTERPRISE]),
        ("msp", told(PARTNER, EXPIRED), [OWN_MSP, MSP_LIST]),
        ("operator", told(OPERATOR, EXPIRED), [OPERATOR_LIST]),
    ],
)
async def test_the_only_token_is_taken_without_comparing_rights(
    level: LevelName, expected: str, calls: list[str]
) -> None:
    saved = Saved()
    if level != "enterprise":
        _ = saved.add("enterprise", lifetime=NO_LONGER)
    saved.add(level).rights = frozenset({Right("READ", "ENTERPRISE")})
    trial = Tried(DOCS, Store().state)
    choice = await saved.choose(trial=trial)
    assert (token_lines(choice), choice.rights) == (expected, None)
    assert (saved.vco.methods, trial.needed) == (calls, [])


async def test_the_only_token_is_refused_when_it_does_not_see_the_enterprise() -> None:
    saved = Saved()
    _ = saved.add("msp")
    saved.vco.msps[MSP_ID].hidden.add(ID)
    assert f"{PARTNER}: sees no enterprise" in await saved.refusal()


async def test_an_msp_that_may_not_list_its_enterprises_is_passed_over() -> None:
    saved = Saved()
    _, _ = saved.add("msp"), saved.add("operator")
    text = f"user does not have privilege [READ:ENTERPRISE] required to access [{MSP_LIST}]"  # noqa: E501
    saved.vco.failing(MSP_LIST, RpcError(-32603, text))
    lines = token_lines(await saved.choose())
    assert lines.startswith(f"token: {OPERATOR}, because")
    assert "privilege [READ:ENTERPRISE]" in lines


async def test_nothing_saved_for_the_host_is_refused() -> None:
    saved = Saved()
    refused = await saved.refusal()
    assert refused.endswith(f"\n  {NONE_SAVED}")


async def test_a_renamed_enterprise_is_refused_with_the_name_that_was_looked_for() -> (
    None
):
    saved = Saved()
    _ = saved.add("enterprise")
    refused = await saved.refusal("New name")
    assert "in the enterprise New name:\n" in refused
    assert "the enterprise New name: no token is saved" in refused
    assert "token renew" in refused


async def test_the_new_name_of_a_renamed_enterprise_is_told() -> None:
    saved = Saved()
    _ = saved.add("enterprise", name="Old name")
    refused = await saved.refusal("Old name")
    assert f"the VCO names it {ENTERPRISE} now" in refused
    assert "token renew" in refused


async def test_a_trial_saves_nothing(tmp_path: Path) -> None:
    saved, fake, state = await saved_and_applied(tmp_path)
    _ = saved.add("enterprise", lacks=frozenset({UPDATE_EDGE}))
    _ = saved.add("msp")
    sent = len(writes(fake))
    trial = Tried(SPOKE_1_RENAMED, state)
    _ = await saved.choose(trial=trial)
    assert trial.needed == [{UPDATE_EDGE}]
    assert state == stored(tmp_path / "state")
    assert len(writes(fake)) == sent


async def test_a_trial_that_is_refused_leaves_the_refusal_to_the_run(
    tmp_path: Path,
) -> None:
    saved, _, state = await saved_and_applied(tmp_path)
    _ = saved.add("enterprise", lacks=frozenset({UPDATE_EDGE}))
    _ = saved.add("msp")
    target = DOCS.target.model_copy(update={"enterprise": "another"})
    trial = Tried(replace(SPOKE_1_RENAMED, target=target), state)
    assert token_lines(await saved.choose(trial=trial)) == told(OWN)
    assert trial.needed == [frozenset()]


async def test_a_rollback_is_tried_with_its_selection(tmp_path: Path) -> None:
    fake, _ = await group_applied(tmp_path)
    await edit_group(fake, GROUP.name)
    fake.enterprise_id = ID
    saved, state = Saved(fake), stored(tmp_path)
    update = Right("UPDATE", "OBJECT_GROUP")
    _ = saved.add("enterprise", lacks=frozenset({update}))
    _ = saved.add("msp")
    applying = Tried(GROUP_ONLY, state)
    assert token_lines(await saved.choose(trial=applying)) == told(OWN)
    rolling_back = Tried(GROUP_ONLY, state, Named(GROUP))
    choice = await saved.choose(trial=rolling_back)
    assert token_lines(choice) == told(PARTNER, f"{OWN}: lacks {update}")
    assert rolling_back.needed == [{update}]


async def test_a_saved_text_that_no_request_can_carry_ends_the_command() -> None:
    saved = Saved()
    token = saved.add("enterprise")
    _ = saved.add("msp")
    entry = saved.kept.enterprises[ID].model_copy(
        update={"token": SecretStr(f"{token.value}\n{token.value}")}
    )
    saved.kept = saved.kept.with_owned("enterprises", ID, entry)
    assert not leaked(await saved.refusal(status=FAILED), token.value)
    assert saved.vco.arrived == []


async def test_no_text_of_a_choice_holds_a_token(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    saved, _, state = await saved_and_applied(tmp_path)
    tokens = [
        saved.add("enterprise", lacks=frozenset({UPDATE_EDGE})),
        saved.add("msp"),
    ]
    choice = await saved.choose(trial=Tried(SPOKE_1_RENAMED, state))
    saved.vco.failing(MSP_LIST, "lost")
    ended = await saved.refusal(trial=Tried(SPOKE_1_RENAMED, state), status=FAILED)
    shown = "\n".join([repr(choice), token_lines(choice), ended, caplog.text])
    assert not leaked(shown, *(token.value for token in tokens))
