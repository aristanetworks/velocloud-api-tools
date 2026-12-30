from collections.abc import Callable
from pathlib import Path
from typing import Final, Literal
from uuid import UUID

import pytest
from change_sets import sets_in_order
from execute_helpers import sent_since
from fake_vco import EDGES, PROFILES, UPDATE, FakeVco
from lab_vco import ENTERPRISE, LOGICAL_ID, OTHER_LOGICAL_ID
from manage_testing import RpcError
from pyvelo.client import VcoClient
from pyvelo.client.exceptions import (
    VcoHttpError,
    VcoOperationError,
    is_access_refusal,
)
from pyvelo.core.json import Json
from pyvelo.manage.load import Documents
from pyvelo.manage.rights import Right, held_rights
from pyvelo.manage.run import apply
from pyvelo.manage.state_files import opened_store
from pyvelo.manage.tokens.runs.enterprises import (
    ListedEnterprise,
    WantedEnterprise,
    can_read,
    listed_enterprises,
    wanted_among,
)
from pyvelo.manage.tokens.vco import levels
from pyvelo.manage.tokens.vco.calls import TokenSession
from pyvelo.manage.tokens.vco.levels import NoOwnerError, Owner, own_owner
from schedule_documents import DOCS, retiring
from schedule_helpers import load
from token_vco import (
    LEVELS,
    NO_SUCH_ENTERPRISE,
    OPERATOR_LIST,
    OWNER_NAMES,
    REVOKED,
    LevelName,
    Msp,
    Token,
    TokenVco,
)
from wire_approx import comparable

ID: Final = LEVELS["enterprise"].owner_id
OTHER_ID: Final = 9
OTHER_MSP_ID: Final = 17
MSP_ID: Final = LEVELS["msp"].owner_id
READ_PROFILE: Final = Right("READ", "ENTERPRISE_PROFILE")


def two_of_one_name() -> TokenVco:
    return TokenVco(
        FakeVco(enterprise_id=ID),
        FakeVco(enterprise_id=OTHER_ID, enterprise=OTHER_LOGICAL_ID),
    )


def session(vco: TokenVco, token: Token) -> TokenSession:
    return TokenSession("vco.example.invalid", vco.client(token))


def listed(id_: int, logical_id: UUID | None) -> ListedEnterprise:
    return ListedEnterprise(id_, ENTERPRISE, logical_id)


def everything_retired(docs: Documents) -> Documents:
    return retiring(docs, *(key for key, _ in docs.resources()))


async def writes_of_whole_run(
    fake: FakeVco, root: Path, client: VcoClient
) -> list[tuple[str, Json]]:
    changes = [load(files) for _, files in sets_in_order()]
    for docs in (DOCS, *changes, everything_retired(changes[-1])):
        with opened_store(root, docs.target.name) as store:
            report = await apply(
                docs, client, store, commit="test", version=lambda: "v"
            )
        assert report.ok, report
    assert not [
        row
        for row in (*fake.store.configurations.values(), *fake.store.edges.values())
        if str(row["name"]).startswith("ut1-")
    ]
    return [(method, comparable(params)) for method, params in sent_since(fake)]


@pytest.mark.parametrize("level", ["enterprise", "msp", "operator"])
async def test_a_whole_run_works_with_the_token_of_each_level(
    tmp_path: Path, level: LevelName
) -> None:
    without_tokens, fake = FakeVco(enterprise_id=ID), FakeVco(enterprise_id=ID)
    expected = await writes_of_whole_run(
        without_tokens, tmp_path / "expected", without_tokens.client()
    )
    vco = TokenVco(fake)
    client = vco.client(
        vco.add_token(level), enterprise_id=None if level == "enterprise" else ID
    )
    sent = await writes_of_whole_run(fake, tmp_path / level, client)
    assert sent == expected
    assert fake.encrypts_secrets is (level == "msp")


@pytest.mark.parametrize("level", ["msp", "operator"])
async def test_an_enterprise_of_the_same_name_that_the_state_does_not_know_is_not_the_wanted_one(  # noqa: E501
    level: Literal["msp", "operator"],
) -> None:
    vco = two_of_one_name()
    rows = await listed_enterprises(session(vco, vco.add_token(level)), level)
    known, other = listed(ID, LOGICAL_ID), listed(OTHER_ID, OTHER_LOGICAL_ID)
    assert rows == [known, other]
    assert wanted_among(rows, WantedEnterprise(ENTERPRISE, LOGICAL_ID)) == [known]
    assert wanted_among(rows, WantedEnterprise(ENTERPRISE, None)) == [known, other]
    assert wanted_among(rows, WantedEnterprise("another", LOGICAL_ID)) == []
    unnumbered = [listed(ID, None)]
    assert wanted_among(unnumbered, WantedEnterprise(ENTERPRISE, LOGICAL_ID)) == []


async def test_an_msp_lists_only_its_own_enterprises() -> None:
    vco = two_of_one_name()
    vco.msps[MSP_ID].hidden.add(ID)
    rows = await listed_enterprises(session(vco, vco.add_token("msp")), "msp")
    assert [row.enterprise_id for row in rows] == [OTHER_ID]


@pytest.mark.parametrize("level", ["enterprise", "msp", "operator"])
async def test_a_token_that_reads_the_profiles_can_read(level: LevelName) -> None:
    vco = two_of_one_name()
    token = vco.add_token(level)
    token.rights = frozenset({READ_PROFILE})
    assert await can_read(session(vco, token), ID)
    assert vco.arrived[-1].params["enterpriseId"] == ID


def without_the_right(_vco: TokenVco, token: Token) -> None:
    token.rights -= {READ_PROFILE}


def of_another_msp(vco: TokenVco, _token: Token) -> None:
    vco.msps[MSP_ID].hidden.add(ID)


def not_opened_to_the_operator(vco: TokenVco, _token: Token) -> None:
    vco.closed_to_the_operator.add(ID)


@pytest.mark.parametrize(
    ("level", "refuse"),
    [
        ("enterprise", without_the_right),
        ("msp", without_the_right),
        ("msp", of_another_msp),
        ("operator", not_opened_to_the_operator),
    ],
)
async def test_an_enterprise_that_the_token_may_not_see_cannot_be_read(
    level: LevelName, refuse: Callable[[TokenVco, Token], None]
) -> None:
    vco = two_of_one_name()
    token = vco.add_token(level)
    refuse(vco, token)
    assert not await can_read(session(vco, token), ID)


@pytest.mark.parametrize("failure", ["HTTP 500", "timeout", "another VCO error"])
async def test_only_a_refusal_of_access_means_that_it_cannot_be_read(
    failure: str,
) -> None:
    fake = FakeVco(enterprise_id=ID)
    vco = TokenVco(fake)
    asked, expected = ID, OSError
    if failure == "HTTP 500":
        vco.failing(PROFILES, "HTTP error")
        expected = VcoHttpError
    elif failure == "timeout":
        fake.lose_next(PROFILES)
    else:
        asked, expected = OTHER_ID, VcoOperationError
    with pytest.raises(expected):
        _ = await can_read(session(vco, vco.add_token("operator")), asked)


async def test_a_dead_token_is_no_refusal_of_access() -> None:
    vco = two_of_one_name()
    token = vco.add_token("msp")
    token.dead = REVOKED
    with pytest.raises(VcoOperationError, match="Invalid API Token"):
        _ = await can_read(session(vco, token), ID)


@pytest.mark.parametrize(
    ("refusal", "of_access"),
    [
        (
            f"user does not have privilege [READ:EDGE] required to access [{EDGES}]",
            True,
        ),
        (f"user does not have privileges required to access [{UPDATE}]", True),
        (f"user type [MSP_USER] not allowed to method [{OPERATOR_LIST}]", True),
        ("MSP user does not have permission to access requested enterprise", True),
        (NO_SUCH_ENTERPRISE.message, False),
        (f"invalid enterprise context on call to [{PROFILES}]", False),
        ("not found", False),
    ],
)
def test_a_refusal_of_access_is_told_by_its_text(
    refusal: str, *, of_access: bool
) -> None:
    error = VcoOperationError(PROFILES, refusal, code=-32603)
    assert is_access_refusal(error) is of_access
    assert not is_access_refusal(VcoOperationError(PROFILES, refusal, code=-32000))


async def test_the_owner_is_that_of_the_first_kind_that_answers() -> None:
    vco = TokenVco(FakeVco(enterprise_id=ID))
    vco.probed_for_an_enterprise = True
    kinds = (levels.ENTERPRISE, levels.MSP)
    own = await own_owner(session(vco, vco.add_token("enterprise")), kinds)
    assert (own.kind, own.owner) == (
        levels.ENTERPRISE,
        Owner(ID, ENTERPRISE, LOGICAL_ID),
    )
    own = await own_owner(session(vco, vco.add_token("msp")), kinds)
    assert own.kind is levels.MSP
    assert own.owner == Owner(MSP_ID, OWNER_NAMES["msp"])


async def test_a_token_of_no_owner_tells_why_each_kind_was_refused() -> None:
    vco = TokenVco()
    sender = session(vco, vco.add_token("operator"))
    vco.failing("enterprise/getEnterprise", RpcError(-32603, "no enterprise"))
    with pytest.raises(NoOwnerError) as refused:
        _ = await own_owner(sender, (levels.ENTERPRISE, levels.MSP))
    assert refused.value.refusals == (
        "enterprise/getEnterprise failed: no enterprise",
        "enterpriseProxy/getEnterpriseProxy failed: not allowed for this user",
    )


async def test_a_configuration_call_is_refused_without_naming_the_right() -> None:
    vco = two_of_one_name()
    token = vco.add_token("enterprise")
    token.rights -= {READ_PROFILE}
    with pytest.raises(VcoOperationError) as refused:
        _ = await vco.client(token).configuration.get_configuration(id_=1)
    assert is_access_refusal(refused.value)
    assert "READ" not in str(refused.value)


@pytest.mark.parametrize("level", ["msp", "operator"])
async def test_the_fake_vco_needs_the_enterprise_in_a_call(level: LevelName) -> None:
    vco = two_of_one_name()
    client = vco.client(vco.add_token(level))
    for read in (
        client.enterprise.get_enterprise_configurations,
        client.enterprise.get_enterprise,
    ):
        with pytest.raises(AssertionError, match="without the enterprise's ID"):
            _ = await read()


async def test_the_fake_vco_answers_no_call_whose_rights_it_does_not_know() -> None:
    vco = two_of_one_name()
    client = vco.client(vco.add_token("msp"), enterprise_id=ID)
    with pytest.raises(AssertionError, match="is not in NEEDED"):
        _ = await client.role.get_user_type_roles()


@pytest.mark.parametrize("level", ["enterprise", "msp", "operator"])
async def test_every_token_is_told_its_own_rights(level: LevelName) -> None:
    vco = two_of_one_name()
    token = vco.add_token(level)
    token.rights = frozenset({READ_PROFILE})
    assert held_rights(await vco.client(token).role.get_session_privileges()) == {
        READ_PROFILE
    }


async def test_each_msp_has_its_own_name_and_enterprises() -> None:
    vco = two_of_one_name()
    vco.msps[OTHER_MSP_ID] = Msp("Other Partner", {ID})
    sender = session(vco, vco.add_token("msp", owner_id=OTHER_MSP_ID))
    own = await own_owner(sender, (levels.MSP,))
    assert own.owner == Owner(OTHER_MSP_ID, "Other Partner")
    rows = await listed_enterprises(sender, "msp")
    assert [row.enterprise_id for row in rows] == [OTHER_ID]
    assert not await can_read(sender, ID)
