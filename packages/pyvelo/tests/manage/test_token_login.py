import asyncio
import logging
import ssl
import traceback
from collections.abc import Awaitable, Callable, Generator, Iterator
from contextlib import AbstractAsyncContextManager, contextmanager
from datetime import timedelta
from threading import Event
from typing import Final

import anyio
import httpx2
import pytest
from pydantic import SecretStr
from pyvelo.client.certificates import only_certificate
from pyvelo.client.endpoints import Call
from pyvelo.client.exceptions import VcoHttpError, VcoOperationError
from pyvelo.client.groups.network import NetworkGroup
from pyvelo.client.schemas.api_token import (
    ApiTokenId,
    ApiTokenValue,
    CreateApiToken,
    GetUserByName,
    TokenOwnerRecord,
)
from pyvelo.client.token_owner import ENTERPRISE_USER_BY_NAME, MSP_USER_BY_NAME
from pyvelo.core.json import Json
from pyvelo.manage import token_calls, token_login
from pyvelo.manage.token_calls import UnreadableAnswerError
from pyvelo.manage.token_levels import (
    EnterpriseLevel,
    MspLevel,
    OperatorLevel,
    login_level,
)
from pyvelo.manage.token_login import LoginRefused, LoginSession, logged_in
from tls_support import LIMIT, Certificates, LostAnswerError, tls_server
from token_vco import (
    COOKIE_NAME,
    COOKIE_START,
    LEVELS,
    OWNER_NAMES,
    PASSWORD,
    PASSWORD_HASH,
    REFUSED_ON_PURPOSE,
    SALT,
    WRONG_LOGIN,
    Failure,
    LevelName,
    TokenVco,
)

DAY_MS: Final = int(timedelta(days=1).total_seconds() * 1000)
PLAIN: Final = "plain-invented-password"
NEW_TOKEN: Final = CreateApiToken(name="invented", lifetime_ms=DAY_MS)


@pytest.fixture
def vco() -> TokenVco:
    return TokenVco()


@pytest.fixture
def verify(certificates: Certificates) -> ssl.SSLContext:
    return only_certificate(certificates.self_signed.pem)


@pytest.fixture
def host(vco: TokenVco, certificates: Certificates) -> Generator[str]:
    with tls_server(certificates.self_signed, vco) as served:
        yield served


def opened(
    host: str,
    verify: ssl.SSLContext,
    level: LevelName = "operator",
    *,
    operator: bool | None = None,
    password: str = PASSWORD,
) -> AbstractAsyncContextManager[LoginSession]:
    return logged_in(
        host,
        LEVELS[level].username,
        SecretStr(password),
        operator=level == "operator" if operator is None else operator,
        verify=verify,
    )


async def create(session: LoginSession) -> int:
    created = await session.send(NetworkGroup.create_network_api_token, NEW_TOKEN)
    return created.id_


async def download(session: LoginSession, token_id: int) -> ApiTokenValue:
    call = NetworkGroup.download_network_api_token
    return await session.send(call, ApiTokenId(id_=token_id))


def chain(error: BaseException | None) -> Iterator[BaseException]:
    while error is not None:
        yield error
        error = error.__cause__ or error.__context__


def assert_hidden(text: str, *secrets: str) -> None:
    assert not [secret for secret in secrets if secret in text]


def assert_tells_nothing(error: BaseException, *secrets: str) -> None:
    text = "".join(traceback.format_exception(error))
    for one in chain(error):
        assert not type(one).__module__.startswith(("httpx2", "pydantic"))
        text += f"{one!r} {vars(one)}"
    assert not [
        secret for secret in (PASSWORD, COOKIE_START, *secrets) if secret in text
    ]


@contextmanager
def held(
    vco: TokenVco, method: str, certificates: Certificates
) -> Generator[tuple[str, Event, Event]]:
    asked, released = Event(), Event()

    def answer(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith(method):
            asked.set()
            assert released.wait(LIMIT)
        return vco(request)

    with tls_server(certificates.self_signed, answer) as host:
        try:
            yield host, asked, released
        finally:
            released.set()


@pytest.mark.parametrize("operator", [True, False])
async def test_each_kind_of_user_logs_in_at_its_own_address(
    vco: TokenVco, host: str, verify: ssl.SSLContext, *, operator: bool
) -> None:
    level = LEVELS["operator" if operator else "msp"]
    async with opened(host, verify, "operator" if operator else "msp"):
        (login,) = vco.arrived
    assert login == (
        "login/operatorLogin" if operator else "login/enterpriseLogin",
        None,
        {"username": level.username, "password": PASSWORD},
    )


async def test_a_session_sends_the_declared_calls_with_its_cookie_only(
    vco: TokenVco, certificates: Certificates, verify: ssl.SSLContext
) -> None:
    arrived: list[httpx2.Request] = []
    with tls_server(certificates.self_signed, vco, arrived=arrived) as host:
        async with opened(host, verify) as session:
            token_id = await create(session)
            value = await download(session, token_id)
            assert value.token.get_secret_value() == vco.tokens[token_id].value
            with pytest.raises(VcoOperationError, match="already downloaded") as again:
                _ = await download(session, token_id)
            assert_tells_nothing(again.value)
        async with opened(host, verify):
            pass
    assert all("Authorization" not in request.headers for request in arrived)
    first, second = f"{COOKIE_START}1", f"{COOKIE_START}2"
    credentials = [request.credential for request in vco.arrived]
    assert credentials == [None, *[first] * 4, None, second]
    assert vco.arrived[1].params == {"name": "invented", "lifetimeMs": DAY_MS}


@pytest.mark.parametrize("operator", [True, False])
async def test_a_refused_login_is_sent_once_and_mentions_the_operator_option(
    vco: TokenVco, host: str, verify: ssl.SSLContext, *, operator: bool
) -> None:
    advice = "without --operator" if operator else "with --operator"
    level: LevelName = "msp" if operator else "operator"
    with pytest.raises(LoginRefused, match=f"{WRONG_LOGIN}.*{advice}") as refused:
        async with opened(host, verify, level, operator=operator):
            pytest.fail("logged in")
    assert_tells_nothing(refused.value)
    assert len(vco.arrived) == 1


@pytest.mark.parametrize("body", ["", "<html>invented page</html>", "[]", "{}"])
async def test_a_login_without_a_session_points_to_token_add(
    certificates: Certificates, verify: ssl.SSLContext, body: str
) -> None:
    arrived: list[httpx2.Request] = []

    def answer(_request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, text=body)

    with (
        tls_server(certificates.self_signed, answer, arrived=arrived) as host,
        pytest.raises(LoginRefused, match="token add") as refused,
    ):
        async with opened(host, verify):
            pytest.fail("logged in")
    assert_tells_nothing(refused.value, "invented page")
    assert len(arrived) == 1


@pytest.mark.parametrize("cookie", [False, True], ids=["no cookie", "cookie"])
@pytest.mark.parametrize(
    ("error", "shown"),
    [
        ("invented text", "The VCO refused the login"),
        ({}, "The VCO refused the login"),
        ({"message": None}, "The VCO refused the login"),
        ({"message": "User is locked"}, "User is locked"),
    ],
)
async def test_any_error_in_the_answer_is_a_refusal(
    certificates: Certificates,
    verify: ssl.SSLContext,
    error: Json,
    shown: str,
    *,
    cookie: bool,
) -> None:
    arrived: list[httpx2.Request] = []
    set_cookie = {"Set-Cookie": f"{COOKIE_NAME}={COOKIE_START}1; Path=/"}

    def answer(_request: httpx2.Request) -> httpx2.Response:
        headers = set_cookie if cookie else {}
        return httpx2.Response(200, headers=headers, json={"error": error})

    with (
        tls_server(certificates.self_signed, answer, arrived=arrived) as host,
        pytest.raises(LoginRefused, match=f"^{shown}. An operator") as refused,
    ):
        async with opened(host, verify, operator=False):
            pytest.fail("logged in")
    assert_tells_nothing(refused.value, "invented text")
    paths = [request.url.path.removeprefix("/portal/rest/") for request in arrived]
    assert paths == ["login/enterpriseLogin", *["logout"] * cookie]


async def test_a_redirect_is_not_followed(
    certificates: Certificates, verify: ssl.SSLContext, vco: TokenVco, host: str
) -> None:
    arrived: list[httpx2.Request] = []

    def elsewhere(request: httpx2.Request) -> httpx2.Response:
        location = f"https://{host}{request.url.path}"
        return httpx2.Response(307, headers={"Location": location})

    with (
        tls_server(certificates.self_signed, elsewhere, arrived=arrived) as first,
        pytest.raises(VcoHttpError, match="HTTP 307: Temporary Redirect"),
    ):
        async with opened(first, verify):
            pytest.fail("logged in")
    assert vco.arrived == []
    assert len(arrived) == 1


@pytest.mark.parametrize("status", [429, 503])
async def test_an_http_error_is_shown_without_its_body_and_not_sent_again(
    certificates: Certificates, verify: ssl.SSLContext, status: int
) -> None:
    arrived: list[httpx2.Request] = []

    def echo(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(status, content=request.content)

    with (
        tls_server(certificates.self_signed, echo, arrived=arrived) as host,
        pytest.raises(VcoHttpError, match=f"HTTP {status}") as failed,
    ):
        async with opened(host, verify, password=PLAIN):
            pytest.fail("logged in")
    assert_tells_nothing(failed.value, PLAIN)
    assert len(arrived) == 1


async def cancelled_inside(session: AbstractAsyncContextManager[LoginSession]) -> None:
    entered = asyncio.Event()

    async def wait() -> None:
        async with session:
            entered.set()
            await asyncio.sleep(LIMIT)

    task = asyncio.create_task(wait())
    async with asyncio.timeout(LIMIT):
        _ = await entered.wait()
        _ = task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


async def failed_inside(session: AbstractAsyncContextManager[LoginSession]) -> None:
    with pytest.raises(ZeroDivisionError):
        async with session:
            raise ZeroDivisionError


async def failed_in_a_cancelled_scope(
    session: AbstractAsyncContextManager[LoginSession],
) -> None:
    async def fail() -> None:
        with anyio.CancelScope() as scope:
            async with session:
                scope.cancel()
                raise ZeroDivisionError

    with pytest.raises(ZeroDivisionError):
        await fail()


async def scope_cancelled(session: AbstractAsyncContextManager[LoginSession]) -> None:
    with anyio.CancelScope() as scope:
        async with session:
            scope.cancel()
            await anyio.sleep(LIMIT)
    assert scope.cancelled_caught


async def ended(session: AbstractAsyncContextManager[LoginSession]) -> None:
    async with session as open_session:
        _ = await create(open_session)


@pytest.mark.parametrize(
    "ending",
    [
        ended,
        failed_inside,
        cancelled_inside,
        scope_cancelled,
        failed_in_a_cancelled_scope,
    ],
    ids=[
        "success",
        "an error inside",
        "cancelled",
        "a cancelled scope",
        "an error in a cancelled scope",
    ],
)
async def test_the_session_is_closed(
    vco: TokenVco,
    host: str,
    verify: ssl.SSLContext,
    ending: Callable[[AbstractAsyncContextManager[LoginSession]], Awaitable[None]],
) -> None:
    await ending(opened(host, verify))
    assert vco.methods[-1] == "logout"
    assert vco.methods.count("logout") == 1
    assert vco.arrived[-1].credential == f"{COOKIE_START}1"
    assert vco.sessions == {}


async def test_a_session_whose_login_was_cancelled_is_closed(
    vco: TokenVco, certificates: Certificates, verify: ssl.SSLContext
) -> None:
    with held(vco, "operatorLogin", certificates) as (host, asked, released):

        async def log_in() -> None:
            async with opened(host, verify):
                pytest.fail("went on after it was cancelled")

        task = asyncio.create_task(log_in())
        assert await asyncio.to_thread(asked.wait, LIMIT)
        _ = task.cancel()
        await asyncio.sleep(0.05)
        released.set()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert vco.methods == ["login/operatorLogin", "logout"]
    assert vco.sessions == {}


async def test_a_cancelled_login_is_not_waited_for_without_end(
    vco: TokenVco,
    certificates: Certificates,
    verify: ssl.SSLContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(token_calls, "_PATIENCE", 0.05)
    with held(vco, "operatorLogin", certificates) as (host, asked, _):
        entering = opened(host, verify).__aenter__()
        task = asyncio.ensure_future(entering)
        assert await asyncio.to_thread(asked.wait, LIMIT)
        _ = task.cancel()
        _ = await asyncio.wait({task}, timeout=LIMIT / 2)
        assert task.cancelled()


@pytest.mark.parametrize("how", ["refused", "lost"])
async def test_a_failed_logout_does_not_hide_the_first_error(
    vco: TokenVco,
    host: str,
    verify: ssl.SSLContext,
    caplog: pytest.LogCaptureFixture,
    how: Failure,
) -> None:
    vco.failing("logout", how)
    await failed_inside(opened(host, verify))
    vco.failing("logout", how)
    async with opened(host, verify):
        pass
    assert vco.methods.count("logout") == 2
    assert caplog.text.count("logout was not confirmed") == 2


async def test_a_logout_that_hangs_is_given_up(
    vco: TokenVco,
    certificates: Certificates,
    verify: ssl.SSLContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(token_login, "_LOGOUT_LIMIT", 0.1)
    with held(vco, "logout", certificates) as (host, asked, _):
        async with asyncio.timeout(LIMIT / 2):
            await failed_inside(opened(host, verify))
            async with opened(host, verify):
                pass
        assert asked.is_set()


@pytest.mark.parametrize(
    ("level", "expected"),
    [
        ("operator", OperatorLevel()),
        ("msp", MspLevel(owner_id=7, name=OWNER_NAMES["msp"], user_id=32)),
        (
            "enterprise",
            EnterpriseLevel(owner_id=8, name=OWNER_NAMES["enterprise"], user_id=33),
        ),
    ],
)
async def test_the_level_and_the_user_come_from_the_session(
    vco: TokenVco,
    host: str,
    verify: ssl.SSLContext,
    level: LevelName,
    expected: OperatorLevel | MspLevel | EnterpriseLevel,
) -> None:
    username, operator = LEVELS[level].username, level == "operator"
    async with opened(host, verify, level) as session:
        found = await login_level(session, username, operator=operator)
    assert found == expected
    reads = [one for one in vco.arrived if one.method.startswith("enterprise")]
    if operator:
        assert reads == []
    else:
        assert reads[-1].method == LEVELS[level].read_user
        assert reads[-1].params == {"username": username}


async def test_a_dropped_session_is_not_taken_for_another_level(
    vco: TokenVco, host: str, verify: ssl.SSLContext
) -> None:
    async with opened(host, verify, "enterprise") as session:
        vco.sessions.clear()
        with pytest.raises(VcoOperationError, match="session expired or missing"):
            _ = await login_level(
                session, LEVELS["enterprise"].username, operator=False
            )
    assert vco.methods.count("enterprise/getEnterprise") == 0


async def test_a_vco_out_of_reach_is_not_taken_for_another_level(
    vco: TokenVco, host: str, verify: ssl.SSLContext
) -> None:
    vco.failing("enterpriseProxy/getEnterpriseProxy", "lost")
    async with opened(host, verify, "enterprise") as session:
        with pytest.raises(OSError, match=f"^{host} closed the connection") as lost:
            _ = await login_level(
                session, LEVELS["enterprise"].username, operator=False
            )
        assert_tells_nothing(lost.value)
    assert vco.methods.count("enterprise/getEnterprise") == 0


async def test_a_login_at_no_level_shows_both_refusals(
    vco: TokenVco, host: str, verify: ssl.SSLContext
) -> None:
    vco.failing("enterprise/getEnterprise", "refused")
    async with opened(host, verify, "enterprise") as session:
        with pytest.raises(
            LoginRefused,
            match=rf"\[ENTERPRISE_USER\] not allowed.*{REFUSED_ON_PURPOSE}",
        ):
            _ = await login_level(
                session, LEVELS["enterprise"].username, operator=False
            )


@pytest.mark.parametrize(
    ("level", "by_name"),
    [("msp", MSP_USER_BY_NAME), ("enterprise", ENTERPRISE_USER_BY_NAME)],
)
async def test_password_hashes_are_not_kept(
    host: str,
    verify: ssl.SSLContext,
    caplog: pytest.LogCaptureFixture,
    level: LevelName,
    by_name: Call[..., GetUserByName, TokenOwnerRecord],
) -> None:
    caplog.set_level(logging.DEBUG)
    username = LEVELS[level].username
    async with opened(host, verify, level) as session:
        user = await session.send(by_name, GetUserByName(username=username))
    assert user.username == username
    assert user.model_extra is None
    assert_hidden(f"{user!r} {caplog.text}", PASSWORD_HASH, SALT, PASSWORD)


async def test_no_secret_is_logged_while_a_login_is_open(
    host: str,
    verify: ssl.SSLContext,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    async with opened(host, verify) as session:
        value = await download(session, await create(session))
    assert "/portal/rest/logout" in caplog.text
    token = value.token.get_secret_value()
    assert_hidden(caplog.text, COOKIE_START, PASSWORD, token)


@pytest.mark.parametrize(
    ("before", "during"),
    [
        (logging.DEBUG, logging.INFO),
        (logging.ERROR, logging.ERROR),
    ],
)
async def test_the_level_of_the_wire_log_is_put_back(
    host: str, verify: ssl.SSLContext, before: int, during: int
) -> None:
    wire = logging.getLogger("httpcore2")
    own = wire.level
    wire.setLevel(before)
    try:
        async with opened(host, verify):
            assert wire.level == during
        assert wire.level == before
    finally:
        wire.setLevel(own)


@pytest.mark.parametrize("first_to_close", [0, 1])
async def test_the_wire_log_stays_quiet_until_the_last_login_closes(
    host: str, verify: ssl.SSLContext, first_to_close: int
) -> None:
    wire = logging.getLogger("httpcore2")
    own = wire.level
    wire.setLevel(logging.DEBUG)
    try:
        logins = [opened(host, verify), opened(host, verify)]
        for login in logins:
            _ = await login.__aenter__()
        _ = await logins.pop(first_to_close).__aexit__(None, None, None)
        assert wire.level == logging.INFO
        _ = await logins.pop().__aexit__(None, None, None)
        assert wire.level == logging.DEBUG
    finally:
        wire.setLevel(own)


async def test_an_answer_that_cannot_be_read_is_not_quoted(
    vco: TokenVco, certificates: Certificates, verify: ssl.SSLContext
) -> None:
    def misspelled(request: httpx2.Request) -> httpx2.Response:
        answer = vco(request)
        content = answer.content.replace(b'"token"', b'"tokens"')
        return httpx2.Response(200, headers=answer.headers, content=content)

    with tls_server(certificates.self_signed, misspelled) as host:
        async with opened(host, verify) as session:
            token_id = await create(session)
            with pytest.raises(
                UnreadableAnswerError, match="downloadApiToken"
            ) as failed:
                _ = await download(session, token_id)
    assert_tells_nothing(failed.value, vco.tokens[token_id].value)


async def test_a_broken_answer_to_the_login_does_not_show_its_cookie(
    certificates: Certificates, verify: ssl.SSLContext
) -> None:
    def broken(_request: httpx2.Request) -> httpx2.Response:
        cookie = f"{COOKIE_NAME}={COOKIE_START}1\x00"
        return httpx2.Response(200, headers={"Set-Cookie": cookie})

    with (
        tls_server(certificates.self_signed, broken) as host,
        pytest.raises(OSError, match=f"^{host}: RemoteProtocolError$") as failed,
    ):
        async with opened(host, verify):
            pytest.fail("logged in")
    assert_tells_nothing(failed.value)


async def test_an_untrusted_certificate_is_an_error_of_the_connection(
    vco: TokenVco, host: str
) -> None:
    with pytest.raises(OSError, match="certificate verify failed") as failed:
        async with opened(host, ssl.create_default_context()):
            pytest.fail("logged in")
    assert_tells_nothing(failed.value)
    assert vco.arrived == []


async def test_a_lost_answer_to_the_login_is_sent_once(
    certificates: Certificates, verify: ssl.SSLContext
) -> None:
    arrived: list[httpx2.Request] = []

    def lost(_request: httpx2.Request) -> httpx2.Response:
        raise LostAnswerError

    with (
        tls_server(certificates.self_signed, lost, arrived=arrived) as host,
        pytest.raises(OSError, match=f"^{host} closed the connection") as failed,
    ):
        async with opened(host, verify):
            pytest.fail("logged in")
    assert_tells_nothing(failed.value)
    assert len(arrived) == 1
