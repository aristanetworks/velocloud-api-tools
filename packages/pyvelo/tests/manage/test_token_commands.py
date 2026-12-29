import asyncio
import errno
import getpass
import io
import json
import logging
import os
import re
import signal
import ssl
import stat
import subprocess
import sys
import threading
import time
import warnings
from collections.abc import Callable, Generator
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from typing import Final, NamedTuple, final
from uuid import UUID

import httpx2
import pytest
from api_tokens import jwt_with
from manage_testing import RpcError
from pydantic import SecretStr
from pyvelo.core.json import Json, dig
from pyvelo.manage import token_create
from pyvelo.manage.__main__ import main
from pyvelo.manage.token_file import (
    OwnedToken,
    SavedToken,
    TokenFile,
    VcoTokens,
    changing_tokens,
    read_tokens,
    tokens_path,
)
from tls_support import (
    LIMIT,
    CertificateFiles,
    Certificates,
    connect_proxy,
    made_certificate,
    tls_server,
)
from token_vco import (
    COOKIE_START,
    CREATED,
    EXPIRED,
    LEVELS,
    NAME_TAKEN,
    OWNER_NAMES,
    PASSWORD,
    PASSWORD_HASH,
    REFRESHED,
    REFUSED_ON_PURPOSE,
    REVOKED,
    SALT,
    WRONG_LOGIN,
    Failure,
    LevelName,
    Token,
    TokenVco,
)

ALL_LEVELS: Final = tuple(LEVELS)
USER: Final = LEVELS["operator"].username
CLOSED: Final = " closed the connection before it answered"
DAY_MS: Final = 24 * 60 * 60 * 1000
DAY: Final = timedelta(days=1)
OPERATOR_READ: Final = LEVELS["operator"].read_user
WHO: Final = {
    "operator": f"the operator {USER}",
    "msp": f"the MSP {OWNER_NAMES['msp']} ({LEVELS['msp'].username})",
    "enterprise": (
        f"the enterprise {OWNER_NAMES['enterprise']} ({LEVELS['enterprise'].username})"
    ),
}


class Ran(NamedTuple):
    status: int
    out: str
    err: str


def fingerprint(files: CertificateFiles) -> str:
    der = ssl.PEM_cert_to_DER_cert(files.pem)
    return sha256(der).digest().hex(":").upper()


@final
class Commands:
    def __init__(
        self, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.vco = TokenVco()
        self.host = ""
        self.trusted = ""
        self.path = tokens_path(os.environ)
        self.at: dict[str, Callable[[], None]] = {}
        self.rewritten: dict[str, tuple[bytes, bytes]] = {}
        self.prompts: list[str] = []
        self.at_prompt: Callable[[], None] = lambda: None
        self.typed = PASSWORD
        self.secrets = [PASSWORD, COOKIE_START, PASSWORD_HASH, SALT]
        self.shown: list[str] = []
        self.printed: str | None = None
        self._capsys = capsys
        self._monkeypatch = monkeypatch
        monkeypatch.setattr(getpass, "getpass", self._typed)

    def _typed(self, prompt: str) -> str:
        self.prompts.append(prompt)
        self.at_prompt()
        return self.typed

    def answer(self, request: httpx2.Request) -> httpx2.Response:
        method = request.url.path.removeprefix("/portal/rest/")
        if method == "/portal/":
            body: Json = json.loads(request.content)
            method = str(dig(body, "method"))
        if method in self.at:
            self.at.pop(method)()
        response = self.vco(request)
        if method in self.rewritten:
            old, new = self.rewritten[method]
            assert old in response.content
            return httpx2.Response(200, content=response.content.replace(old, new))
        return response

    def pipe(self, content: bytes) -> None:
        self._monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(content)))

    def run(self, *words: str) -> Ran:
        try:
            status = main(["token", *words])
        except SystemExit as ended:
            status = ended.code if isinstance(ended.code, int) else -1
        out, err = self._capsys.readouterr()
        self.shown += [out, err]
        return Ran(status, out, err)

    def create(
        self, *words: str, level: LevelName = "operator", trust: str | None = None
    ) -> Ran:
        accepted = self.trusted if trust is None else trust
        return self.run(
            *("create", self.host, "--username", LEVELS[level].username),
            *(["--operator"] if level == "operator" else []),
            *(["--trust-certificate", accepted] if accepted else []),
            *words,
        )

    def add(self, token: str, *words: str, trust: str | None = None) -> Ran:
        self.typed = token
        accepted = self.trusted if trust is None else trust
        trusting = ["--trust-certificate", accepted] if accepted else []
        return self.run("add", self.host, *trusting, *words)

    def process(self, redirected: str, *words: str) -> Ran:
        return self.command(
            redirected,
            *("create", self.host, "--username", USER, "--operator"),
            *("--password-stdin", "--trust-certificate", self.trusted, *words),
        )

    def command(
        self, redirected: str, *words: str, stdout: int = subprocess.PIPE
    ) -> Ran:
        done = subprocess.run(  # noqa: S603  # the command itself, with invented values
            [  # each system keeps sh elsewhere
                *("sh", "-c", f'exec "$@" {redirected}', "sh"),
                *(sys.executable, "-m", "pyvelo.manage", "token", *words),
            ],
            check=False,
            stdout=stdout,
            stderr=subprocess.PIPE,
            input=PASSWORD.encode(),
            timeout=3 * LIMIT,
        )
        out = (done.stdout or b"").decode()
        ran = Ran(done.returncode, out, done.stderr.decode())
        self.shown += ran[1:]
        return ran

    @property
    def saved(self) -> TokenFile:
        return read_tokens(self.path)

    @property
    def tokens(self) -> VcoTokens:
        return self.saved.vcos[self.host]

    def entry(self, level: LevelName) -> SavedToken | None:
        kept = self.tokens
        entries: dict[LevelName, SavedToken | None] = {
            "operator": kept.operator,
            "msp": kept.msps.get(LEVELS["msp"].owner_id),
            "enterprise": kept.enterprises.get(LEVELS["enterprise"].owner_id),
        }
        return entries[level]

    def save_old(self, level: LevelName, *, certificate: str | None = None) -> Token:
        old = self.vco.add_token(level)
        fields = {
            "token": SecretStr(old.value),
            "token_id": old.id_,
            "user": LEVELS[level].username,
            "user_id": LEVELS[level].user_id,
            "expires": old.expires,
            "lifetime_days": 30,
        }
        there = self.saved.vcos.get(self.host, VcoTokens())
        kept = there.model_copy(update={"certificate": certificate})
        owner_id = LEVELS[level].owner_id
        if level == "operator":
            kept = kept.with_operator(SavedToken.model_validate(fields))
        else:
            owned = OwnedToken.model_validate({**fields, "name": OWNER_NAMES[level]})
            scope = "msps" if level == "msp" else "enterprises"
            kept = kept.with_owned(scope, owner_id, owned)
        self.keep(kept)
        return old

    def keep(self, kept: VcoTokens) -> None:
        with changing_tokens(self.path) as file:
            file.save(file.tokens.with_vco(self.host, kept))

    @property
    def new(self) -> Token:
        return [*self.vco.tokens.values()][-1]

    @property
    def live(self) -> list[Token]:
        return [token for token in self.vco.tokens.values() if token.dead is None]


@pytest.fixture
def commands(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    certificates: Certificates,
) -> Generator[Commands]:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    made = Commands(capsys, monkeypatch)
    with tls_server(certificates.self_signed, made.answer) as host:
        made.host = host
        made.trusted = fingerprint(certificates.self_signed)
        yield made


@pytest.fixture(autouse=True)
def secrets_stay_hidden(
    commands: Commands, caplog: pytest.LogCaptureFixture
) -> Generator[None]:
    caplog.set_level(logging.DEBUG)
    yield
    formatter = logging.Formatter()
    logged = [formatter.format(record) for record in caplog.get_records("call")]
    text = "\n".join([*commands.shown, *logged])
    if commands.printed is not None:
        assert text.count(commands.printed) == 1
        text = text.replace(commands.printed, "")
    values = [value for one in commands.vco.tokens.values() for value in one.values]
    assert not [secret for secret in (*commands.secrets, *values) if secret in text]


@pytest.fixture
def interrupts() -> Generator[None]:
    before = signal.signal(signal.SIGINT, signal.default_int_handler)
    yield
    signal.signal(signal.SIGINT, before)


def interrupt() -> None:
    os.kill(os.getpid(), signal.SIGINT)


def old_revoked(old: Token) -> str:
    user = LEVELS[old.level].username
    return f"the old token (ID {old.id_}, made for {user}) was revoked"


def stopped_in_the_save(monkeypatch: pytest.MonkeyPatch, *, replaced: bool) -> None:
    replace = os.replace

    def stopped(source: str, target: Path) -> None:
        if replaced:
            replace(source, target)
        interrupt()
        interrupt()

    monkeypatch.setattr(os, "replace", stopped)


@pytest.mark.usefixtures("interrupts")
@pytest.mark.parametrize("replaced", [True, False])
def test_ctrl_c_in_the_save_of_create_tells_what_is_in_the_file(
    commands: Commands, monkeypatch: pytest.MonkeyPatch, *, replaced: bool
) -> None:
    old = commands.save_old("operator")
    stopped_in_the_save(monkeypatch, replaced=replaced)
    ran = commands.create("--replace", "--name", "mine")
    assert ran[:2] == (130, "")
    entry = commands.entry("operator")
    assert entry is not None
    if replaced:
        assert "stopped: saved a token for the operator" in ran.err
        assert f"the old token (ID {old.id_}, " in ran.err
        assert commands.live == [old, commands.new]
        assert entry.token.get_secret_value() == commands.new.value
    else:
        assert ran.err.endswith('stopped: the new token "mine" was revoked\n')
        assert commands.live == [old]
        assert entry.token.get_secret_value() == old.value
    assert commands.vco.sessions == {}


@pytest.mark.parametrize("level", ALL_LEVELS)
def test_create_saves_a_checked_token(commands: Commands, level: LevelName) -> None:
    ran = commands.create(level=level)
    assert ran == (
        0,
        f"saved a token for {WHO[level]} on {commands.host}, valid until 2027-01-28\n",
        "",
    )
    entry = commands.entry(level)
    assert entry is not None
    assert entry.token.get_secret_value() == commands.new.value
    assert entry.model_dump(exclude={"token", "name"}) == {
        "token_id": commands.new.id_,
        "user": LEVELS[level].username,
        "user_id": LEVELS[level].user_id,
        "expires": commands.new.expires.isoformat(),
        "lifetime_days": 30,
    }
    if isinstance(entry, OwnedToken):
        assert entry.name == OWNER_NAMES[level]
    (create,) = [one for one in commands.vco.arrived if "createApi" in one.method]
    assert create.params["lifetimeMs"] == 30 * DAY_MS
    by_new = [r for r in commands.vco.arrived if r.credential == commands.new.value]
    assert LEVELS[level].read_user in [request.method for request in by_new]
    assert commands.vco.methods[-1] == "logout"
    assert commands.vco.sessions == {}
    assert stat.S_IMODE(commands.path.stat().st_mode) == 0o600


def test_the_days_asked_for_are_sent_and_kept(commands: Commands) -> None:
    ran = commands.create("--days", "365")
    assert ran.out.endswith("valid until 2027-12-29\n")
    entry = commands.entry("operator")
    assert entry is not None
    assert entry.lifetime_days == 365


@pytest.mark.parametrize(
    ("words", "told"),
    [
        (["--days", "0"], "--days: takes a whole number from 1 to 365"),
        (["--days", "366"], "--days: takes a whole number from 1 to 365"),
        (["--days", "ten"], "--days: takes a whole number from 1 to 365"),
        (["--name", " "], "--name: must not be empty"),
        (["--name", "n\udcff-odd"], "--name: is not UTF-8 text"),
        (["--replace", "--print"], "not allowed with argument"),
    ],
)
def test_a_wrong_option_is_an_argument_error(
    commands: Commands, words: list[str], told: str
) -> None:
    ran = commands.create(*words)
    assert ran.status == 2
    assert told in ran.err
    assert "odd" not in ran.err
    assert commands.prompts == []


def test_create_asks_without_showing_the_password(commands: Commands) -> None:
    assert commands.create().status == 0
    assert commands.prompts == ["Password: "]
    typed: list[str] = []

    def cannot_hide() -> None:
        warnings.warn("cannot hide it", getpass.GetPassWarning, stacklevel=2)
        typed.append("in the open")

    commands.vco.arrived.clear()
    commands.at_prompt = cannot_hide
    ran = commands.create("--replace")
    assert ran.status == 3
    assert ran.out == (
        "refused: this terminal would show the password while it is typed; use another"
        " one, or --password-stdin\n"
    )
    assert typed == []
    assert commands.vco.arrived == []


@pytest.mark.parametrize("ending", ["", "\n", "\r\n"])
@pytest.mark.parametrize(
    "typed", ["  spaces at both ends  ", "pässwörd", "with\rreturn"]
)
def test_a_piped_password_is_sent_as_it_is(
    commands: Commands, typed: str, ending: str
) -> None:
    commands.secrets.append(typed)
    commands.pipe(f"{typed}{ending}".encode())
    ran = commands.create("--password-stdin")
    assert ran.status == 3
    assert WRONG_LOGIN in ran.out
    (login,) = commands.vco.arrived
    assert login.params == {"username": USER, "password": typed}
    assert commands.prompts == []


@pytest.mark.parametrize(
    ("piped", "told"),
    [
        (b"", "the password is empty"),
        (b"\r\n", "the password is empty"),
        (b"one-line\nmore", "standard input holds more than the one line"),
        (b"one-line\n\n", "standard input holds more than the one line"),
        (b"x" * 4097, "the password is longer than 4096 bytes"),
        (b"\xff\xfe-one", "the password is not UTF-8 text"),
    ],
)
def test_a_piped_password_that_is_not_one_line_is_refused(
    commands: Commands, piped: bytes, told: str
) -> None:
    commands.secrets += ["one-line", "xxx", "-one"]
    commands.pipe(piped)
    ran = commands.create("--password-stdin")
    assert ran.status == 3
    assert ran.out.startswith(f"refused: {told}")
    assert commands.vco.arrived == []


@pytest.mark.parametrize("end", [lambda: "", None], ids=["nothing", "end of input"])
def test_an_empty_password_at_the_prompt_is_refused(
    commands: Commands, end: Callable[[], str] | None
) -> None:
    def ended() -> None:
        raise EOFError

    commands.typed = ""
    if end is None:
        commands.at_prompt = ended
    assert commands.create()[:2] == (3, "refused: the password is empty\n")
    assert commands.vco.arrived == []


@pytest.mark.parametrize(
    "words",
    [
        ["--password", PASSWORD],
        [f"--password={PASSWORD}"],
        [f"--password-stdin={PASSWORD}"],
        [f"--password-stdin={PASSWORD}'s"],
        ["--days", PASSWORD],
        [PASSWORD],
    ],
)
def test_there_is_no_option_or_variable_for_the_password(
    commands: Commands, monkeypatch: pytest.MonkeyPatch, words: list[str]
) -> None:
    ran = commands.create(*words)
    assert ran.status == 2
    assert commands.prompts == []
    monkeypatch.setenv("VCO_PASSWORD", PASSWORD)
    monkeypatch.setenv("PASSWORD", PASSWORD)
    commands.typed = "another password"
    assert commands.create().status == 3


def stopped_at_certificate(first: str, shown: CertificateFiles) -> str:
    digits = fingerprint(shown)
    return (
        f"refused: {first}\n"
        f"its SHA-256 fingerprint is {digits}\n"
        "compare it with the one the VCO's administrator gives you, then run the"
        " command again with\n"
        f"  --trust-certificate {digits}\n"
    )


def test_an_unknown_certificate_stops_before_the_password(
    commands: Commands, certificates: Certificates
) -> None:
    first = (
        f"the certificate of {commands.host} is not one that normal checking accepts"
    )
    expected = stopped_at_certificate(first, certificates.self_signed)
    assert commands.create(trust="") == (3, expected, "")
    assert commands.prompts == []
    assert commands.vco.arrived == []
    assert not commands.path.exists()


@pytest.mark.parametrize(
    "spelled", [str.upper, str.lower, lambda f: f.replace(":", "")]
)
def test_the_fingerprint_given_accepts_and_saves_that_certificate(
    commands: Commands, certificates: Certificates, spelled: Callable[[str], str]
) -> None:
    first = (
        f"the certificate of {commands.host} does not have the fingerprint that"
        " --trust-certificate gives"
    )
    wrong = commands.create(trust=fingerprint(certificates.another))
    assert wrong == (3, stopped_at_certificate(first, certificates.self_signed), "")
    assert commands.prompts == []
    assert commands.create(trust=spelled(commands.trusted)).status == 0
    kept = commands.tokens.certificate
    assert kept is not None
    assert kept.split() == certificates.self_signed.pem.split()
    assert commands.create("--replace", trust="").status == 0


def test_a_certificate_that_changed_stops_until_it_is_accepted(
    commands: Commands, certificates: Certificates
) -> None:
    commands.keep(VcoTokens(certificate=certificates.another.pem))
    first = f"the certificate of {commands.host} has changed since it was accepted"
    expected = stopped_at_certificate(first, certificates.self_signed)
    assert commands.create(trust="") == (3, expected, "")
    assert commands.prompts == []
    assert commands.create().status == 0
    assert commands.tokens.certificate != certificates.another.pem


def test_a_trusted_certificate_needs_no_option_and_is_not_saved(
    commands: Commands, certificates: Certificates, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SSL_CERT_FILE", str(certificates.authority.certificate))
    with tls_server(certificates.from_authority, commands.answer) as host:
        commands.host = host
        ran = commands.create()
        assert ran.status == 0
        assert ran.err == (
            f"--trust-certificate was not needed: normal checking accepts the"
            f" certificate of {host}\n"
        )
        assert commands.tokens.certificate is None
        assert commands.create("--replace", trust="")[::2] == (0, "")


@pytest.mark.parametrize("why", ["expired", "purpose"])
def test_an_accepted_certificate_that_cannot_be_used_stops_before_the_password(
    commands: Commands, certificates: Certificates, tmp_path: Path, why: str
) -> None:
    if why == "expired":
        files, reason = certificates.expired, "certificate has expired"
    else:
        only_clients = ("extendedKeyUsage=clientAuth",)
        files = made_certificate(tmp_path, days=2, extensions=only_clients)
        reason = "unsuitable certificate purpose"
    with tls_server(files, commands.answer) as host:
        commands.host = host
        ran = commands.create(trust=fingerprint(files))
    assert ran[::2] == (3, "")
    assert ran.out == (
        f"refused: the certificate of {host} is the accepted one, but it cannot be"
        f" used: {reason}\n"
    )
    assert commands.prompts == []
    assert commands.vco.arrived == []
    assert not commands.path.exists()


def test_a_host_that_cannot_be_reached_ends_with_1(
    commands: Commands, certificates: Certificates
) -> None:
    with tls_server(certificates.self_signed, commands.answer) as gone:
        pass
    commands.host = gone
    ran = commands.create()
    assert ran[:2] == (1, "")
    assert ran.err.startswith(f"{gone}: ")
    assert commands.prompts == []


@pytest.mark.parametrize(
    ("proxy", "told"),
    [
        ("socks5://127.0.0.1:1", "socksio"),
        ("ftp://pat:hidden-word@127.0.0.1", "HTTPS_PROXY"),
        ("http://pat:hidden-word#x@127.0.0.1", "HTTPS_PROXY"),
    ],
)
def test_a_wrong_proxy_setting_is_one_line(
    commands: Commands, monkeypatch: pytest.MonkeyPatch, proxy: str, told: str
) -> None:
    commands.secrets.append("hidden-word")
    for name in ("https_proxy", "no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HTTPS_PROXY", proxy)
    ran = commands.create()
    assert ran[:2] == (1, "")
    assert told in ran.err
    assert ran.err.count("\n") == 1
    assert commands.prompts == []


def test_every_step_goes_through_the_proxy(
    commands: Commands, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("https_proxy", "no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    asked: list[str] = []

    async def proxied() -> Ran:
        async with connect_proxy(commands.host, asked=asked) as proxy:
            monkeypatch.setenv("HTTPS_PROXY", proxy)
            commands.host = "vco.invalid"
            return await asyncio.to_thread(commands.create)

    assert asyncio.run(proxied()).status == 0
    assert {*asked} == {"vco.invalid:443"}


def test_two_tokens_made_on_one_day_have_different_names(commands: Commands) -> None:
    assert commands.create().status == 0
    assert commands.create("--replace").status == 0
    names = {token.name for token in commands.vco.tokens.values()}
    assert len(names) == 2
    today = datetime.now(UTC).date()
    days = f"({today - timedelta(days=1)}|{today})"
    assert all(re.fullmatch(f"pyvelo {days} [0-9a-f]{{6}}", name) for name in names)


def test_a_name_that_is_taken_is_refused_with_the_vcos_message(
    commands: Commands,
) -> None:
    _ = commands.vco.add_token("operator", name="mine")
    ran = commands.create("--name", "mine")
    assert ran.status == 3
    assert ran.out.startswith(
        f"refused: network/createApiToken failed: {NAME_TAKEN.message}"
    )
    assert ran.out.endswith(
        "\n  - Cannot create API token due to duplicate token name\n"
    )
    assert ran.err == ""
    assert not commands.path.exists()
    assert commands.vco.methods[-1] == "logout"
    assert commands.create("--name", "other").status == 0
    assert commands.new.name == "other"


def test_a_refused_login_changes_nothing(commands: Commands) -> None:
    commands.typed = "another-password"
    commands.secrets.append("another-password")
    ran = commands.create()
    assert ran.status == 3
    assert ran.out == (
        f"refused: {WRONG_LOGIN}. The user of an MSP or enterprise logs in without"
        " --operator.\n"
    )
    assert commands.vco.methods == ["login/operatorLogin"]


def test_a_login_of_no_level_is_refused(commands: Commands) -> None:
    commands.vco.failing("enterpriseUser/getEnterpriseUser", "refused")
    ran = commands.create(level="enterprise")
    assert ran.status == 3
    assert REFUSED_ON_PURPOSE in ran.out
    assert commands.vco.tokens == {}


@pytest.mark.parametrize(
    ("method", "level"),
    [("login/operatorLogin", "operator"), ("enterprise/getEnterprise", "enterprise")],
)
def test_a_vco_that_does_not_answer_the_login_ends_with_1(
    commands: Commands, method: str, level: LevelName
) -> None:
    commands.vco.failing(method, "lost")
    ran = commands.create(level=level)
    assert ran == (1, "", f"{commands.host}{CLOSED}\n")
    assert commands.vco.tokens == {}


def test_an_http_error_ends_with_1(commands: Commands) -> None:
    commands.vco.failing("login/operatorLogin", "refused")
    assert commands.create() == (1, "", "the VCO answered with HTTP 500\n")


@pytest.mark.parametrize("level", ALL_LEVELS)
def test_a_second_token_needs_replace(commands: Commands, level: LevelName) -> None:
    old = commands.save_old(level)
    ran = commands.create(level=level)
    assert ran.status == 3
    who = WHO[level]
    assert ran.out == (
        f"refused: a token for {who} on {commands.host} is saved already; to"
        " revoke it and save a new one, run the command again with --replace\n"
    )
    assert [*commands.vco.tokens.values()] == [old]
    # Only an operator's own level is known before the login.
    assert len(commands.prompts) == (0 if level == "operator" else 1)


@pytest.mark.parametrize("level", ALL_LEVELS)
def test_replace_revokes_the_old_one_after_the_new_one_is_saved(
    commands: Commands, level: LevelName
) -> None:
    old = commands.save_old(level)
    others = [commands.save_old(other) for other in ALL_LEVELS if other != level]
    at_revoke: list[str] = []
    scope = LEVELS[level].scope

    def look() -> None:
        entry = commands.entry(level)
        assert entry is not None
        at_revoke.append(entry.token.get_secret_value())

    commands.at[f"{scope}/revokeApiToken"] = look
    ran = commands.create("--replace", level=level)
    assert ran.status == 0
    saved, revoked = ran.out.splitlines()
    assert saved.startswith(f"saved a token for {WHO[level]}")
    assert revoked == old_revoked(old)
    assert at_revoke == [commands.new.value]
    assert commands.live == [*others, commands.new]
    assert old.dead is not None
    for other in ALL_LEVELS:
        assert commands.entry(other) is not None


def test_replace_keeps_an_msp_of_another_id(commands: Commands) -> None:
    _ = commands.save_old("msp")
    kept = commands.tokens
    other = kept.msps[LEVELS["msp"].owner_id]
    commands.keep(VcoTokens().with_owned("msps", 99, other))
    assert commands.create(level="msp").status == 0
    assert commands.tokens.msps.keys() == {99, LEVELS["msp"].owner_id}


def test_replace_with_nothing_to_replace_is_fine(commands: Commands) -> None:
    assert commands.create("--replace").status == 0
    assert not [one for one in commands.vco.methods if "revoke" in one]


needs_full = pytest.mark.skipif(
    not Path("/dev/full").exists(), reason="needs /dev/full"
)
REVOKE: Final = "network/revokeApiToken"
NOT_REVOKED: Final = [
    pytest.param(b'"rows":0', "the VCO did not confirm it", id="no rows"),
    pytest.param(b'"rows":1,"error":"kept"', "kept", id="an error"),
    pytest.param(
        b'"rows":"?"', "the answer to network/revokeApiToken cannot be read", id="odd"
    ),
]


@pytest.mark.parametrize(("instead", "why"), NOT_REVOKED)
def test_replace_that_cannot_revoke_names_the_old_token(
    commands: Commands, instead: bytes, why: str
) -> None:
    old = commands.save_old("operator")
    commands.rewritten[REVOKE] = (b'"rows":1', instead)
    ran = commands.create("--replace")
    assert ran.status == 5
    saved, left = ran.out.splitlines()
    assert saved.startswith("saved a token for the operator")
    assert left == (
        f"the old token (ID {old.id_}, made for {USER}, valid until 2027-01-28) may"
        " still work: revoke it in the VCO's web interface; the command could not:"
        f" {why}"
    )
    entry = commands.entry("operator")
    assert entry is not None
    assert entry.token.get_secret_value() == commands.new.value


@pytest.mark.parametrize("known", [True, False], ids=["revoked", "unknown"])
@pytest.mark.parametrize("level", ALL_LEVELS)
def test_replace_of_a_dead_token_has_nothing_left_to_do(
    commands: Commands, level: LevelName, *, known: bool
) -> None:
    old = commands.save_old(level)
    old.dead = REVOKED
    if not known:
        commands.at[f"{LEVELS[level].scope}/revokeApiToken"] = commands.vco.tokens.clear
    ran = commands.create("--replace", level=level)
    assert ran.status == 0
    assert ran.out.startswith("saved a token for ")
    assert ran.out.count("\n") == 1


def test_replace_that_is_refused_for_another_reason_names_the_old_token(
    commands: Commands,
) -> None:
    old = commands.save_old("operator")
    commands.vco.failing(REVOKE, "refused")
    ran = commands.create("--replace")
    assert ran.status == 5
    assert f"the old token (ID {old.id_}," in ran.out
    assert ran.out.endswith(
        f"the command could not: {REVOKE} failed: {REFUSED_ON_PURPOSE}\n"
    )


def cannot_save(_descriptor: int) -> None:
    raise OSError(errno.ENOSPC, "No space left on device")


@pytest.mark.parametrize("revoked", [True, False])
def test_a_token_that_cannot_be_saved_is_revoked(
    commands: Commands, monkeypatch: pytest.MonkeyPatch, *, revoked: bool
) -> None:
    old = commands.save_old("operator")
    commands.at[OPERATOR_READ] = lambda: monkeypatch.setattr(os, "fsync", cannot_save)
    if not revoked:
        commands.vco.failing(REVOKE, "lost")
    ran = commands.create("--replace", "--name", "mine")
    told = f"{commands.path}: cannot be saved: No space left on device\n"
    if revoked:
        assert ran == (1, "", f'{told}the new token "mine" was revoked\n')
        assert commands.live == [old]
    else:
        left = (
            'the new token "mine" may be in the VCO, and is not saved: revoke it in the'
            " VCO's web interface; the command could not:"
            f" {commands.host}{CLOSED}\n"
        )
        assert ran == (5, told + left, "")
    entry = commands.entry("operator")
    assert entry is not None
    assert entry.token.get_secret_value() == old.value


def folders_cannot_be_synced(
    commands: Commands, monkeypatch: pytest.MonkeyPatch
) -> None:
    sync = os.fsync

    def folders_fail(descriptor: int) -> None:
        if stat.S_ISDIR(os.fstat(descriptor).st_mode):
            raise OSError(errno.EIO, "Input/output error")
        sync(descriptor)

    commands.at[OPERATOR_READ] = lambda: monkeypatch.setattr(os, "fsync", folders_fail)


def test_a_saved_token_that_may_not_last_is_kept_with_the_old_one(
    commands: Commands, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = commands.save_old("operator")
    folders_cannot_be_synced(commands, monkeypatch)
    ran = commands.create("--replace")
    assert ran.status == 5
    assert "may not survive a power loss" in ran.out
    assert (
        f"the old token (ID {old.id_}, made for {USER}, valid until 2027-01-28)"
        in ran.out
    )
    assert commands.live == [old, commands.new]
    entry = commands.entry("operator")
    assert entry is not None
    assert entry.token.get_secret_value() == commands.new.value


STOPPING: Final = "stopping: the session is being closed, which can take 15 seconds\n"
CREATE: Final = "network/createApiToken"


@pytest.mark.parametrize(
    "instead", [None, b'"ids":', b'"id":"?","x":'], ids=["lost", "no ID", "unreadable"]
)
def test_a_lost_answer_to_create_names_the_token_to_look_for(
    commands: Commands, instead: bytes | None
) -> None:
    if instead is None:
        commands.vco.failing(CREATE, "lost")
    else:
        commands.rewritten[CREATE] = (b'"id":', instead)
    ran = commands.create("--name", "mine")
    assert ran.status == 5
    assert ran.out.splitlines()[-1] == (
        'the new token "mine" may be in the VCO, and is not saved: revoke it in the'
        " VCO's web interface"
    )
    assert not commands.path.exists()
    assert commands.vco.methods[-1] == "logout"


@pytest.mark.parametrize("how", ["refused", "lost"])
@pytest.mark.parametrize("method", ["network/downloadApiToken", OPERATOR_READ])
def test_a_new_token_that_cannot_be_fetched_or_checked_is_revoked(
    commands: Commands, method: str, how: Failure
) -> None:
    commands.vco.failing(method, how)
    ran = commands.create("--name", "mine")
    assert ran[:2] == (1, "")
    assert ran.err.endswith('\nthe new token "mine" was revoked\n')
    assert ran.err.count("\n") == 2
    assert (f"{commands.host}{CLOSED}\n" in ran.err) is (how == "lost")
    assert commands.live == []
    assert not commands.path.exists()


@pytest.mark.parametrize(
    ("level", "method", "answer", "instead"),
    [
        ("operator", OPERATOR_READ, b"olga@", b"otto@"),
        (
            "msp",
            "enterpriseProxy/getApiTokens",
            b'"enterpriseProxyId":7',
            b'"enterpriseProxyId":9',
        ),
        (
            "msp",
            "enterpriseProxy/getApiTokens",
            b'"enterpriseProxyId":7',
            b'"enterpriseId":7',
        ),
        (
            "enterprise",
            "enterprise/getApiTokens",
            b'"enterpriseId":8',
            b'"enterpriseId":9',
        ),
        ("operator", OPERATOR_READ, b'"id":31', b'"id":"?"'),
    ],
    ids=["user", "MSP", "level", "enterprise", "unreadable"],
)
def test_a_new_token_of_another_owner_is_revoked(
    commands: Commands, level: LevelName, method: str, answer: bytes, instead: bytes
) -> None:
    commands.rewritten[method] = (answer, instead)
    ran = commands.create(level=level)
    assert ran[:2] == (1, "")
    assert ran.err.startswith("the new token cannot be used: ")
    assert commands.live == []
    assert not commands.path.exists()


@pytest.mark.usefixtures("interrupts")
@pytest.mark.parametrize(
    ("at", "told"),
    [
        ("login/operatorLogin", "stopped: no token was made\n"),
        (CREATE, 'stopped: the new token "mine" was revoked\n'),
        ("network/downloadApiToken", 'stopped: the new token "mine" was revoked\n'),
    ],
)
def test_ctrl_c_logs_out_and_leaves_no_token(
    commands: Commands, at: str, told: str
) -> None:
    commands.at[at] = interrupt
    ran = commands.create("--name", "mine")
    closing = STOPPING
    assert ran == (130, "", closing + told)
    assert commands.live == []
    assert commands.vco.methods[-1] == "logout"
    assert commands.vco.sessions == {}
    assert not commands.path.exists()


@pytest.mark.usefixtures("interrupts")
def test_ctrl_c_while_the_creation_is_lost_names_the_token(commands: Commands) -> None:
    commands.at[CREATE] = interrupt
    commands.vco.failing(CREATE, "lost")
    ran = commands.create("--name", "mine")
    assert ran.status == 130
    assert 'stopped: the new token "mine" may be in the VCO' in ran.err


@pytest.mark.usefixtures("interrupts")
def test_a_second_ctrl_c_during_the_clean_up_names_the_token(
    commands: Commands,
) -> None:
    commands.at["network/downloadApiToken"] = interrupt
    commands.at[REVOKE] = interrupt
    commands.vco.failing(REVOKE, "lost")
    ran = commands.create("--name", "mine")
    assert ran.status == 130
    assert 'stopped: the new token "mine" may be in the VCO' in ran.err
    assert commands.vco.sessions == {}


@pytest.mark.usefixtures("interrupts")
@pytest.mark.parametrize("revoked", [True, False])
def test_ctrl_c_while_the_old_token_is_revoked_tells_what_was_saved(
    commands: Commands, *, revoked: bool
) -> None:
    old = commands.save_old("operator")
    commands.at[REVOKE] = interrupt
    if not revoked:
        commands.vco.failing(REVOKE, "refused")
    ran = commands.create("--replace")
    assert ran.status == 130
    assert "stopped: saved a token for the operator" in ran.err
    told = old_revoked(old) if revoked else f"the old token (ID {old.id_}, "
    assert ran.err.splitlines()[-1].startswith(told)
    entry = commands.entry("operator")
    assert entry is not None
    assert entry.token.get_secret_value() == commands.new.value


@pytest.mark.usefixtures("interrupts")
@pytest.mark.parametrize("method", ["network/downloadApiToken", OPERATOR_READ])
def test_ctrl_c_does_not_wait_for_a_revoke_without_an_answer(
    commands: Commands, monkeypatch: pytest.MonkeyPatch, method: str
) -> None:
    monkeypatch.setattr(token_create, "_REVOKE_LIMIT", 0.1, raising=False)
    ended = threading.Event()

    def held() -> None:
        assert ended.wait(LIMIT)

    commands.at[method] = interrupt
    commands.at[REVOKE] = held
    started = time.monotonic()
    ran = commands.create("--name", "mine")
    took = time.monotonic() - started
    ended.set()
    assert took < LIMIT / 2
    assert ran[:2] == (130, "")
    assert ran.err == (
        f'{STOPPING}stopped: the new token "mine" may be in the VCO, and is not saved:'
        " revoke it in the VCO's web interface; the command could not:"
        " no answer in time\n"
    )
    assert commands.vco.sessions == {}


def test_ctrl_c_at_the_prompt_sends_nothing(commands: Commands) -> None:
    def stopped() -> None:
        raise KeyboardInterrupt

    commands.at_prompt = stopped
    assert commands.create() == (130, "", "stopped: nothing was sent\n")
    assert commands.vco.arrived == []


@pytest.mark.usefixtures("interrupts")
def test_ctrl_c_ends_the_wait_for_another_command(commands: Commands) -> None:
    main_thread = threading.main_thread().ident
    assert main_thread is not None
    timer = threading.Timer(0.2, signal.pthread_kill, args=(main_thread, signal.SIGINT))
    with ExitStack() as other:

        def held() -> None:
            other.enter_context(changing_tokens(commands.path))
            timer.start()

        commands.at_prompt = held
        told = f"{WAITING}stopped: nothing was sent\n"
        assert commands.create() == (130, "", told)
    timer.join(LIMIT)
    assert commands.vco.arrived == []


WAITING: Final = "another token command is changing the tokens file; waiting for it\n"


def test_the_wait_for_another_command_is_told(commands: Commands) -> None:
    with ExitStack() as other:

        def held() -> None:
            other.enter_context(changing_tokens(commands.path))
            threading.Timer(0.2, other.close).start()

        commands.at_prompt = held
        ran = commands.create()
    assert (ran.status, ran.err) == (0, WAITING)


def test_the_file_is_free_at_the_prompt_and_read_again_after_it(
    commands: Commands,
) -> None:
    def saved_meanwhile() -> None:
        _ = commands.save_old("operator")

    commands.at_prompt = saved_meanwhile
    ran = commands.create()
    assert ran.status == 3
    assert "is saved already" in ran.out
    assert commands.vco.arrived == []


def test_print_writes_the_token_alone_and_saves_nothing(commands: Commands) -> None:
    ran = commands.create("--print")
    commands.printed = commands.new.value
    assert ran.status == 0
    assert ran.out == f"{commands.new.value}\n"
    assert ran.err == (
        f"made a token for the operator {USER} on {commands.host}, valid until"
        " 2027-01-28; it is not saved\n"
    )
    assert not commands.path.parent.exists()


def test_print_uses_the_saved_certificate_and_keeps_the_saved_token(
    commands: Commands, certificates: Certificates
) -> None:
    old = commands.save_old("operator", certificate=certificates.self_signed.pem)
    before = commands.path.read_bytes()
    commands.path.parent.chmod(0o500)
    try:
        ran = commands.create("--print", trust="")
    finally:
        commands.path.parent.chmod(0o700)
    commands.printed = commands.new.value
    assert ran.status == 0
    assert commands.path.read_bytes() == before
    assert commands.live == [old, commands.new]


@pytest.mark.parametrize("failure", ["refused", "lost"])
def test_print_keeps_standard_output_empty_when_it_fails(
    commands: Commands, failure: Failure
) -> None:
    commands.vco.failing(CREATE, failure)
    ran = commands.create("--print")
    assert ran.status == (3 if failure == "refused" else 5)
    assert ran.out == ""
    assert ran.err


@needs_full
def test_print_that_cannot_write_revokes_the_token(
    commands: Commands, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Closing the stream fails if the token is still in its buffer.
    with (
        Path("/dev/full").open("w", encoding="utf-8") as full,
        monkeypatch.context() as m,
    ):
        m.setattr("sys.stdout", full)
        ran = commands.create("--print", "--name", "mine")
    assert ran.status == 1
    assert ran.err == (
        "the token cannot be written to standard output: No space left on device\n"
        'the new token "mine" was revoked\n'
    )
    assert commands.live == []


CLOSED_OUTPUT: Final = ">&-"
CLOSED_BOTH: Final = ">&- 2>&-"


@pytest.mark.parametrize("closed", [CLOSED_OUTPUT, CLOSED_BOTH])
def test_a_token_is_saved_with_standard_output_closed(
    commands: Commands, closed: str
) -> None:
    ran = commands.process(closed)
    told = "" if closed == CLOSED_BOTH else f"saved a token for {WHO['operator']}"
    assert (ran.status, ran.out) == (0, "")
    assert ran.err.startswith(told)
    assert ran.err.count("\n") == bool(told)
    assert commands.entry("operator") is not None


def test_print_is_refused_first_when_standard_output_is_closed(
    commands: Commands,
) -> None:
    ran = commands.process(CLOSED_OUTPUT, "--print")
    assert ran == (3, "", "refused: --print needs standard output, and it is closed\n")
    assert commands.vco.arrived == []


@needs_full
@pytest.mark.parametrize("status", [0, 3])
def test_closing_lines_that_cannot_be_written_go_to_standard_error(
    commands: Commands, status: int
) -> None:
    if status:
        _ = commands.save_old("operator")
    ran = commands.process(">/dev/full")
    assert (ran.status, ran.out) == (status, "")
    told = "saved a token for" if status == 0 else "refused: a token for"
    assert ran.err.startswith(told)
    assert ran.err.count("\n") == 1


def test_a_name_the_terminal_cannot_show_is_escaped(
    commands: Commands, monkeypatch: pytest.MonkeyPatch
) -> None:
    shown = io.BytesIO()
    monkeypatch.setattr("sys.stderr", io.TextIOWrapper(shown, encoding="ascii"))
    commands.vco.failing("network/downloadApiToken", "refused")
    assert commands.create("--name", "Zürich").status == 1
    assert b'the new token "Z\\xfcrich" was revoked' in shown.getvalue()


def test_a_password_from_a_closed_standard_input_is_refused(
    commands: Commands,
) -> None:
    ran = commands.process("<&-")
    assert ran == (3, "refused: standard input is closed\n", "")
    assert commands.vco.arrived == []


@pytest.mark.parametrize(
    "words",
    [["--password", PASSWORD, "create"], [f"--password={PASSWORD}", "create", "h"]],
)
def test_nothing_typed_before_the_command_is_repeated(
    commands: Commands, words: list[str]
) -> None:
    assert commands.run(*words, "--username", "u").status == 2


@pytest.mark.parametrize("words", [[], ["--print"]])
def test_a_tokens_file_with_a_mistake_is_refused_first(
    commands: Commands, words: list[str]
) -> None:
    _ = commands.save_old("operator")
    commands.path.write_text("vcos: [hidden-word]\n", encoding="utf-8")
    commands.secrets.append("hidden-word")
    ran = commands.create(*words)
    assert ran.status == 3
    assert (ran.err if words else ran.out).startswith(f"refused: {commands.path}: ")
    assert commands.prompts == []


@pytest.mark.parametrize(
    ("host", "name"),
    [
        ("https://vco.example.net/", "vco.example.net"),
        ("user@vco.example.net", "vco.example.net"),
        (f"https://user:{PASSWORD}@VCO.example.net:8443/x", "vco.example.net:8443"),
        ("vco.example.net/x", "vco.example.net"),
        ("vco.example.net?x", "vco.example.net"),
    ],
)
def test_a_url_is_refused_with_the_name_to_use(
    commands: Commands, host: str, name: str
) -> None:
    commands.host = host
    ran = commands.create()
    assert ran == (
        3,
        f"refused: HOST is the name of the VCO and nothing else; write it as {name}\n",
        "",
    )
    assert commands.prompts == []


@pytest.mark.parametrize(
    "host",
    [
        "",
        "vco example",
        f"vco:{PASSWORD}",
        "vco:0",
        "vco:99999",
        "a%20b",
        "/x",
        "v?\udcff",
    ],
)
def test_a_malformed_host_is_refused(commands: Commands, host: str) -> None:
    commands.host = host
    ran = commands.create()
    assert ran == (
        3,
        (
            "refused: HOST is not the name of a VCO; write it like vco.example.net, or"
            " vco.example.net:8443 when it has a port\n"
        ),
        "",
    )


def test_the_host_is_stored_in_lowercase(commands: Commands) -> None:
    _, _, port = commands.host.partition(":")
    commands.host = f"LocalHost:{port}"
    assert commands.create().status == 0
    assert [*commands.saved.vcos] == [f"localhost:{port}"]


def logins(commands: Commands) -> list[str]:
    return [one for one in commands.vco.methods if "login" in one or "logout" in one]


@pytest.mark.parametrize("level", ALL_LEVELS)
def test_add_saves_a_token_made_elsewhere(commands: Commands, level: LevelName) -> None:
    token = commands.vco.add_token(level, lifetime=timedelta(days=89, hours=13))
    told = f"saved a token for {WHO[level]} on {commands.host}, valid until 2027-03-29"
    assert commands.add(token.value) == (0, f"{told}\n", "")
    entry = commands.entry(level)
    assert entry is not None
    assert entry.token.get_secret_value() == token.value
    assert entry.model_dump(exclude={"token", "name"}) == {
        "token_id": token.id_,
        "user": LEVELS[level].username,
        "user_id": LEVELS[level].user_id,
        "expires": token.expires.isoformat(),
        "lifetime_days": 90,
    }
    if isinstance(entry, OwnedToken):
        assert entry.name == OWNER_NAMES[level]
    assert logins(commands) == []
    assert {one.credential for one in commands.vco.arrived} == {token.value}
    assert commands.tokens.certificate is not None
    assert stat.S_IMODE(commands.path.stat().st_mode) == 0o600


@pytest.mark.parametrize(
    ("lifetime", "days"), [(timedelta(hours=3), 1), (timedelta(days=400), 365)]
)
def test_the_days_of_an_added_token_are_from_1_to_365(
    commands: Commands, lifetime: timedelta, days: int
) -> None:
    token = commands.vco.add_token("operator", lifetime=lifetime)
    assert commands.add(token.value).status == 0
    entry = commands.entry("operator")
    assert entry is not None
    assert entry.lifetime_days == days


@pytest.mark.parametrize("why", [REFRESHED, REVOKED, EXPIRED], ids=lambda e: e.message)
def test_a_dead_token_is_not_added(commands: Commands, why: RpcError) -> None:
    _ = commands.save_old("msp")
    before = commands.path.read_bytes()
    token = commands.vco.add_token("operator")
    token.dead = why
    assert commands.add(token.value, "--replace") == (
        3,
        (
            "refused: the VCO does not accept this token: it has expired, was revoked,"
            " or was made on another VCO\n"
        ),
        "",
    )
    assert commands.path.read_bytes() == before


@pytest.mark.parametrize(
    "text",
    [
        "hidden-word",
        jwt_with({"other": "claim"}),
        jwt_with({"tokenUuid": str(UUID(int=101))})[:30],
        "hidden-wörd",
        f"Token {jwt_with({'tokenUuid': str(UUID(int=101))})}",
    ],
    ids=["a word", "no claim", "cut short", "not ASCII", "two words"],
)
def test_text_that_is_no_token_is_refused(commands: Commands, text: str) -> None:
    commands.secrets += text.split()[-1:]
    assert commands.add(text) == (
        3,
        (
            "refused: this is not a complete API token; copy it again from the VCO's"
            " web interface\n"
        ),
        "",
    )
    assert commands.vco.arrived == []
    assert not commands.path.exists()


def test_a_token_that_no_list_of_the_vco_has_is_not_added(commands: Commands) -> None:
    token = commands.vco.add_token("operator")
    uuid = token.uuid.encode()
    commands.rewritten["network/getApiTokens"] = (uuid, uuid.replace(b"0", b"1"))
    ran = commands.add(token.value)
    assert ran[::2] == (3, "")
    assert ran.out.startswith(
        "refused: the VCO does not tell whose token this is: No scope lists the API"
        " token's row. "
    )


@pytest.mark.parametrize("piped", [True, False], ids=["piped", "typed"])
def test_blanks_around_a_pasted_token_are_removed(
    commands: Commands, *, piped: bool
) -> None:
    token = commands.vco.add_token("operator")
    pasted = f" \t{token.value}\u00a0 "
    if piped:
        commands.pipe(f"{pasted}\r\n".encode())
    ran = commands.add(pasted, *(["--token-stdin"] if piped else []))
    assert ran.status == 0
    assert len(commands.prompts) == (0 if piped else 1)
    entry = commands.entry("operator")
    assert entry is not None
    assert entry.token.get_secret_value() == token.value


@pytest.mark.parametrize("piped", [True, False], ids=["piped", "typed"])
def test_blanks_alone_are_an_empty_token(commands: Commands, *, piped: bool) -> None:
    commands.pipe(b"  \n")
    ran = commands.add("  ", *(["--token-stdin"] if piped else []))
    assert ran == (3, "refused: the API token is empty\n", "")


def test_add_asks_without_showing_the_token(commands: Commands) -> None:
    token = commands.vco.add_token("operator")

    def cannot_hide() -> None:
        warnings.warn("cannot hide it", getpass.GetPassWarning, stacklevel=2)

    commands.at_prompt = cannot_hide
    assert commands.add(token.value) == (
        3,
        (
            "refused: this terminal would show the API token while it is typed; use"
            " another one, or --token-stdin\n"
        ),
        "",
    )
    assert commands.vco.arrived == []
    commands.at_prompt = lambda: None
    assert commands.add(token.value).status == 0
    assert commands.prompts == ["API token: "] * 2


def test_there_is_no_option_for_the_token(
    commands: Commands, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = commands.vco.add_token("operator").value
    for words in (["--token", token], [f"--token={token}"], [token]):
        assert commands.add("", *words).status == 2
    assert commands.prompts == []
    monkeypatch.setenv("VCO_TOKEN", token)
    assert commands.add("").status == 3


def test_add_keeps_an_enterprise_of_the_same_name_beside_the_other(
    commands: Commands,
) -> None:
    _ = commands.save_old("enterprise")
    other = commands.tokens.enterprises[LEVELS["enterprise"].owner_id]
    commands.keep(VcoTokens().with_owned("enterprises", 99, other))
    assert commands.add(commands.vco.add_token("enterprise").value).status == 0
    kept = commands.tokens.enterprises
    assert kept.keys() == {99, LEVELS["enterprise"].owner_id}
    assert {token.name for token in kept.values()} == {OWNER_NAMES["enterprise"]}


@pytest.mark.parametrize("level", ALL_LEVELS)
def test_a_second_added_token_needs_replace(
    commands: Commands, level: LevelName
) -> None:
    old = commands.save_old(level)
    before = commands.path.read_bytes()
    new = commands.vco.add_token(level)
    assert commands.add(new.value) == (
        3,
        (
            f"refused: a token for {WHO[level]} on {commands.host} is saved already; to"
            " revoke it and save a new one, run the command again with --replace\n"
        ),
        "",
    )
    assert commands.path.read_bytes() == before
    assert commands.live == [old, new]


@pytest.mark.parametrize("level", ALL_LEVELS)
def test_add_replace_revokes_the_old_one_after_the_new_one_is_saved(
    commands: Commands, level: LevelName
) -> None:
    old = commands.save_old(level)
    others = [commands.save_old(other) for other in ALL_LEVELS if other != level]
    new = commands.vco.add_token(level)
    revoke = f"{LEVELS[level].scope}/revokeApiToken"
    at_revoke: list[SavedToken | None] = []
    commands.at[revoke] = lambda: at_revoke.append(commands.entry(level))
    ran = commands.add(new.value, "--replace")
    assert ran.status == 0
    saved_line, revoked = ran.out.splitlines()
    assert saved_line.startswith(f"saved a token for {WHO[level]}")
    assert revoked == old_revoked(old)
    (saved,) = at_revoke
    assert saved is not None
    assert saved.token.get_secret_value() == new.value
    assert commands.vco.arrived[-1] == (revoke, new.value, {"id": old.id_})
    assert commands.vco.methods.count(revoke) == 1
    assert logins(commands) == []
    assert commands.live == [*others, new]
    for other in ALL_LEVELS:
        assert commands.entry(other) is not None


@pytest.mark.parametrize("words", [[], ["--replace"]])
@pytest.mark.parametrize("level", ALL_LEVELS)
def test_adding_the_saved_token_again_never_revokes_it(
    commands: Commands, certificates: Certificates, level: LevelName, words: list[str]
) -> None:
    old = commands.save_old(level, certificate=certificates.another.pem)
    old.renew()
    ran = commands.add(old.value, *words)
    assert ran.status == 0
    assert ran.out.startswith(f"saved a token for {WHO[level]}")
    assert ran.out.count("\n") == 1
    assert commands.live == [old]
    assert not [one for one in commands.vco.methods if "revoke" in one]
    entry = commands.entry(level)
    assert entry is not None
    assert entry.token.get_secret_value() == old.value
    kept = commands.tokens.certificate
    assert kept is not None
    assert kept.split() == certificates.self_signed.pem.split()


@pytest.mark.parametrize("again", [True, False], ids=["the saved one", "another"])
def test_an_added_token_that_cannot_be_saved_still_works(
    commands: Commands, monkeypatch: pytest.MonkeyPatch, *, again: bool
) -> None:
    old = commands.save_old("operator")
    before = commands.path.read_bytes()
    new = old if again else commands.vco.add_token("operator")
    commands.at[OPERATOR_READ] = lambda: monkeypatch.setattr(os, "fsync", cannot_save)
    ran = commands.add(new.value, "--replace")
    kept = (
        "the file keeps this token as it was saved before"
        if again
        else "the token is not saved; it still works"
    )
    told = f"{commands.path}: cannot be saved: No space left on device\n{kept}\n"
    assert ran == (1, "", told)
    assert not [one for one in commands.vco.methods if "revoke" in one]
    assert commands.path.read_bytes() == before


def test_an_added_token_that_may_not_last_is_kept_with_the_old_one(
    commands: Commands, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = commands.save_old("operator")
    new = commands.vco.add_token("operator")
    folders_cannot_be_synced(commands, monkeypatch)
    ran = commands.add(new.value, "--replace")
    assert ran.status == 5
    failure, saved, left = ran.out.splitlines()
    assert "may not survive a power loss" in failure
    assert saved.startswith("saved a token for the operator")
    assert left.startswith(f"the old token (ID {old.id_}, ")
    assert commands.live == [old, new]


@pytest.mark.parametrize(("instead", "why"), NOT_REVOKED)
def test_add_replace_that_cannot_revoke_names_the_old_token(
    commands: Commands, instead: bytes, why: str
) -> None:
    old = commands.save_old("operator")
    new = commands.vco.add_token("operator")
    commands.rewritten[REVOKE] = (b'"rows":1', instead)
    ran = commands.add(new.value, "--replace")
    assert ran.status == 5
    saved, left = ran.out.splitlines()
    assert saved.startswith("saved a token for the operator")
    assert left == (
        f"the old token (ID {old.id_}, made for {USER}, valid until 2027-01-28) may"
        " still work: revoke it in the VCO's web interface; the command could not:"
        f" {why}"
    )


@pytest.mark.parametrize("how", ["refused", "lost"])
@pytest.mark.parametrize(
    "method", ["enterpriseUser/getEnterpriseUser", "enterprise/getEnterprise"]
)
def test_a_token_whose_owner_is_not_told_is_not_added(
    commands: Commands, method: str, how: Failure
) -> None:
    token = commands.vco.add_token("enterprise")
    commands.vco.failing(method, how)
    ran = commands.add(token.value)
    if how == "refused":
        told = f"refused: {method} failed: {REFUSED_ON_PURPOSE}\n"
        assert ran == (3, told, "")
    else:
        told = f"{commands.host}{CLOSED}\nthe token is not saved\n"
        assert ran == (1, "", told)
    assert not commands.path.exists()


def test_add_to_a_host_that_cannot_be_reached_saves_nothing(
    commands: Commands, certificates: Certificates
) -> None:
    with tls_server(certificates.self_signed, commands.answer) as gone:
        pass
    commands.host = gone
    ran = commands.add("never asked for")
    assert ran[:2] == (1, "")
    assert ran.err.startswith(f"{gone}: ")
    assert ran.err.endswith("\nthe token is not saved\n")
    assert commands.prompts == []


def test_ctrl_c_at_the_prompt_of_add_saves_nothing(commands: Commands) -> None:
    def stopped() -> None:
        raise KeyboardInterrupt

    commands.at_prompt = stopped
    assert commands.add("") == (130, "", "stopped: nothing was saved\n")
    assert commands.vco.arrived == []


@pytest.mark.parametrize("replace", [True, False])
def test_add_reads_the_file_again_after_the_prompt(
    commands: Commands, *, replace: bool
) -> None:
    new = commands.vco.add_token("operator")
    meanwhile: list[Token] = []
    commands.at_prompt = lambda: meanwhile.append(commands.save_old("operator"))
    ran = commands.add(new.value, *(["--replace"] if replace else []))
    (old,) = meanwhile
    entry = commands.entry("operator")
    assert entry is not None
    if replace:
        assert ran.status == 0
        assert commands.live == [new]
        assert entry.token.get_secret_value() == new.value
    else:
        assert ran.status == 3
        assert "is saved already" in ran.out
        assert commands.live == [new, old]
        assert entry.token.get_secret_value() == old.value


def test_add_replaces_the_token_of_another_user_of_the_enterprise(
    commands: Commands,
) -> None:
    old = commands.save_old("enterprise")
    owner_id = LEVELS["enterprise"].owner_id
    kept = commands.tokens
    others = kept.enterprises[owner_id].model_copy(
        update={"user": "kim@example.invalid", "user_id": 99}
    )
    commands.keep(kept.with_owned("enterprises", owner_id, others))
    new = commands.vco.add_token("enterprise")
    refused = commands.add(new.value)
    assert refused.status == 3
    who = f"the enterprise {OWNER_NAMES['enterprise']} (kim@example.invalid)"
    assert refused.out.startswith(f"refused: a token for {who} on ")
    ran = commands.add(new.value, "--replace")
    assert ran.status == 0
    assert ran.out.splitlines()[1] == (
        f"the old token (ID {old.id_}, made for kim@example.invalid) was revoked"
    )
    assert commands.live == [new]


def test_add_keeps_the_token_of_an_msp_beside_an_enterprises(
    commands: Commands,
) -> None:
    old = commands.save_old("msp")
    new = commands.vco.add_token("enterprise")
    assert commands.add(new.value).status == 0
    assert commands.live == [old, new]
    assert commands.entry("msp") is not None
    assert commands.entry("enterprise") is not None


@pytest.mark.usefixtures("interrupts")
@pytest.mark.parametrize("again", [True, False], ids=["the saved one", "another"])
@pytest.mark.parametrize("replaced", [True, False])
def test_ctrl_c_in_the_save_of_add_tells_what_is_in_the_file(
    commands: Commands,
    certificates: Certificates,
    monkeypatch: pytest.MonkeyPatch,
    *,
    replaced: bool,
    again: bool,
) -> None:
    old = commands.save_old("operator", certificate=certificates.another.pem)
    new = old if again else commands.vco.add_token("operator")
    before = commands.path.read_bytes()
    stopped_in_the_save(monkeypatch, replaced=replaced)
    ran = commands.add(new.value, "--replace")
    assert ran[:2] == (130, "")
    if replaced:
        assert ran.err.startswith("stopped: saved a token for the operator")
        assert (f"the old token (ID {old.id_}, " in ran.err) is not again
    else:
        assert ran.err == "stopped: nothing was saved\n"
    assert (commands.path.read_bytes() == before) is not replaced
    assert not [one for one in commands.vco.methods if "revoke" in one]


def test_names_that_cannot_be_printed_are_escaped(commands: Commands) -> None:
    def as_json(name: str) -> bytes:
        return json.dumps(name)[1:-1].encode()

    odd, shown = "Zürich\x1b[2J\n株", "Zürich\\x1b[2J\\n株"
    level = LEVELS["enterprise"]
    name, user = OWNER_NAMES["enterprise"], level.username
    commands.rewritten["enterprise/getEnterprise"] = (name.encode(), as_json(odd))
    commands.rewritten[level.read_user] = (user.encode(), as_json("e\r@x"))
    commands.rewritten["enterprise/revokeApiToken"] = (b'"rows":1', b'"rows":0')
    who = f"the enterprise {shown} (e\\r@x)"
    first = commands.add(commands.vco.add_token("enterprise").value)
    assert first.out.startswith(f"saved a token for {who} on ")
    second = commands.add(commands.vco.add_token("enterprise").value)
    assert second.out.startswith(f"refused: a token for {who} on ")
    third = commands.add(commands.new.value, "--replace")
    saved, left = third.out.splitlines()
    assert saved.startswith(f"saved a token for {who} on ")
    assert ", made for e\\r@x, " in left
    (line,) = commands.run("list").out.splitlines()
    assert f"  enterprise {shown}  e\\r@x  valid until " in line
    commands.vco.failing("network/downloadApiToken", "refused")
    commands.typed = PASSWORD
    ran = commands.create("--name", "two\nlines")
    assert ran.err.endswith('\nthe new token "two\\nlines" was revoked\n')


@pytest.mark.usefixtures("interrupts")
@pytest.mark.parametrize(
    "at", ["network/getApiTokens", "enterpriseProxy/getEnterpriseProxy"]
)
def test_ctrl_c_during_add_saves_nothing(commands: Commands, at: str) -> None:
    token = commands.vco.add_token("msp")
    commands.at[at] = interrupt
    assert commands.add(token.value) == (130, "", "stopped: nothing was saved\n")
    assert not commands.path.exists()
    assert commands.live == [token]


@pytest.mark.usefixtures("interrupts")
@pytest.mark.parametrize("revoked", [True, False])
def test_ctrl_c_during_the_revoke_of_add_tells_what_was_saved(
    commands: Commands, *, revoked: bool
) -> None:
    old = commands.save_old("operator")
    new = commands.vco.add_token("operator")
    commands.at[REVOKE] = interrupt
    if not revoked:
        commands.vco.failing(REVOKE, "lost")
    ran = commands.add(new.value, "--replace")
    assert ran[:2] == (130, "")
    assert ran.err.startswith(
        "stopping: waiting for the answer to the revoke, which can take 5 seconds\n"
        "stopped: saved a token for the operator"
    )
    told = old_revoked(old) if revoked else f"the old token (ID {old.id_}, "
    assert ran.err.splitlines()[-1].startswith(told)
    entry = commands.entry("operator")
    assert entry is not None
    assert entry.token.get_secret_value() == new.value


LISTED: Final = "invented-listed-token"


def listed(user: str, *, expires: datetime) -> SavedToken:
    return SavedToken(
        token=SecretStr(LISTED),
        token_id=5,
        user=user,
        user_id=6,
        expires=expires,
        lifetime_days=30,
    )


def owned(user: str, name: str, *, expires: datetime) -> OwnedToken:
    return OwnedToken(**dict(listed(user, expires=expires)), name=name)


LATER: Final = datetime(2999, 1, 28, tzinfo=UTC)


def keep_for(commands: Commands, host: str, kept: VcoTokens) -> None:
    commands.secrets.append(LISTED)
    commands.host = host
    commands.keep(kept)


def test_list_shows_no_token_and_contacts_nobody(
    commands: Commands, certificates: Certificates
) -> None:
    real = commands.host
    pem = certificates.self_signed.pem
    commands.secrets.append(pem.splitlines()[1])
    keep_for(
        commands,
        "vco-b.invalid",
        VcoTokens(certificate=pem, operator=listed("o@b.invalid", expires=LATER)),
    )
    keep_for(
        commands,
        real,
        VcoTokens(
            certificate=pem,
            operator=listed("olga@example.invalid", expires=LATER),
            msps={
                2: owned("kim@a.invalid", "Northwind", expires=CREATED - DAY),
                3: owned("lee@a.invalid", "Contoso", expires=LATER),
            },
            enterprises={1: owned("eve@a.invalid", "Acme", expires=LATER)},
        ),
    )
    lock = commands.path.with_name("tokens.lock")
    lock.unlink()
    wide = max(len(real), len("vco-b.invalid"))
    expected = [
        (real, "operator", "olga@example.invalid", "valid until 2999-01-28"),
        (real, "MSP Contoso", "lee@a.invalid", "valid until 2999-01-28"),
        (real, "MSP Northwind", "kim@a.invalid", "expired 2026-12-28"),
        (real, "enterprise Acme", "eve@a.invalid", "valid until 2999-01-28"),
        ("vco-b.invalid", "operator", "o@b.invalid", "valid until 2999-01-28"),
    ]
    lines = [f"{h:{wide}}  {w:15}  {u:20}  {v}\n" for h, w, u, v in expected]
    assert commands.run("list") == (0, "".join(lines), "")
    assert commands.vco.arrived == []
    assert not lock.exists()


def test_list_tells_enterprises_of_one_name_apart(commands: Commands) -> None:
    acme = owned("eve@a.invalid", "Acme", expires=LATER)
    other = owned("eve@a.invalid", "Beta", expires=LATER)
    keep_for(commands, "b.invalid", VcoTokens(enterprises={3: acme}))
    keep_for(
        commands,
        "a.invalid",
        VcoTokens(msps={4: acme}, enterprises={12: acme, 5: other, 7: acme}),
    )
    lines = commands.run("list").out.splitlines()
    shown = [re.split("  +", line)[1] for line in lines]
    assert shown == [
        "MSP Acme",
        "enterprise Acme (ID 7)",
        "enterprise Acme (ID 12)",
        "enterprise Beta",
        "enterprise Acme",
    ]


@pytest.mark.parametrize("certificate", [True, False])
def test_list_with_nothing_saved(
    commands: Commands, certificates: Certificates, *, certificate: bool
) -> None:
    if certificate:
        commands.keep(VcoTokens(certificate=certificates.self_signed.pem))
    assert commands.run("list") == (0, "no tokens are saved\n", "")
    assert commands.path.exists() is certificate


def test_list_refuses_a_file_others_can_read(commands: Commands) -> None:
    _ = commands.save_old("operator")
    commands.path.chmod(0o644)
    ran = commands.run("list")
    assert ran[::2] == (3, "")
    assert ran.out == (
        f"refused: {commands.path}: others have rights on this file of API tokens;"
        f" run: chmod 600 {commands.path}\n"
    )
    commands.path.chmod(0o600)
    commands.path.write_text("vcos: [hidden-word]\n", encoding="utf-8")
    commands.secrets.append("hidden-word")
    assert commands.run("list").status == 3


UNWRITTEN: Final = "the list cannot be written to standard output: "


@needs_full
@pytest.mark.parametrize("saved", [True, False])
def test_a_list_that_cannot_be_written_ends_with_1(
    commands: Commands, *, saved: bool
) -> None:
    if saved:
        _ = commands.save_old("operator")
    full = commands.command(">/dev/full", "list")
    assert full == (1, "", f"{UNWRITTEN}No space left on device\n")
    closed = commands.command(CLOSED_OUTPUT, "list")
    assert closed == (1, "", f"{UNWRITTEN}it is closed\n")


def test_a_list_whose_reader_has_gone_ends_quietly(commands: Commands) -> None:
    _ = commands.save_old("operator")
    reader, writer = os.pipe()
    os.close(reader)
    try:
        assert commands.command("", "list", stdout=writer) == (0, "", "")
    finally:
        os.close(writer)
