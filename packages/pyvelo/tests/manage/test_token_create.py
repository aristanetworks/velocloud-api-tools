import asyncio
import io
import os
import re
import signal
import stat
import threading
import time
from collections.abc import Callable
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final
from uuid import UUID

import pytest
from api_tokens import jwt_with
from manage_testing import RpcError
from pyvelo.manage.tokens.saved.file import OwnedToken, VcoTokens, changing_tokens
from pyvelo.manage.tokens.vco import making
from tls_support import (
    LIMIT,
    CertificateFiles,
    Certificates,
    connect_proxy,
    made_certificate,
    tls_server,
)
from token_command_helpers import (
    ALL_LEVELS,
    CHANGED,
    CLOSED,
    CLOSED_OUTPUT,
    CREATE,
    DEAD,
    FETCH,
    MISTAKE,
    NO_LONGER_THERE,
    NOT_REVOKED,
    OPERATOR_READ,
    REVOKE,
    USER,
    WHO,
    WHOSE_ID,
    WRONG_ID,
    Commands,
    Ran,
    cannot_hide,
    cannot_save,
    edit_by_hand,
    fail_second_operator_read,
    fingerprint,
    folders_cannot_be_synced,
    interrupt,
    may_be_saved,
    needs_full,
    not_saved,
    old_revoked,
    old_was_dead,
    one_of_two_saved,
    signers_of_revokes,
    stopped_at_the_prompt,
    stopped_in_the_save,
    write_by_hand,
)
from token_vco import (
    LEVELS,
    NAME_TAKEN,
    OWNER_NAMES,
    PASSWORD,
    REFUSED_ON_PURPOSE,
    WRONG_LOGIN,
    Failure,
    LevelName,
    TokenVco,
    as_json,
)

DAY_MS: Final = 24 * 60 * 60 * 1000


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
    commands.vco.arrived.clear()
    commands.at_prompt = cannot_hide
    ran = commands.create("--replace")
    assert ran.status == 3
    assert ran.out == (
        "refused: this terminal would show the password while it is typed; use another"
        " one, or --password-stdin\n"
    )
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
    assert signers_of_revokes(commands) == [(old.value, old.id_)]
    assert commands.vco.sessions == {}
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


@pytest.mark.parametrize(("instead", "why"), NOT_REVOKED)
def test_replace_that_cannot_revoke_names_the_old_token(
    commands: Commands, instead: bytes, why: str
) -> None:
    old = commands.save_old("operator")
    commands.rewritten[REVOKE] = (b'{"rows":1}', instead)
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


@pytest.mark.parametrize(("instead", "why"), NOT_REVOKED)
def test_a_new_token_whose_revoke_is_not_confirmed_is_not_told_as_revoked(
    commands: Commands, instead: bytes, why: str
) -> None:
    commands.vco.failing(FETCH, "refused")
    commands.rewritten[REVOKE] = (b'{"rows":1}', instead)
    ran = commands.create("--name", "mine")
    assert ran.status == 5
    assert ran.out.splitlines()[-1] == (
        'the new token "mine" may be in the VCO, and is not saved: revoke it in the'
        f" VCO's web interface; the command could not: {why}"
    )
    assert "was revoked" not in ran.out + ran.err


@DEAD
@pytest.mark.parametrize("level", ALL_LEVELS)
def test_replace_of_a_dead_token_has_nothing_left_to_do(
    commands: Commands, level: LevelName, why: RpcError
) -> None:
    old = commands.save_old(level)
    old.dead = why
    ran = commands.create("--replace", level=level)
    assert ran[::2] == (0, "")
    saved, was_dead = ran.out.splitlines()
    assert saved.startswith("saved a token for ")
    assert was_dead == old_was_dead(old)


@WRONG_ID
@pytest.mark.parametrize("level", ALL_LEVELS)
def test_create_replace_revokes_the_old_token_whatever_id_is_saved(
    commands: Commands, level: LevelName, *, of_other: bool
) -> None:
    old, others = commands.save_old_with_wrong_id(level, of_other=of_other)
    ran = commands.create("--replace", level=level)
    assert ran[::2] == (0, "")
    assert ran.out.endswith(" was revoked\n")
    assert signers_of_revokes(commands) == [(old.value, old.id_)]
    assert commands.live == [*others, commands.new]


@NO_LONGER_THERE
def test_create_replace_does_not_call_a_token_dead_that_the_vco_accepted(
    commands: Commands, why: RpcError
) -> None:
    old = commands.save_old("operator")
    commands.vco.failing(REVOKE, why)
    ran = commands.create("--replace", level="operator")
    assert ran.status == 5
    assert f"the old token (ID {old.id_}, made for {USER}, valid" in ran.out
    assert "may still work" in ran.out


@pytest.mark.parametrize("how", ["refused", "lost", "HTTP error"])
def test_create_replace_names_an_old_token_that_the_vco_tells_nothing_about(
    commands: Commands, how: Failure
) -> None:
    old = commands.save_old("operator")
    fail_second_operator_read(commands, how)
    ran = commands.create("--replace", level="operator")
    assert ran.status == 5
    assert f"the old token (ID {old.id_}, " in ran.out
    assert signers_of_revokes(commands) == []
    assert commands.live == [old, commands.new]


@WHOSE_ID
@pytest.mark.parametrize("level", ALL_LEVELS)
def test_replace_leaves_the_token_that_has_the_old_ones_id_now(
    commands: Commands, level: LevelName, *, of_new: bool
) -> None:
    old = commands.save_old(level, token=TokenVco().add_token(level))
    others = [] if of_new else [commands.vco.add_token(level)]
    ran = commands.create("--replace", level=level)
    assert (commands.new if of_new else others[0]).id_ == old.id_
    assert ran[::2] == (0, "")
    assert ran.out.splitlines()[1:] == [old_was_dead(old)]
    assert commands.live == [*others, commands.new]
    entry = commands.entry(level)
    assert entry is not None
    assert entry.token.get_secret_value() == commands.new.value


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


@NO_LONGER_THERE
def test_a_new_token_that_is_gone_already_leaves_nothing_to_do(
    commands: Commands, why: RpcError
) -> None:
    commands.vco.failing(FETCH, "refused")
    commands.vco.failing(REVOKE, why)
    ran = commands.create("--name", "mine")
    assert ran.status == 1
    assert ran.err.endswith('\nthe new token "mine" was revoked\n')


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
@pytest.mark.parametrize("method", [FETCH, OPERATOR_READ])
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
        (FETCH, 'stopped: the new token "mine" was revoked\n'),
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
    commands.at[FETCH] = interrupt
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
@pytest.mark.parametrize("method", [FETCH, OPERATOR_READ])
def test_ctrl_c_does_not_wait_for_a_revoke_without_an_answer(
    commands: Commands, monkeypatch: pytest.MonkeyPatch, method: str
) -> None:
    monkeypatch.setattr(making, "_REVOKE_LIMIT", 0.1)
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


@pytest.mark.parametrize("stop", [signal.SIGTERM, signal.SIGHUP])
@pytest.mark.parametrize("before", ["", "trap '' INT;"], ids=["", "Ctrl-C ignored"])
def test_a_signal_that_ends_the_command_leaves_no_token(
    commands: Commands, stop: signal.Signals, before: str
) -> None:
    def send() -> None:
        os.kill(commands.child, stop)

    commands.at[FETCH] = send
    # A closed terminal can send its signal twice.
    commands.at[REVOKE] = send
    ran = commands.process("", "--name", "mine", before=before)
    told = f'{STOPPING}stopped: the new token "mine" was revoked\n'
    assert ran == (128 + stop, "", told)
    assert commands.live == []
    assert commands.vco.sessions == {}


def test_a_signal_that_was_ignored_stays_ignored(commands: Commands) -> None:
    commands.at[FETCH] = lambda: os.kill(commands.child, signal.SIGHUP)
    ran = commands.process("", before="trap '' HUP;")
    assert ran[::2] == (0, "")
    assert commands.live == [commands.new]


@pytest.mark.parametrize("stop", [signal.SIGTERM, signal.SIGHUP])
@pytest.mark.parametrize("ignored", [True, False])
def test_the_former_signal_handlers_are_put_back(
    commands: Commands, stop: signal.Signals, *, ignored: bool
) -> None:
    during: list[object] = []
    commands.at_prompt = lambda: during.append(signal.getsignal(stop))
    former = signal.SIG_IGN if ignored else signal.SIG_DFL
    own = signal.signal(stop, former)
    try:
        assert commands.create().status == 0
        assert signal.getsignal(stop) is former
    finally:
        signal.signal(stop, own)
    assert (during == [former]) is ignored


ODD: Final = "odd\x1b[2J\nrefused: ä"
ODD_SHOWN: Final = "odd\\x1b[2J\\nrefused: ä"


@pytest.mark.parametrize(
    ("method", "old", "shown"),
    [
        ("login/operatorLogin", WRONG_LOGIN, f"refused: {ODD_SHOWN}. The user of"),
        (
            CREATE,
            NAME_TAKEN.message,
            f"refused: {CREATE} failed: {ODD_SHOWN}\n  - Cannot create",
        ),
        (
            CREATE,
            "Cannot create API token",
            f"{NAME_TAKEN.message}\n  - {ODD_SHOWN} due to",
        ),
    ],
    ids=["login", "refusal", "details"],
)
def test_what_the_vco_says_is_escaped(
    commands: Commands, method: str, old: str, shown: str
) -> None:
    _ = commands.vco.add_token("operator", name="mine")
    if method != CREATE:
        commands.typed = "another-password"
    commands.rewritten[method] = (old.encode(), as_json(ODD).encode())
    ran = commands.create("--name", "mine")
    assert ran.status == 3
    assert shown in ran.out


def test_what_the_vco_says_of_a_login_of_no_level_is_escaped(
    commands: Commands,
) -> None:
    method = "enterprise/getEnterprise"
    commands.vco.failing(method, "refused")
    commands.rewritten[method] = (REFUSED_ON_PURPOSE.encode(), as_json(ODD).encode())
    ran = commands.create(level="enterprise")
    assert ran.status == 3
    assert ran.out.endswith(f"; {method} failed: {ODD_SHOWN}\n")


@pytest.mark.usefixtures("interrupts")
@pytest.mark.parametrize("replaced", [True, False])
@pytest.mark.parametrize("has_old", [True, False])
def test_a_new_token_that_may_be_saved_is_not_revoked(
    commands: Commands,
    monkeypatch: pytest.MonkeyPatch,
    *,
    replaced: bool,
    has_old: bool,
) -> None:
    olds = [commands.save_old("operator")] if has_old else []
    if not has_old:
        commands.keep(VcoTokens(certificate="invented"))
    stopped_in_the_save(monkeypatch, replaced=replaced, readable=False)
    ran = commands.create("--replace", "--name", "mine")
    assert ran[:2] == (130, "")
    named = 'the new token "mine"'
    told = (
        one_of_two_saved(commands, commands.new, olds[0], named)
        if olds
        else may_be_saved(commands, named)
    )
    assert ran.err.removeprefix(STOPPING) == f"stopped: {told}"
    assert commands.live == [*olds, commands.new]


def test_ctrl_c_at_the_prompt_sends_nothing(commands: Commands) -> None:
    commands.at_prompt = stopped_at_the_prompt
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
        " 2027-01-28" + not_saved(commands.new.name)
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
    commands.vco.failing(FETCH, "refused")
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
        (f"https://{'a' * 63}.example.net/", f"{'a' * 63}.example.net"),
        (f"https://{'a.' * 126}a./", f"{'a.' * 126}a."),
        ("https://[2001:db8::1]:8443/", "[2001:db8::1]:8443"),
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
        jwt_with({"tokenUuid": str(UUID(int=1))}),
        f"https://{jwt_with({'tokenUuid': str(UUID(int=1))})}/",
        f"{'a' * 64}.example.net",
        f"{'a.' * 126}ab",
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


def test_an_entry_added_by_hand_during_create_is_kept(commands: Commands) -> None:
    _ = commands.save_old("operator")
    _ = edit_by_hand(commands, FETCH, lambda: commands.save_old("msp"))
    assert commands.create("--replace").status == 0
    assert commands.entry("msp") is not None
    entry = commands.entry("operator")
    assert entry is not None
    assert entry.token.get_secret_value() == commands.new.value


def test_create_does_not_overwrite_an_entry_changed_by_hand(commands: Commands) -> None:
    old = commands.save_old("operator")
    changed = edit_by_hand(commands, FETCH, lambda: commands.save_old("operator"))
    by_hand = commands.new
    ran = commands.create("--replace")
    assert ran == (
        1,
        "",
        CHANGED + f'the new token "{commands.new.name}" was revoked\n',
    )
    assert commands.path.read_text(encoding="utf-8") == changed
    assert commands.live == [old, by_hand]


def test_a_mistake_made_by_hand_during_create_ends_it_like_a_failed_save(
    commands: Commands,
) -> None:
    old = commands.save_old("operator")
    commands.at[FETCH] = lambda: write_by_hand(commands, MISTAKE)
    ran = commands.create("--replace")
    assert ran[:2] == (1, "")
    assert ran.err.startswith(f"{commands.path}: ")
    assert ran.err.endswith("\n" + f'the new token "{commands.new.name}" was revoked\n')
    assert commands.path.read_text(encoding="utf-8") == MISTAKE
    assert commands.live == [old]


def test_create_refuses_another_token_than_the_one_it_made(commands: Commands) -> None:
    old = commands.save_old("operator")

    def another() -> None:
        values = commands.new.value.encode(), old.value.encode()
        commands.rewritten[FETCH] = values

    commands.at[FETCH] = another
    ran = commands.create("--replace")
    assert ran == (
        1,
        "",
        (
            "the new token cannot be used: the VCO handed out another one\n"
            f'the new token "{commands.new.name}" was revoked\n'
        ),
    )
    assert commands.live == [old]
    assert commands.entry("operator") is not None
