import errno
import os
import signal
import threading
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final, Literal

import pytest
from api_tokens import jwt_with
from manage_testing import RpcError
from pydantic import SecretStr
from pyvelo.client.certificates import ShownCertificate, untrusted_certificate
from pyvelo.manage.tokens import certificate
from pyvelo.manage.tokens.commands import renew
from pyvelo.manage.tokens.saved import choice
from pyvelo.manage.tokens.saved.file import OwnedToken, VcoTokens
from pyvelo.manage.tokens.vco import calls, making
from pyvelo.manage.tokens.vco.making import CreationProgress
from tls_support import LIMIT, Certificates, tls_server
from token_command_helpers import (
    ALL_LEVELS,
    CHANGED,
    CLOSED,
    CLOSED_OUTPUT,
    CREATE,
    DEAD,
    FETCH,
    MISTAKE,
    MSP_ID,
    OPERATOR_READ,
    OTHER_ID,
    REVOKE,
    TOKEN_ROWS,
    USER,
    WHO,
    Commands,
    Ran,
    cannot_save,
    edit_by_hand,
    fail_second_operator_read,
    fingerprint,
    folders_cannot_be_synced,
    interrupt,
    kill,
    needs_full,
    not_saved,
    one_of_two_saved,
    save_other_msp,
    signers_of_revokes,
    stopped_in_the_save,
    when_the_lock_is_waited_for,
    write_by_hand,
)
from token_vco import (
    LEVELS,
    OWNER_NAMES,
    REFUSED_ON_PURPOSE,
    REVOKED,
    Failure,
    LevelName,
    Token,
)

type Step = Literal["ask", "create", "fetch", "try", "save", "revoke"]

COPIED: Final = "  python -m pyvelo.manage token"
DAY_MS: Final = 24 * 60 * 60 * 1000
STOPPING: Final = "stopping: waiting for the VCO, which can take 10 seconds\n"
SOON: Final = timedelta(days=6, hours=23)
LATER: Final = timedelta(days=7, hours=1)


def renewed(
    commands: Commands, level: LevelName = "operator", until: str = "2027-01-28"
) -> str:
    return (
        f"renewed the token for {WHO[level]} on {commands.host}, valid until {until}\n"
    )


def heading(
    commands: Commands, level: LevelName = "operator", host: str | None = None
) -> str:
    return f"the token for {WHO[level]} on {host or commands.host}:\n"


def make_anew(commands: Commands, level: LevelName = "operator") -> str:
    operator = " --operator" if level == "operator" else ""
    return (
        f"refused: the token for {WHO[level]} on {commands.host} does not work any"
        " more; make a new one with:\n"
        f"{COPIED} create {commands.host} --username {LEVELS[level].username}"
        f"{operator}"
        " --replace\n"
        "or save one made in the VCO's web interface with:\n"
        f"{COPIED} add {commands.host} --replace\n"
    )


def lifetime_advice(words: str) -> str:
    return f"if the lifetime is the reason, run: token renew {words} --days N\n"


def not_revoked(old: Token, why: str) -> str:
    return (
        f"the old token (ID {old.id_}, made for {LEVELS[old.level].username}, valid"
        f" until {old.expires.date()}) may still work: revoke it in the VCO's web"
        f" interface; the command could not: {why}\n"
    )


def assert_working_token_is_saved(commands: Commands, ran: Ran) -> None:
    entry = commands.entry("operator")
    assert entry is not None
    assert entry.token.get_secret_value() in {one.value for one in commands.live}
    in_file = commands.path.read_text(encoding="utf-8")
    told = ran.out + ran.err
    for other in commands.live:
        if other.value not in in_file:
            named = (f'the new token "{other.name}" may', f"(ID {other.id_}, made for")
            assert any(one in told for one in named)


def save_expiring(
    commands: Commands,
    level: LevelName,
    certificates: Certificates,
    left: timedelta = SOON,
) -> Token:
    token = commands.vco.add_token(level)
    token.expires = datetime.now(UTC).replace(microsecond=0) + left
    accepted = certificates.self_signed.pem
    return commands.save_old(level, token=token, certificate=accepted)


@pytest.mark.parametrize("level", ALL_LEVELS)
def test_renew_replaces_the_token_and_ends_the_old_one(
    commands: Commands, level: LevelName
) -> None:
    others = [commands.save_old(one) for one in ALL_LEVELS if one != level]
    old = commands.save_old(level)
    assert commands.renew(level) == (0, renewed(commands, level), "")
    new, scope = commands.new, LEVELS[level].scope
    entry = commands.entry(level)
    assert entry is not None
    assert entry.token.get_secret_value() == new.value
    assert entry.model_dump(exclude={"token", "name"}) == {
        "token_id": new.id_,
        "user": LEVELS[level].username,
        "user_id": LEVELS[level].user_id,
        "expires": new.expires.isoformat(),
        "lifetime_days": 30,
    }
    if isinstance(entry, OwnedToken):
        assert entry.name == OWNER_NAMES[level]
    assert commands.live == [*others, new]
    assert old.dead is not None
    signers = {
        one.method: one.credential
        for one in commands.vco.arrived
        if one.method.startswith(scope) and one.method.endswith("ApiToken")
    }
    assert signers == {
        f"{scope}/createApiToken": old.value,
        f"{scope}/downloadApiToken": old.value,
        f"{scope}/revokeApiToken": old.value,
    }
    assert signers_of_revokes(commands) == [(old.value, old.id_)]
    (create,) = [one for one in commands.vco.arrived if "createApi" in one.method]
    for_user = (
        {} if level == "operator" else {"enterpriseUserId": LEVELS[level].user_id}
    )
    named = {"name": new.name, "lifetimeMs": 30 * DAY_MS}
    assert create.params == named | for_user
    assert [one.credential for one in commands.vco.arrived].count(new.value) > 0
    assert not [one for one in commands.vco.methods if "log" in one]
    assert commands.prompts == []


def test_the_new_token_is_saved_before_the_old_one_is_revoked(
    commands: Commands,
) -> None:
    _ = commands.save_old("operator")
    there: list[bool] = []

    def look() -> None:
        entry = commands.entry("operator")
        assert entry is not None
        there.append(entry.token.get_secret_value() == commands.new.value)

    commands.at[REVOKE] = look
    assert commands.renew("operator").status == 0
    assert there == [True]


def test_the_user_of_the_new_token_is_the_one_the_vco_names(
    commands: Commands,
) -> None:
    _ = commands.save_old("msp")
    entry = commands.tokens.msps[MSP_ID]
    wrong = {"user_id": 999, "user": "someone@example.invalid", "name": "Old Name"}
    kept = commands.tokens.with_owned("msps", MSP_ID, entry.model_copy(update=wrong))
    commands.keep(kept)
    assert commands.renew("msp") == (0, renewed(commands, "msp"), "")
    now = commands.tokens.msps[MSP_ID]
    assert (now.user_id, now.user) == (LEVELS["msp"].user_id, LEVELS["msp"].username)
    assert now.name == OWNER_NAMES["msp"]


def test_days_changes_the_lifetime_and_is_kept(commands: Commands) -> None:
    _ = commands.save_old("operator")
    until = "2027-03-29"
    ran = commands.renew("operator", "--days", "90")
    assert ran == (0, renewed(commands, until=until), "")
    assert commands.renew("operator") == (0, renewed(commands, until=until), "")
    sent = [
        one.params["lifetimeMs"] for one in commands.vco.arrived if one.method == CREATE
    ]
    assert sent == [90 * DAY_MS] * 2
    entry = commands.entry("operator")
    assert entry is not None
    assert entry.lifetime_days == 90


STATUS: Final[dict[tuple[Step, Failure], int]] = {
    ("ask", "refused"): 3,
    ("ask", "lost"): 1,
    ("create", "refused"): 3,
    ("create", "lost"): 5,
    ("fetch", "refused"): 1,
    ("fetch", "lost"): 1,
    ("try", "refused"): 1,
    ("try", "lost"): 1,
    ("save", "refused"): 1,
    ("save", "lost"): 5,
    ("revoke", "refused"): 5,
    ("revoke", "lost"): 5,
}


def stop_at(
    commands: Commands, monkeypatch: pytest.MonkeyPatch, step: Step, how: Failure
) -> None:
    match step:
        case "ask":
            commands.vco.failing(OPERATOR_READ, how)
        case "create":
            commands.vco.failing(CREATE, how)
        case "fetch":
            commands.vco.failing(FETCH, how)
        case "try":
            fail_second_operator_read(commands, how)
        case "save" if how == "refused":
            commands.at[FETCH] = lambda: monkeypatch.setattr(os, "fsync", cannot_save)
        case "save":
            folders_cannot_be_synced(commands, monkeypatch, at=FETCH)
        case "revoke":
            commands.vco.failing(REVOKE, how)


@pytest.mark.parametrize(("step", "how"), STATUS)
def test_a_stopped_renewal_leaves_a_working_token_in_the_file(
    commands: Commands, monkeypatch: pytest.MonkeyPatch, step: Step, how: Failure
) -> None:
    old = commands.save_old("operator")
    stop_at(commands, monkeypatch, step, how)
    ran = commands.renew("operator")
    assert ran.status == STATUS[step, how]
    assert_working_token_is_saved(commands, ran)
    told, silent = (ran.err, ran.out) if ran.status == 1 else (ran.out, ran.err)
    assert silent == ""
    if ran.status == 1 and step != "ask":
        assert told.endswith(f'\nthe new token "{commands.new.name}" was revoked\n')
        assert commands.live == [old]
    if step == "revoke":
        why = (
            f"{REVOKE} failed: {REFUSED_ON_PURPOSE}"
            if how == "refused"
            else f"{commands.host}{CLOSED}"
        )
        assert told == renewed(commands) + not_revoked(old, why)


def test_a_new_token_that_cannot_be_revoked_again_is_named(
    commands: Commands,
) -> None:
    old = commands.save_old("operator")
    commands.vco.failing(FETCH, "refused")
    commands.vco.failing(REVOKE, "refused")
    ran = commands.renew("operator")
    assert ran[::2] == (5, "")
    assert ran.out.endswith(
        f'the new token "{commands.new.name}" may be in the VCO, and is not saved:'
        " revoke it in the VCO's web interface; the command could not:"
        f" {REVOKE} failed: {REFUSED_ON_PURPOSE}\n"
    )
    assert commands.live == [old, commands.new]
    assert_working_token_is_saved(commands, ran)


@pytest.mark.usefixtures("interrupts")
@pytest.mark.parametrize("step", ["ask", "create", "fetch", "try", "revoke"])
def test_ctrl_c_during_renew(commands: Commands, step: Step) -> None:
    old = commands.save_old("operator")

    def at_second_read() -> None:
        commands.at[OPERATOR_READ] = interrupt

    match step:
        case "ask":
            commands.at[TOKEN_ROWS] = interrupt
        case "create":
            commands.at[CREATE] = interrupt
        case "fetch":
            commands.at[FETCH] = interrupt
        case "try":
            commands.at[OPERATOR_READ] = at_second_read
        case _:
            commands.at[REVOKE] = interrupt
    ran = commands.renew("operator")
    assert_working_token_is_saved(commands, ran)
    if step == "ask":
        told = "the token was not renewed\n"
        assert [*commands.vco.tokens.values()] == [old]
    elif step == "revoke":
        told = renewed(commands)
        assert commands.live == [commands.new]
    else:
        told = f'the new token "{commands.new.name}" was revoked\n'
        assert commands.live == [old]
    assert ran == (130, "", f"{STOPPING}stopped: {told}")


@pytest.mark.usefixtures("interrupts")
@pytest.mark.parametrize("replaced", [True, False])
def test_ctrl_c_in_the_save_of_renew(
    commands: Commands, monkeypatch: pytest.MonkeyPatch, *, replaced: bool
) -> None:
    old = commands.save_old("operator")
    stopped_in_the_save(monkeypatch, replaced=replaced)
    ran = commands.renew("operator")
    assert ran[:2] == (130, "")
    assert_working_token_is_saved(commands, ran)
    assert commands.live == ([old, commands.new] if replaced else [old])


@pytest.mark.usefixtures("interrupts")
@pytest.mark.parametrize("replaced", [True, False])
def test_an_interrupted_save_of_renew_that_nobody_can_read_tells_how_to_look(
    commands: Commands, monkeypatch: pytest.MonkeyPatch, *, replaced: bool
) -> None:
    old = commands.save_old("operator")
    stopped_in_the_save(monkeypatch, replaced=replaced, readable=False)
    ran = commands.renew("operator")
    new = commands.new
    told = one_of_two_saved(commands, new, old, f'the new token "{new.name}"')
    assert ran[:2] == (130, "")
    assert ran.err.removeprefix(STOPPING) == f"stopped: {told}"
    assert commands.live == [old, new]
    commands.path.chmod(0o600)
    entry = commands.entry("operator")
    assert entry is not None
    assert entry.token_id == (new if replaced else old).id_


@pytest.mark.parametrize("printed", [True, False])
def test_a_new_token_is_named_when_the_old_one_dies_before_the_clean_up(
    commands: Commands, *, printed: bool
) -> None:
    old = commands.vco.add_token("operator")
    if not printed:
        _ = commands.save_old("operator", token=old)
    commands.at[FETCH] = lambda: kill(old)
    ran = commands.print_renewed(old.value) if printed else commands.renew("operator")
    told, silent = (ran.err, ran.out) if printed else (ran.out, ran.err)
    assert (ran.status, silent) == (5, "")
    assert told.endswith(
        f'\nthe new token "{commands.new.name}" may be in the VCO, and is not saved:'
        " revoke it in the VCO's web interface; the command could not:"
        f" {REVOKE} failed: {REVOKED.message}\n"
    )
    assert commands.live == [commands.new]


def test_two_prints_at_once_with_one_token_name_the_one_that_is_lost(
    commands: Commands,
) -> None:
    old = commands.vco.add_token("operator")
    others: list[Ran] = []

    def by_another() -> None:
        trusting = ("--trust-certificate", commands.trusted)
        others.append(commands.command("", "renew", "--print", *trusting))

    commands.at[FETCH] = by_another
    ran = commands.print_renewed(old.value)
    lost, printed = commands.live
    commands.printed = printed.value
    assert [(one.status, one.out) for one in others] == [(0, f"{printed.value}\n")]
    assert ran[:2] == (5, "")
    assert f'the new token "{lost.name}" may be in the VCO' in ran.err


@pytest.mark.parametrize("printed", [True, False])
def test_a_refused_creation_tells_how_to_change_the_lifetime(
    commands: Commands, *, printed: bool
) -> None:
    old = commands.save_old("msp")
    _ = save_other_msp(commands, "Other")
    failing = "enterpriseProxy/createApiToken"
    commands.vco.failing(failing, "refused")
    if printed:
        fresh = commands.vco.add_token("msp")
        ran = commands.print_renewed(fresh.value)
        words, told = "--print", ran.err
    else:
        ran = commands.renew("msp", str(MSP_ID))
        words, told = f"{commands.host} msp {MSP_ID}", ran.out
    assert ran.status == 3
    refused = f"refused: {failing} failed: {REFUSED_ON_PURPOSE}\n"
    assert told == refused + lifetime_advice(words)
    assert old in commands.live


def test_a_token_that_dies_before_the_creation_gets_no_advice_on_its_lifetime(
    commands: Commands,
) -> None:
    old = commands.save_old("operator")
    commands.at[CREATE] = lambda: kill(old)
    ran = commands.renew("operator")
    assert ran == (3, make_anew(commands), "")


def test_the_time_that_ctrl_c_can_take_is_told_as_it_is() -> None:
    patience = calls._PATIENCE  # pyright: ignore[reportPrivateUsage]  # nothing public tells it
    limit = making._REVOKE_LIMIT  # pyright: ignore[reportPrivateUsage]  # nothing public tells it
    assert f"can take {patience + limit:.0f} seconds" in STOPPING


@pytest.mark.parametrize("stop", [signal.SIGTERM, signal.SIGHUP])
def test_a_signal_that_ends_renew_leaves_the_old_token(
    commands: Commands, stop: signal.Signals
) -> None:
    old = commands.save_old("operator")
    commands.at[FETCH] = lambda: os.kill(commands.child, stop)
    trusting = ("--trust-certificate", commands.trusted)
    ran = commands.command("", "renew", commands.host, "operator", *trusting)
    told = f'the new token "{commands.new.name}" was revoked\n'
    assert ran == (128 + stop, "", f"{STOPPING}stopped: {told}")
    assert commands.live == [old]
    assert_working_token_is_saved(commands, ran)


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
            "enterprise",
            "enterprise/getApiTokens",
            b'"enterpriseId":8',
            b'"enterpriseProxyId":8',
        ),
    ],
    ids=["user", "MSP", "level"],
)
def test_a_new_token_of_another_user_is_not_saved(
    commands: Commands, level: LevelName, method: str, answer: bytes, instead: bytes
) -> None:
    old = commands.save_old(level)
    before = commands.path.read_bytes()

    def changed() -> None:
        commands.rewritten[method] = (answer, instead)

    commands.at[f"{LEVELS[level].scope}/downloadApiToken"] = changed
    ran = commands.renew(level)
    assert ran[:2] == (1, "")
    assert ran.err.startswith("the new token cannot be used: ")
    if level != "enterprise":
        assert ran.err == (
            "the new token cannot be used: the VCO names another owner than the user"
            f' of the old token\nthe new token "{commands.new.name}" was revoked\n'
        )
    assert commands.live == [old]
    assert commands.path.read_bytes() == before


@DEAD
@pytest.mark.parametrize("level", ALL_LEVELS)
def test_a_dead_token_is_refused_with_the_command_to_make_a_new_one(
    commands: Commands, level: LevelName, why: RpcError
) -> None:
    old = commands.save_old(level)
    old.dead = why
    before = commands.path.read_bytes()
    assert commands.renew(level) == (3, make_anew(commands, level), "")
    assert [*commands.vco.tokens.values()] == [old]
    assert commands.path.read_bytes() == before


def test_the_user_in_the_command_to_copy_is_quoted(commands: Commands) -> None:
    commands.save_old("operator").dead = REVOKED
    entry = commands.entry("operator")
    assert entry is not None
    odd = entry.model_copy(update={"user": "o'neill $x\x1b"})
    commands.keep(commands.tokens.with_operator(odd))
    ran = commands.renew("operator")
    assert (
        f"\n{COPIED} create {commands.host} --username 'o'\"'\"'neill $x\\x1b'"
        " --operator --replace\n"
    ) in ran.out


@pytest.mark.parametrize("value", ["hidden-wörd", "hidden-word"])
def test_a_saved_text_that_is_no_token_is_not_renewed(
    commands: Commands, value: str
) -> None:
    _ = commands.save_old("operator")
    entry = commands.entry("operator")
    assert entry is not None
    commands.secrets.append(value)
    changed = entry.model_copy(update={"token": SecretStr(value)})
    commands.keep(commands.tokens.with_operator(changed))
    ran = commands.renew("operator")
    assert ran[::2] == (3, "")
    assert ran.out.startswith("refused: what is saved as the token for ")
    assert f"{COPIED} create {commands.host} --username {USER} --operator" in ran.out
    assert commands.vco.arrived == []


def test_a_token_whose_owner_is_not_told_is_not_renewed(commands: Commands) -> None:
    old = commands.save_old("operator")
    commands.vco.failing(TOKEN_ROWS, "refused")
    ran = commands.renew("operator")
    assert ran[::2] == (3, "")
    assert ran.out.startswith("refused: the VCO does not tell whose token this is: ")
    assert [*commands.vco.tokens.values()] == [old]


@pytest.mark.parametrize("other", ["level", "ID"])
def test_a_token_of_another_owner_than_its_entry_is_refused(
    commands: Commands, other: str
) -> None:
    if other == "level":
        old = commands.save_old("msp", token=commands.vco.add_token("enterprise"))
        level = LEVELS["enterprise"]
        named = f"the enterprise {OWNER_NAMES['enterprise']} (ID {level.owner_id})"
    else:
        old = commands.save_old("msp")
        level = LEVELS["msp"]
        own = "enterpriseProxy/getEnterpriseProxy"
        commands.rewritten[own] = (b'"id":7', b'"id":9')
        named = f"the MSP {OWNER_NAMES['msp']} (ID 9)"
    before = commands.path.read_bytes()
    assert commands.renew("msp") == (
        3,
        (
            f"refused: the token saved for the MSP {OWNER_NAMES['msp']} (ID {MSP_ID})"
            f" ({LEVELS['msp'].username}) on {commands.host} is one for {named}"
            f" ({level.username}); save it under its present owner with:\n"
            f"{COPIED} add {commands.host}\n"
        ),
        "",
    )
    assert [*commands.vco.tokens.values()] == [old]
    assert commands.path.read_bytes() == before


def test_the_id_of_an_msp_is_told_when_two_have_its_name(commands: Commands) -> None:
    _ = commands.save_old("msp")
    other = save_other_msp(commands, OWNER_NAMES["msp"])
    refused = commands.renew("msp")
    assert refused.status == 3
    assert f"(ID {OTHER_ID})" in refused.out
    ran = commands.renew("msp", str(MSP_ID))
    assert ran.status == 0
    assert f"for the MSP {OWNER_NAMES['msp']} (ID {MSP_ID}) (" in ran.out
    assert commands.live == [other, commands.new]


def test_two_renewals_at_once_leave_one_live_token_which_is_in_the_file(
    commands: Commands, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ = commands.save_old("operator")
    in_work, waiting = threading.Event(), threading.Event()
    first: list[Ran] = []

    def held() -> None:
        in_work.set()
        assert waiting.wait(LIMIT)

    def run_first() -> None:
        trusting = ("--trust-certificate", commands.trusted)
        ran = commands.command("", "renew", commands.host, "operator", *trusting)
        first.append(ran)

    commands.at[CREATE] = held
    monkeypatch.setattr(choice, "tell_waiting", waiting.set)
    other = threading.Thread(target=run_first)
    other.start()
    try:
        assert in_work.wait(LIMIT)
        second = commands.renew("operator")
    finally:
        waiting.set()
        other.join(3 * LIMIT)
    assert [second, *first] == [(0, renewed(commands), "")] * 2
    assert len(commands.vco.tokens) == 3
    assert commands.live == [commands.new]
    assert_working_token_is_saved(commands, second)


def test_expiring_renews_those_within_seven_days(
    commands: Commands, certificates: Certificates
) -> None:
    olds = [
        save_expiring(commands, "operator", certificates, SOON),
        save_expiring(commands, "msp", certificates, LATER),
        save_expiring(commands, "enterprise", certificates, SOON),
    ]
    told = renewed(commands) + renewed(commands, "enterprise")
    assert commands.run("renew", "--expiring") == (0, told, "")
    assert [old.dead is None for old in olds] == [False, True, False]
    for level in ALL_LEVELS:
        entry = commands.entry(level)
        assert entry is not None
        assert entry.token.get_secret_value() in {one.value for one in commands.live}


@pytest.mark.parametrize("has_file", [True, False])
def test_expiring_with_nothing_to_do_says_so(
    commands: Commands, certificates: Certificates, *, has_file: bool
) -> None:
    if has_file:
        _ = save_expiring(commands, "operator", certificates, LATER)
    told = (
        "no token expires within 7 days\n"
        if has_file
        else f"no tokens are saved in {commands.path}\n"
    )
    assert commands.run("renew", "--expiring") == (0, told, "")
    assert commands.vco.arrived == []


def _with_failing_first(
    commands: Commands, certificates: Certificates, why: str, servers: ExitStack
) -> tuple[str, str]:
    """A token on a host of its own that fails, and how the text about it begins."""
    main = commands.host
    changed = why == "certificate"
    shown = certificates.another if changed else certificates.self_signed
    host = servers.enter_context(tls_server(shown, commands.answer))
    commands.host = host
    token = save_expiring(commands, "operator", certificates)
    told = heading(commands)
    if why == "dead":
        token.dead = REVOKED
        told += make_anew(commands)
    elif why == "unreachable":
        servers.close()
        told += f"{host}: "
    else:
        told += (
            f"refused: the certificate of {host} has changed since it was accepted\n"
            f"its SHA-256 fingerprint is {fingerprint(shown)}\n"
            "compare it with the one the VCO's administrator gives you, then run"
            f" token renew {host} operator with\n"
            f"  --trust-certificate {fingerprint(shown)}\n"
        )
    commands.host = main
    return host, told


@pytest.mark.parametrize("why", ["dead", "unreachable", "certificate"])
def test_one_failure_does_not_stop_the_others(
    commands: Commands, certificates: Certificates, why: str
) -> None:
    with ExitStack() as servers:
        _, told = _with_failing_first(commands, certificates, why, servers)
        before = commands.saved.vcos
        olds = [save_expiring(commands, one, certificates) for one in ALL_LEVELS]
        ran = commands.run("renew", "--expiring")
    assert ran[:2] == (5, "".join(renewed(commands, one) for one in ALL_LEVELS))
    assert ran.err.startswith(told)
    assert ran.err.count("\n") == told.count("\n") + (why == "unreachable")
    assert all(old.dead is not None for old in olds)
    assert before.items() <= commands.saved.vcos.items()


@pytest.mark.parametrize("why", ["dead", "unreachable", "certificate"])
def test_expiring_where_all_fail(
    commands: Commands, certificates: Certificates, why: str
) -> None:
    with ExitStack() as servers:
        _, first = _with_failing_first(commands, certificates, why, servers)
        save_expiring(commands, "msp", certificates).dead = REVOKED
        ran = commands.run("renew", "--expiring")
    assert ran[:2] == (1, "")
    assert first in ran.err
    assert heading(commands, "msp") + make_anew(commands, "msp") in ran.err


def test_expiring_that_leaves_a_token_to_revoke_ends_with_5(
    commands: Commands, certificates: Certificates
) -> None:
    old = save_expiring(commands, "operator", certificates)
    commands.vco.failing(REVOKE, "refused")
    left = not_revoked(old, f"{REVOKE} failed: {REFUSED_ON_PURPOSE}")
    told = heading(commands) + renewed(commands) + left
    assert commands.run("renew", "--expiring") == (5, "", told)


def test_each_renewal_is_told_before_the_next_one_begins(
    commands: Commands,
    certificates: Certificates,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for level in ("operator", "msp"):
        _ = save_expiring(commands, level, certificates)
    seen: list[str] = []
    commands.at["enterpriseProxy/createApiToken"] = lambda: seen.append(
        capsys.readouterr().out
    )
    assert commands.run("renew", "--expiring").status == 0
    assert seen == [renewed(commands)]


@pytest.mark.parametrize("removed", [True, False])
def test_expiring_leaves_a_token_renewed_meanwhile_alone(
    commands: Commands,
    certificates: Certificates,
    monkeypatch: pytest.MonkeyPatch,
    *,
    removed: bool,
) -> None:
    old = save_expiring(commands, "operator", certificates)

    def by_another() -> None:
        if removed:
            commands.keep(commands.tokens.with_operator(None))
        else:
            _ = save_expiring(commands, "operator", certificates)

    with when_the_lock_is_waited_for(commands, monkeypatch, renew, by_another):
        ran = commands.run("renew", "--expiring")
    assert ran == (
        0,
        (
            f"the token for {WHO['operator']} on {commands.host} was changed by another"
            " command meanwhile; it is left alone\n"
        ),
        "",
    )
    assert commands.vco.arrived == []
    assert commands.live == ([old] if removed else [old, commands.new])


def test_the_lock_is_free_while_expiring_asks_a_host_for_its_certificate(
    commands: Commands, certificates: Certificates, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ = save_expiring(commands, "operator", certificates)

    async def asked(host: str) -> ShownCertificate | None:
        commands.keep(commands.tokens)
        return await untrusted_certificate(host)

    monkeypatch.setattr(certificate, "untrusted_certificate", asked)
    assert commands.run("renew", "--expiring") == (0, renewed(commands), "")


def test_expiring_asks_a_host_for_its_certificate_once(
    commands: Commands, certificates: Certificates, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ = save_expiring(commands, "operator", certificates)
    _ = save_expiring(commands, "msp", certificates)
    hosts: list[str] = []

    async def asked(host: str) -> ShownCertificate | None:
        hosts.append(host)
        return await untrusted_certificate(host)

    monkeypatch.setattr(certificate, "untrusted_certificate", asked)
    assert commands.run("renew", "--expiring").status == 0
    assert hosts == [commands.host]
    assert len(commands.live) == 2


def test_expiring_asks_an_unreachable_host_once(
    commands: Commands, certificates: Certificates, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ = save_expiring(commands, "operator", certificates)
    _ = save_expiring(commands, "msp", certificates)
    hosts: list[str] = []

    async def asked(host: str) -> ShownCertificate | None:
        hosts.append(host)
        raise OSError(f"{host}: gone")

    monkeypatch.setattr(certificate, "untrusted_certificate", asked)
    ran = commands.run("renew", "--expiring")
    assert (ran.status, ran.out) == (1, "")
    assert ran.err.count(f"{commands.host}: gone\n") == 2
    assert hosts == [commands.host]


@pytest.mark.parametrize("level", ALL_LEVELS)
def test_a_renewal_asks_once_whose_the_old_token_is(
    commands: Commands, level: LevelName
) -> None:
    old = commands.save_old(level)
    assert commands.renew(level).status == 0
    asked = [
        one.credential
        for one in commands.vco.arrived
        if one.method == LEVELS[level].read_user
    ]
    assert asked == [old.value, commands.new.value]
    assert signers_of_revokes(commands) == [(old.value, old.id_)]


def test_expiring_names_the_msp_in_the_command_to_copy(
    commands: Commands, certificates: Certificates
) -> None:
    accepted = certificates.another.pem
    _ = save_expiring(commands, "msp", certificates)
    _ = save_other_msp(commands, OWNER_NAMES["msp"])
    commands.keep(commands.tokens.model_copy(update={"certificate": accepted}))
    ran = commands.run("renew", "--expiring")
    assert ran.status == 1
    assert f"then run token renew {commands.host} msp {MSP_ID} with\n" in ran.err
    assert f"MSP {OWNER_NAMES['msp']} (ID {MSP_ID}) (" in ran.err


@pytest.mark.usefixtures("interrupts")
@pytest.mark.parametrize("at", [CREATE, REVOKE])
def test_ctrl_c_during_expiring_ends_the_whole_command(
    commands: Commands, certificates: Certificates, at: str
) -> None:
    _ = save_expiring(commands, "operator", certificates)
    second = save_expiring(commands, "msp", certificates)
    commands.at[at] = interrupt
    ran = commands.run("renew", "--expiring")
    told = (
        f'the new token "{commands.new.name}" was revoked\n'
        if at == CREATE
        else renewed(commands)
    )
    assert ran == (130, "", f"{STOPPING}stopped: {heading(commands)}{told}")
    assert_working_token_is_saved(commands, ran)
    assert second.dead is None
    assert not [one for one in commands.vco.methods if one.startswith("enterpriseP")]


def test_sigterm_during_expiring_keeps_what_was_renewed_before(
    commands: Commands, certificates: Certificates
) -> None:
    _ = save_expiring(commands, "operator", certificates)
    second = save_expiring(commands, "msp", certificates)
    stop = signal.SIGTERM
    commands.at["enterpriseProxy/downloadApiToken"] = lambda: os.kill(
        commands.child, stop
    )
    ran = commands.command("", "renew", "--expiring")
    revoked = f'the new token "{commands.new.name}" was revoked\n'
    told = f"{STOPPING}stopped: {heading(commands, 'msp')}{revoked}"
    assert ran == (143, renewed(commands), told)
    assert second in commands.live
    assert len(commands.live) == 2


def test_a_tokens_file_with_a_mistake_ends_expiring(commands: Commands) -> None:
    _ = commands.save_old("operator")
    commands.path.write_text("vcos: [hidden-word]\n", encoding="utf-8")
    commands.secrets.append("hidden-word")
    ran = commands.run("renew", "--expiring")
    assert ran.status == 3
    assert ran.out.startswith(f"refused: {commands.path}: ")


@pytest.mark.parametrize("level", ALL_LEVELS)
def test_print_renews_the_token_of_the_environment(
    commands: Commands, level: LevelName
) -> None:
    old = commands.vco.add_token(level, lifetime=timedelta(days=90))
    ran = commands.print_renewed(old.value)
    new = commands.printed = commands.new.value
    told = renewed(commands, level, "2027-03-29").replace(
        "\n", not_saved(commands.new.name)
    )
    assert ran == (0, f"{new}\n", told)
    assert signers_of_revokes(commands) == [(old.value, old.id_)]
    assert commands.live == [commands.new]
    assert not commands.path.parent.exists()


def test_print_takes_days_and_writes_before_it_revokes(
    commands: Commands, capsys: pytest.CaptureFixture[str]
) -> None:
    old = commands.vco.add_token("operator")
    written: list[str] = []
    commands.at[REVOKE] = lambda: written.append(capsys.readouterr().out)
    ran = commands.print_renewed(old.value, "--days", "10")
    assert (ran.status, ran.out) == (0, "")
    assert written == [f"{commands.new.value}\n"]
    (create,) = [one for one in commands.vco.arrived if one.method == CREATE]
    assert create.params["lifetimeMs"] == 10 * DAY_MS


@needs_full
def test_print_that_cannot_write_keeps_the_old_token(
    commands: Commands, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = commands.vco.add_token("operator")
    with (
        Path("/dev/full").open("w", encoding="utf-8") as full,
        monkeypatch.context() as m,
    ):
        m.setattr("sys.stdout", full)
        ran = commands.print_renewed(old.value)
    assert ran == (
        1,
        "",
        (
            "the token cannot be written to standard output:"
            f" {os.strerror(errno.ENOSPC)}\n"
            f'the new token "{commands.new.name}" was revoked\n'
        ),
    )
    assert commands.live == [old]


def test_print_of_renew_is_refused_first_when_standard_output_is_closed(
    commands: Commands, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = commands.vco.add_token("operator")
    monkeypatch.setenv("VCO_HOST", commands.host)
    monkeypatch.setenv("VCO_TOKEN", old.value)
    ran = commands.command(CLOSED_OUTPUT, "renew", "--print")
    assert ran == (3, "", "refused: --print needs standard output, and it is closed\n")
    assert commands.vco.arrived == []


@pytest.mark.parametrize("refreshed", [True, False])
@pytest.mark.parametrize("level", ALL_LEVELS)
def test_print_refuses_a_token_that_is_saved(
    commands: Commands, level: LevelName, *, refreshed: bool
) -> None:
    old = commands.save_old(level)
    if refreshed:
        old.renew()
    assert commands.print_renewed(old.value) == (
        3,
        "",
        (
            "refused: this token is in the tokens file too, which would keep one that"
            " does not work; renew it there with:\n"
            f"{COPIED} renew {commands.host} {level}\n"
        ),
    )
    assert [*commands.vco.tokens.values()] == [old]


def test_print_leaves_another_saved_token_alone(commands: Commands) -> None:
    saved = commands.save_old("operator")
    before = commands.path.read_bytes()
    old = commands.vco.add_token("operator")
    assert commands.print_renewed(old.value).status == 0
    commands.printed = commands.new.value
    assert commands.live == [saved, commands.new]
    assert commands.path.read_bytes() == before


def test_print_names_the_command_for_a_dead_token(commands: Commands) -> None:
    old = commands.vco.add_token("operator")
    old.dead = REVOKED
    assert commands.print_renewed(old.value) == (
        3,
        "",
        (
            "refused: the VCO does not accept the token in VCO_TOKEN: it has expired,"
            " was revoked, or was made on another VCO; make a new one with:\n"
            f"{COPIED} create {commands.host} --username USER --print\n"
            "and with --operator if the user is an operator's\n"
        ),
    )


@pytest.mark.parametrize(
    "value", ["hidden-word", "hidden-wörd", jwt_with({"other": "claim"})]
)
def test_print_refuses_a_text_that_is_no_token(commands: Commands, value: str) -> None:
    told = "refused: VCO_TOKEN is not a complete API token\n"
    assert commands.print_renewed(value) == (3, "", told)
    assert commands.vco.arrived == []


@pytest.mark.parametrize("spelled", ["{}/", " {}", "user:hidden-word@{}", "https://{}"])
def test_print_reads_the_host_as_the_client_does(
    commands: Commands, spelled: str
) -> None:
    commands.secrets.append("hidden-word")
    old = commands.vco.add_token("operator")
    ran = commands.print_renewed(old.value, host=spelled.format(commands.host))
    if spelled in {" {}", "https://{}"}:
        assert ran[:2] == (3, "")
        assert ran.err.startswith("refused: VCO_HOST is ")
        assert commands.live == [old]
    else:
        commands.printed = commands.new.value
        assert ran.status == 0
        assert commands.live == [commands.new]


def test_print_accepts_a_token_with_its_scheme(commands: Commands) -> None:
    old = commands.vco.add_token("operator")
    ran = commands.print_renewed(f"Token {old.value}")
    commands.printed = commands.new.value
    assert ran.status == 0
    assert commands.live == [commands.new]


def test_print_without_the_variables_is_refused(
    commands: Commands, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("VCO_HOST", "VCO_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    ran = commands.run("renew", "--print")
    assert ran[:2] == (3, "")
    assert ran.err.startswith("refused: VCO_HOST and VCO_TOKEN are not set or empty")


@pytest.mark.usefixtures("interrupts")
@pytest.mark.parametrize("at", [FETCH, REVOKE])
def test_ctrl_c_during_print(commands: Commands, at: str) -> None:
    old = commands.vco.add_token("operator")
    commands.at[at] = interrupt
    ran = commands.print_renewed(old.value)
    new = commands.new
    assert ran.status == 130
    if at == FETCH:
        told = f'the new token "{new.name}" was revoked\n'
        assert (ran.out, commands.live) == ("", [old])
    else:
        commands.printed = new.value
        told = renewed(commands).replace("\n", not_saved(commands.new.name))
        assert (ran.out, commands.live) == (f"{new.value}\n", [new])
    assert ran.err == f"{STOPPING}stopped: {told}"


def test_print_uses_the_saved_certificate_and_does_not_save_one(
    commands: Commands, certificates: Certificates, monkeypatch: pytest.MonkeyPatch
) -> None:
    commands.keep(VcoTokens(certificate=certificates.self_signed.pem))
    before = commands.path.read_bytes()
    old = commands.vco.add_token("operator")
    monkeypatch.setattr(commands, "trusted", "")
    assert commands.print_renewed(old.value).status == 0
    commands.printed = commands.new.value
    assert commands.path.read_bytes() == before


@pytest.mark.parametrize("words", [[], ["--days", "30"]])
def test_renew_without_a_host_needs_print_or_expiring(
    commands: Commands, monkeypatch: pytest.MonkeyPatch, words: list[str]
) -> None:
    monkeypatch.setenv("VCO_TOKEN", "hidden-word")
    commands.secrets.append("hidden-word")
    ran = commands.run("renew", *words)
    assert ran[:2] == (2, "")
    assert ran.err.endswith(
        "error: say which token to renew: a saved one with HOST and its level, those"
        " that expire soon with --expiring, or the one in VCO_HOST and VCO_TOKEN with"
        " --print\n"
    )


ONLY_SAVED: Final = "--expiring renews saved tokens as they are: give nothing beside it"
NO_HOST: Final = "--print renews the token in VCO_HOST and VCO_TOKEN: leave out HOST"


@pytest.mark.parametrize(
    ("words", "told"),
    [
        (["vco.example.net", "--expiring"], ONLY_SAVED),
        (["vco.example.net", "operator", "--expiring"], ONLY_SAVED),
        (["--expiring", "--days", "3"], ONLY_SAVED),
        (["--expiring", "--trust-certificate", "AB"], ONLY_SAVED),
        (["--expiring", "--print"], "not allowed with argument"),
        (["vco.example.net", "--print"], NO_HOST),
        (["vco.example.net"], "the level is missing: operator, msp or enterprise"),
        (["vco.example.net", "hidden-word"], "{operator,msp,enterprise}"),
        (["vco.example.net", "msp", "--days", "0"], "takes a whole number from 1"),
    ],
)
def test_what_does_not_fit_together_is_an_argument_error(
    commands: Commands, words: list[str], told: str
) -> None:
    commands.secrets.append("hidden-word")
    ran = commands.run("renew", *words)
    assert ran[:2] == (2, "")
    assert told in ran.err


def test_an_entry_added_by_hand_during_renew_is_kept(commands: Commands) -> None:
    _ = commands.save_old("operator")
    _ = edit_by_hand(commands, FETCH, lambda: commands.save_old("msp"))
    assert commands.renew("operator").status == 0
    assert commands.entry("msp") is not None
    entry = commands.entry("operator")
    assert entry is not None
    assert entry.token.get_secret_value() == commands.new.value


def test_renew_does_not_overwrite_an_entry_changed_by_hand(commands: Commands) -> None:
    old = commands.save_old("operator")
    changed = edit_by_hand(commands, FETCH, lambda: commands.save_old("operator"))
    by_hand = commands.new
    ran = commands.renew("operator")
    assert ran == (
        1,
        "",
        CHANGED + f'the new token "{commands.new.name}" was revoked\n',
    )
    assert commands.path.read_text(encoding="utf-8") == changed
    assert commands.live == [old, by_hand]


def test_a_mistake_made_by_hand_during_renew_ends_it_like_a_failed_save(
    commands: Commands,
) -> None:
    old = commands.save_old("operator")
    commands.at[FETCH] = lambda: write_by_hand(commands, MISTAKE)
    ran = commands.renew("operator")
    assert ran[:2] == (1, "")
    assert ran.err.startswith(f"{commands.path}: ")
    assert ran.err.endswith("\n" + f'the new token "{commands.new.name}" was revoked\n')
    assert commands.path.read_text(encoding="utf-8") == MISTAKE
    assert commands.live == [old]


def test_renew_refuses_another_token_than_the_one_it_made(commands: Commands) -> None:
    old = commands.save_old("operator")

    def another() -> None:
        values = commands.new.value.encode(), old.value.encode()
        commands.rewritten[FETCH] = values

    commands.at[FETCH] = another
    ran = commands.renew("operator")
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


def ended_by_another(name: str) -> str:
    return (
        "the old token stopped working during the renewal: if another command renewed"
        f' it too, the VCO has a second new token beside "{name}"; look for it in the'
        " VCO's web interface\n"
    )


def test_a_second_print_that_runs_after_the_first_one_wrote_is_told(
    commands: Commands,
) -> None:
    old = commands.vco.add_token("operator")
    others: list[Ran] = []

    def by_another() -> None:
        trusting = ("--trust-certificate", commands.trusted)
        others.append(commands.command("", "renew", "--print", *trusting))

    commands.at[REVOKE] = by_another
    ran = commands.print_renewed(old.value)
    first, second = commands.live
    commands.printed = first.value
    assert [(one.status, one.out) for one in others] == [(0, f"{second.value}\n")]
    commands.shown.remove(f"{second.value}\n")
    assert ran[:2] == (5, f"{first.value}\n")
    assert ran.err == (
        renewed(commands).replace("\n", not_saved(first.name))
        + ended_by_another(first.name)
    )


@DEAD
def test_a_saved_token_that_somebody_else_ended_during_its_renewal_is_told(
    commands: Commands, why: RpcError
) -> None:
    old = commands.save_old("operator")

    def by_another() -> None:
        old.dead = why

    commands.at[REVOKE] = by_another
    ran = commands.renew("operator")
    told = renewed(commands) + ended_by_another(commands.new.name)
    assert ran == (5, told, "")
    assert_working_token_is_saved(commands, ran)


@pytest.mark.parametrize("expiring", [True, False])
@pytest.mark.parametrize("revoked", [True, False])
def test_an_unforeseen_error_names_the_new_token_before_its_traceback(
    commands: Commands,
    certificates: Certificates,
    monkeypatch: pytest.MonkeyPatch,
    *,
    expiring: bool,
    revoked: bool,
) -> None:
    old = save_expiring(commands, "operator", certificates)

    def unforeseen(_source: str, _target: Path) -> None:
        raise RuntimeError("unforeseen")

    commands.at[FETCH] = lambda: monkeypatch.setattr(os, "replace", unforeseen)
    if not revoked:
        commands.vco.failing(REVOKE, "refused")
    words = ["--expiring"] if expiring else [commands.host, "operator"]
    shown = commands.run_into(RuntimeError, "renew", *words)
    named = f'the new token "{commands.new.name}"'
    told = (
        f"{named} was revoked\n"
        if revoked
        else f"{named} may be in the VCO, and is not saved: revoke it in the VCO's web"
        f" interface; the command could not: {REVOKE} failed: {REFUSED_ON_PURPOSE}\n"
    )
    assert shown == ("", (heading(commands) if expiring else "") + told)
    assert commands.live == ([old] if revoked else [old, commands.new])


@pytest.mark.usefixtures("interrupts")
def test_ctrl_c_between_two_renewals_has_none_in_work(
    commands: Commands, certificates: Certificates, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ = save_expiring(commands, "operator", certificates)
    second = save_expiring(commands, "msp", certificates)

    def progress(*, nothing: str, renews: bool) -> CreationProgress:
        if commands.vco.arrived:
            interrupt()
        return CreationProgress(nothing=nothing, renews=renews)

    monkeypatch.setattr(renew, "CreationProgress", progress)
    assert commands.run("renew", "--expiring") == (
        130,
        renewed(commands),
        "stopped: no other token was renewed\n",
    )
    assert commands.live == [second, commands.new]
