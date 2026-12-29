import getpass
import os
import signal
import stat
import warnings
from datetime import timedelta
from typing import Final
from uuid import UUID

import pytest
from api_tokens import jwt_with
from manage_testing import RpcError
from pydantic import SecretStr
from pyvelo.manage.tokens.saved.file import OwnedToken, SavedToken, VcoTokens
from tls_support import (
    Certificates,
    tls_server,
)
from token_command_helpers import (
    ALL_LEVELS,
    CHANGED,
    CLOSED,
    DEAD,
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
    cannot_save,
    edit_by_hand,
    fail_second_operator_read,
    folders_cannot_be_synced,
    interrupt,
    may_be_saved,
    old_revoked,
    old_was_dead,
    one_of_two_saved,
    signers_of_revokes,
    stopped_in_the_save,
    write_by_hand,
)
from token_vco import (
    EXPIRED,
    LEVELS,
    NOT_ALLOWED,
    OWNER_NAMES,
    PASSWORD,
    REFRESHED,
    REFUSED_ON_PURPOSE,
    REVOKED,
    Failure,
    LevelName,
    Token,
    TokenVco,
    as_json,
)

FILE_LEFT: Final = "this command did not change the file; the token still works\n"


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
    assert signers_of_revokes(commands) == [(old.value, old.id_)]
    assert logins(commands) == []
    assert commands.live == [*others, new]
    for other in ALL_LEVELS:
        assert commands.entry(other) is not None


@DEAD
def test_add_replace_of_a_dead_token_has_nothing_left_to_do(
    commands: Commands, why: RpcError
) -> None:
    old = commands.save_old("operator")
    old.dead = why
    ran = commands.add(commands.vco.add_token("operator").value, "--replace")
    assert ran[::2] == (0, "")
    saved, was_dead = ran.out.splitlines()
    assert saved.startswith("saved a token for ")
    assert was_dead == old_was_dead(old)


@WRONG_ID
@pytest.mark.parametrize("level", ALL_LEVELS)
def test_add_replace_revokes_the_old_token_whatever_id_is_saved(
    commands: Commands, level: LevelName, *, of_other: bool
) -> None:
    old, others = commands.save_old_with_wrong_id(level, of_other=of_other)
    ran = commands.add(commands.vco.add_token(level).value, "--replace")
    assert ran[::2] == (0, "")
    assert ran.out.endswith(" was revoked\n")
    assert signers_of_revokes(commands) == [(old.value, old.id_)]
    assert commands.live == [*others, commands.new]


@NO_LONGER_THERE
def test_add_replace_does_not_call_a_token_dead_that_the_vco_accepted(
    commands: Commands, why: RpcError
) -> None:
    old = commands.save_old("operator")
    commands.vco.failing(REVOKE, why)
    ran = commands.add(commands.vco.add_token("operator").value, "--replace")
    assert ran.status == 5
    assert f"the old token (ID {old.id_}, made for {USER}, valid" in ran.out
    assert "may still work" in ran.out


@pytest.mark.parametrize("how", ["refused", "lost", "HTTP error"])
def test_add_replace_names_an_old_token_that_the_vco_tells_nothing_about(
    commands: Commands, how: Failure
) -> None:
    old = commands.save_old("operator")
    fail_second_operator_read(commands, how)
    ran = commands.add(commands.vco.add_token("operator").value, "--replace")
    assert ran.status == 5
    assert f"the old token (ID {old.id_}, " in ran.out
    assert signers_of_revokes(commands) == []
    assert commands.live == [old, commands.new]


@WHOSE_ID
@pytest.mark.parametrize("level", ALL_LEVELS)
def test_add_replace_leaves_the_token_that_has_the_old_ones_id_now(
    commands: Commands, level: LevelName, *, of_new: bool
) -> None:
    old = commands.save_old(level, token=TokenVco().add_token(level))
    others = [] if of_new else [commands.vco.add_token(level)]
    new = commands.vco.add_token(level)
    assert (new if of_new else others[0]).id_ == old.id_
    refused = commands.add(new.value)
    assert refused.status == 3
    assert "is saved already" in refused.out
    ran = commands.add(new.value, "--replace")
    assert ran[::2] == (0, "")
    assert ran.out.splitlines()[1:] == [old_was_dead(old)]
    assert commands.live == [*others, new]
    entry = commands.entry(level)
    assert entry is not None
    assert entry.token.get_secret_value() == new.value


@pytest.mark.parametrize(
    ("value", "why"),
    [
        ("hidden-wörd", "The API token has a character that cannot be sent"),
        ("hidden-word", "The API token has no tokenUuid claim that is a UUID."),
    ],
)
def test_add_replaces_a_saved_text_that_is_no_token(
    commands: Commands, value: str, why: str
) -> None:
    old = commands.save_old("operator")
    commands.secrets.append(value)
    entry = commands.entry("operator")
    assert entry is not None
    changed = entry.model_copy(update={"token": SecretStr(value)})
    commands.keep(VcoTokens(operator=changed))
    new = commands.vco.add_token("operator")
    ran = commands.add(new.value, "--replace")
    left = ran.out.splitlines()[1]
    assert ran.status == 5
    assert (
        "may still work: revoke it in the VCO's web interface; the command could not:"
        f" {why}"
    ) in left
    assert commands.live == [old, new]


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
    kept = FILE_LEFT if again else "the token is not saved; it still works\n"
    told = f"{commands.path}: cannot be saved: No space left on device\n{kept}"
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
    odd, shown = "Zürich\x1b[2J\n株", "Zürich\\x1b[2J\\n株"
    level = LEVELS["enterprise"]
    name, user = OWNER_NAMES["enterprise"], level.username
    commands.rewritten["enterprise/getEnterprise"] = (
        name.encode(),
        as_json(odd).encode(),
    )
    commands.rewritten[level.read_user] = (user.encode(), as_json("e\r@x").encode())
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


def test_what_the_vco_says_of_an_added_token_is_escaped(commands: Commands) -> None:
    odd, shown = as_json("odd\x1b[2J\nä").encode(), "odd\\x1b[2J\\nä"
    old = commands.save_old("operator")
    commands.rewritten[REVOKE] = (b'"rows":1', b'"rows":1,"error":"%s"' % odd)
    ran = commands.add(commands.vco.add_token("operator").value, "--replace")
    assert ran.status == 5
    assert ran.out.splitlines()[1].startswith(f"the old token (ID {old.id_}, ")
    assert ran.out.endswith(f"; the command could not: {shown}\n")
    token = commands.vco.add_token("enterprise")
    uuid = token.uuid.encode()
    commands.rewritten["enterprise/getApiTokens"] = (uuid, uuid.replace(b"0", b"1"))
    commands.rewritten["network/getApiTokens"] = (NOT_ALLOWED.message.encode(), odd)
    unknown = commands.add(token.value)
    assert unknown.status == 3
    assert f"network: {shown}; " in unknown.out


@pytest.mark.usefixtures("interrupts")
@pytest.mark.parametrize("replaced", [True, False])
@pytest.mark.parametrize("has_old", [True, False])
def test_an_added_token_that_may_be_saved_is_told(
    commands: Commands,
    monkeypatch: pytest.MonkeyPatch,
    *,
    replaced: bool,
    has_old: bool,
) -> None:
    olds = [commands.save_old("operator")] if has_old else []
    if not has_old:
        commands.keep(VcoTokens(certificate="invented"))
    new = commands.vco.add_token("operator")
    stopped_in_the_save(monkeypatch, replaced=replaced, readable=False)
    ran = commands.add(new.value, "--replace")
    assert ran[:2] == (130, "")
    named = "the new token"
    told = (
        one_of_two_saved(commands, new, olds[0], named)
        if olds
        else may_be_saved(commands, named)
    )
    assert ran.err == f"stopped: {told}"
    assert commands.live == [*olds, new]


def test_a_signal_that_ends_add_saves_nothing(commands: Commands) -> None:
    commands.piped = commands.vco.add_token("operator").value.encode()
    commands.at["network/getApiTokens"] = lambda: os.kill(
        commands.child, signal.SIGTERM
    )
    trusting = ("--trust-certificate", commands.trusted)
    ran = commands.command("", "add", commands.host, "--token-stdin", *trusting)
    assert ran == (143, "", "stopped: nothing was saved\n")
    assert not commands.path.exists()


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


def test_an_entry_added_by_hand_during_add_is_kept(commands: Commands) -> None:
    _ = commands.save_old("operator")
    new = commands.vco.add_token("operator")
    _ = edit_by_hand(commands, OPERATOR_READ, lambda: commands.save_old("msp"))
    assert commands.add(new.value, "--replace").status == 0
    assert commands.entry("msp") is not None
    entry = commands.entry("operator")
    assert entry is not None
    assert entry.token.get_secret_value() == new.value


def test_add_does_not_overwrite_an_entry_changed_by_hand(commands: Commands) -> None:
    old = commands.save_old("operator")
    new = commands.vco.add_token("operator")
    changed = edit_by_hand(
        commands, OPERATOR_READ, lambda: commands.save_old("operator")
    )
    by_hand = commands.new
    ran = commands.add(new.value, "--replace")
    assert ran == (1, "", CHANGED + "the token is not saved; it still works\n")
    assert commands.path.read_text(encoding="utf-8") == changed
    assert commands.live == [old, new, by_hand]


def test_a_mistake_made_by_hand_during_add_ends_it_like_a_failed_save(
    commands: Commands,
) -> None:
    old = commands.save_old("operator")
    new = commands.vco.add_token("operator")
    commands.at[OPERATOR_READ] = lambda: write_by_hand(commands, MISTAKE)
    ran = commands.add(new.value, "--replace")
    assert ran[:2] == (1, "")
    assert ran.err.startswith(f"{commands.path}: ")
    assert ran.err.endswith("\n" + "the token is not saved; it still works\n")
    assert commands.path.read_text(encoding="utf-8") == MISTAKE
    assert commands.live == [old, new]


def test_adding_the_saved_token_again_does_not_overwrite_a_change_by_hand(
    commands: Commands,
) -> None:
    old = commands.save_old("operator")
    at = OPERATOR_READ
    changed = edit_by_hand(commands, at, lambda: commands.save_old("operator"))
    assert commands.add(old.value) == (1, "", CHANGED + FILE_LEFT)
    assert commands.path.read_text(encoding="utf-8") == changed
