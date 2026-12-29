import os
import signal
import threading
from collections.abc import Callable
from contextlib import ExitStack
from typing import Final

import pytest
from manage_testing import RpcError
from pydantic import SecretStr
from pyvelo.manage.tokens.commands import revoke
from pyvelo.manage.tokens.saved.file import VcoTokens, changing_tokens
from pyvelo.manage.tokens.vco import calls
from tls_support import LIMIT, Certificates, tls_server
from token_command_helpers import (
    ALL_LEVELS,
    CLOSED,
    DEAD,
    NOT_REVOKED,
    REVOKE,
    WHO,
    Commands,
    cannot_save,
    fingerprint,
    folders_cannot_be_synced,
    interrupt,
    signers_of_revokes,
    stopped_in_the_save,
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

MAY_BE_REVOKED: Final = "the token may be revoked: run the command again\n"
STOPPING: Final = (
    "stopping: waiting for the answer to the revoke, which can take 5 seconds\n"
)
MSP_ID: Final = LEVELS["msp"].owner_id
OTHER_ID: Final = 99


def revoked(commands: Commands, level: LevelName = "operator") -> str:
    return f"revoked the token for {WHO[level]} on {commands.host}\n"


def was_dead(commands: Commands, level: LevelName = "operator") -> str:
    return (
        f"the token for {WHO[level]} on {commands.host} did not work any more; it is"
        " removed\n"
    )


def still_in_file(commands: Commands) -> str:
    return (
        f"the token is revoked, but still in {commands.path}: run the command again\n"
    )


def save_other_msp(commands: Commands, name: str) -> Token:
    token = commands.vco.add_token("msp")
    commands.secrets += token.values
    kept = commands.tokens
    changes = {"token": SecretStr(token.value), "token_id": token.id_, "name": name}
    other = kept.msps[MSP_ID].model_copy(update=changes)
    commands.keep(kept.with_owned("msps", OTHER_ID, other))
    return token


@pytest.mark.parametrize("level", ALL_LEVELS)
def test_revoke_ends_the_token_and_then_removes_it(
    commands: Commands, level: LevelName
) -> None:
    saved = {one: commands.save_old(one) for one in ALL_LEVELS}
    token = saved.pop(level)
    there: list[bool] = []
    method = f"{LEVELS[level].scope}/revokeApiToken"
    commands.at[method] = lambda: there.append(commands.entry(level) is not None)
    assert commands.revoke(level) == (0, revoked(commands, level), "")
    assert there == [True]
    assert signers_of_revokes(commands) == [(token.value, token.id_)]
    assert commands.vco.methods == [method]
    assert commands.live == [*saved.values()]
    assert [one for one in ALL_LEVELS if commands.entry(one) is None] == [level]
    assert commands.prompts == []


@DEAD
@pytest.mark.parametrize("level", ALL_LEVELS)
def test_a_dead_token_is_only_removed(
    commands: Commands, level: LevelName, why: RpcError
) -> None:
    commands.save_old(level).dead = why
    assert commands.revoke(level) == (0, was_dead(commands, level), "")
    assert commands.entry(level) is None


@pytest.mark.parametrize("how", ["refused", "lost", "HTTP error"])
def test_any_other_error_keeps_the_entry(commands: Commands, how: Failure) -> None:
    _ = commands.save_old("operator")
    before = commands.path.read_bytes()
    commands.vco.failing(REVOKE, how)
    ran = commands.revoke("operator")
    if how == "refused":
        told = f"refused: {REVOKE} failed: {REFUSED_ON_PURPOSE}\n"
        assert ran == (3, told, "")
    else:
        reason = (
            f"{commands.host}{CLOSED}"
            if how == "lost"
            else "the VCO answered with HTTP 500"
        )
        assert ran == (1, "", f"{reason}\n{MAY_BE_REVOKED}")
    assert commands.path.read_bytes() == before


@pytest.mark.parametrize(("instead", "why"), NOT_REVOKED)
def test_an_answer_that_confirms_nothing_keeps_the_entry(
    commands: Commands, instead: bytes, why: str
) -> None:
    _ = commands.save_old("operator")
    before = commands.path.read_bytes()
    commands.rewritten[REVOKE] = (b'"rows":1', instead)
    assert commands.revoke("operator") == (1, "", f"{why}\n{MAY_BE_REVOKED}")
    assert commands.path.read_bytes() == before


def test_a_vco_that_cannot_be_reached_keeps_the_entry(
    commands: Commands, certificates: Certificates
) -> None:
    with tls_server(certificates.self_signed, commands.answer) as gone:
        pass
    commands.host = gone
    token = commands.save_old("operator")
    before = commands.path.read_bytes()
    ran = commands.revoke("operator")
    assert ran[:2] == (1, "")
    assert ran.err.startswith(f"{gone}: ")
    assert ran.err.count("\n") == 1
    assert commands.path.read_bytes() == before
    assert commands.live == [token]


def test_a_saved_text_that_cannot_be_sent_is_refused(commands: Commands) -> None:
    _ = commands.save_old("operator")
    entry = commands.entry("operator")
    assert entry is not None
    commands.secrets.append("hidden-wörd")
    changed = entry.model_copy(update={"token": SecretStr("hidden-wörd")})
    commands.keep(VcoTokens(operator=changed))
    ran = commands.revoke("operator")
    assert ran[::2] == (3, "")
    assert ran.out.startswith("refused: The API token has a character that cannot be")
    assert commands.vco.arrived == []
    assert commands.entry("operator") == changed


@pytest.mark.parametrize("dead", [True, False])
def test_a_revoked_token_that_stays_in_the_file_is_named(
    commands: Commands, monkeypatch: pytest.MonkeyPatch, *, dead: bool
) -> None:
    token = commands.save_old("operator")
    if dead:
        assert commands.revoke("operator").status == 0
        _ = commands.save_old("operator", token=token)
    before = commands.path.read_bytes()
    with monkeypatch.context() as full:
        full.setattr(os, "fsync", cannot_save)
        ran = commands.revoke("operator")
    left = still_in_file(commands)
    if dead:
        left = left.replace("is revoked", "does not work any more")
    failure = f"{commands.path}: cannot be saved: No space left on device\n"
    assert ran == (5, failure + left, "")
    assert commands.path.read_bytes() == before
    assert commands.revoke("operator") == (0, was_dead(commands), "")
    assert commands.entry("operator") is None


def test_a_removal_that_may_not_last_is_told(
    commands: Commands, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ = commands.save_old("operator")
    folders_cannot_be_synced(commands, monkeypatch, at=REVOKE)
    ran = commands.revoke("operator")
    assert ran[::2] == (5, "")
    failure, told = ran.out.splitlines(keepends=True)
    assert "may not survive a power loss" in failure
    assert told == revoked(commands)
    assert commands.entry("operator") is None


def test_a_file_with_a_mistake_after_the_revoke_is_left_alone(
    commands: Commands,
) -> None:
    _ = commands.save_old("operator")
    odd = "vcos: [hidden-word]\n"
    commands.secrets.append("hidden-word")
    commands.at[REVOKE] = lambda: _write(commands, odd)
    ran = commands.revoke("operator")
    assert ran[::2] == (5, "")
    assert ran.out.startswith(f"{commands.path}: ")
    assert ran.out.endswith(f"\n{still_in_file(commands)}")
    assert commands.path.read_text(encoding="utf-8") == odd


def _write(commands: Commands, text: str) -> None:
    _ = commands.path.write_text(text, encoding="utf-8")


def test_an_entry_that_is_another_token_by_now_stays(commands: Commands) -> None:
    old = commands.save_old("operator")
    before = commands.path.read_text(encoding="utf-8")
    new = commands.vco.add_token("operator")
    changed = before.replace(old.value, new.value)
    commands.at[REVOKE] = lambda: _write(commands, changed)
    assert commands.revoke("operator") == (0, revoked(commands), "")
    assert commands.path.read_text(encoding="utf-8") == changed
    assert commands.live == [new]


@pytest.mark.parametrize("left_out", [True, False])
def test_a_choice_between_msps_lists_them(
    commands: Commands, *, left_out: bool
) -> None:
    token = commands.save_old("msp")
    name = OWNER_NAMES["msp"]
    other = save_other_msp(commands, "a\nb" if left_out else name.upper())
    ran = commands.revoke("msp", *([] if left_out else [name.lower()]))
    first = (
        f"2 MSPs have a token saved for {commands.host}; name one, or give its ID:"
        if left_out
        else f"2 MSPs of this name have a token saved for {commands.host}; give the ID:"
    )
    listed = [f"  {name} (ID {MSP_ID})"]
    if left_out:
        listed.insert(0, f"  a\\nb (ID {OTHER_ID})")
    else:
        listed.append(f"  {name.upper()} (ID {OTHER_ID})")
    assert ran == (3, "\n".join([f"refused: {first}", *listed, ""]), "")
    assert commands.vco.arrived == []
    assert commands.live == [token, other]


def test_a_name_that_fits_two_entries_is_refused_with_their_ids(
    commands: Commands,
) -> None:
    token = commands.save_old("msp")
    other = save_other_msp(commands, OWNER_NAMES["msp"])
    refused = commands.revoke("msp", OWNER_NAMES["msp"], trust="")
    assert refused.status == 3
    assert f"(ID {MSP_ID})" in refused.out
    assert f"(ID {OTHER_ID})" in refused.out
    assert commands.revoke("msp", str(OTHER_ID)).status == 0
    assert signers_of_revokes(commands) == [(other.value, other.id_)]
    assert commands.tokens.msps.keys() == {MSP_ID}
    assert commands.live == [token]


def test_names_that_cannot_be_printed_are_escaped_by_revoke(
    commands: Commands,
) -> None:
    _ = commands.save_old("msp")
    kept = commands.tokens
    odd = {"name": "Zürich\x1b[2J\n株", "user": "e\r@x"}
    entry = kept.msps[MSP_ID].model_copy(update=odd)
    commands.keep(kept.with_owned("msps", MSP_ID, entry))
    who = "the MSP Zürich\\x1b[2J\\n株 (e\\r@x)"
    told = f"revoked the token for {who} on {commands.host}\n"
    assert commands.revoke("msp") == (0, told, "")


def test_a_name_goes_before_an_id(commands: Commands) -> None:
    token = commands.save_old("msp")
    _ = save_other_msp(commands, str(MSP_ID))
    assert commands.revoke("msp", str(MSP_ID)).status == 0
    assert commands.tokens.msps.keys() == {MSP_ID}
    assert commands.live == [token]


def test_the_name_can_be_left_out_when_there_is_one(commands: Commands) -> None:
    others = [commands.save_old("operator"), commands.save_old("enterprise")]
    _ = commands.save_old("msp")
    assert commands.revoke("msp") == (0, revoked(commands, "msp"), "")
    assert commands.live == others


@pytest.mark.parametrize("level", ["msp", "enterprise"])
def test_a_name_is_compared_without_regard_to_case(
    commands: Commands, level: LevelName
) -> None:
    _ = commands.save_old(level)
    assert commands.revoke(level, OWNER_NAMES[level].upper()).status == 0
    assert commands.entry(level) is None


@pytest.mark.parametrize(
    ("level", "words", "told"),
    [
        ("operator", [], "no token of an operator is saved for {}: see token list"),
        ("enterprise", [], "no token of an enterprise is saved for {}: see token list"),
        (
            "msp",
            ["hidden-word"],
            "no MSP with this name or ID has a token saved for {}: see token list",
        ),
        ("msp", [""], "no MSP with this name or ID has a token saved for {}: see"),
    ],
)
def test_an_unknown_name_is_refused(
    commands: Commands, level: LevelName, words: list[str], told: str
) -> None:
    commands.secrets.append("hidden-word")
    token = commands.save_old("msp")
    ran = commands.revoke(level, *words, trust="")
    assert ran[::2] == (3, "")
    assert ran.out.startswith(f"refused: {told.format(commands.host)}")
    assert ran.out.count("\n") == 1
    assert commands.live == [token]


def test_an_operator_has_no_name(commands: Commands) -> None:
    token = commands.save_old("operator")
    commands.secrets.append("hidden-word")
    told = "refused: the token of an operator has no NAME: leave it out\n"
    assert commands.revoke("operator", "hidden-word", trust="") == (3, told, "")
    assert commands.live == [token]


def test_a_level_that_does_not_exist_is_an_argument_error(commands: Commands) -> None:
    ran = commands.run("revoke", commands.host, "hidden-word")
    commands.secrets.append("hidden-word")
    assert ran.status == 2
    assert "{operator,msp,enterprise}" in ran.err


@pytest.mark.parametrize("given", [True, False])
def test_removing_the_last_token_keeps_the_accepted_certificate(
    commands: Commands, certificates: Certificates, *, given: bool
) -> None:
    accepted = certificates.self_signed.pem
    saved = certificates.another.pem if given else accepted
    _ = commands.save_old("operator", certificate=saved)
    trust = fingerprint(certificates.self_signed) if given else ""
    assert commands.revoke("operator", trust=trust).status == 0
    assert commands.tokens.operator is None
    kept = commands.tokens.certificate
    assert kept is not None
    assert kept.split() == accepted.split()


def test_an_accepted_certificate_stays_when_it_is_not_needed_any_more(
    commands: Commands, certificates: Certificates, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SSL_CERT_FILE", str(certificates.authority.certificate))
    with tls_server(certificates.from_authority, commands.answer) as host:
        commands.host = host
        _ = commands.save_old("operator", certificate=certificates.another.pem)
        assert commands.revoke("operator", trust="").status == 0
    assert commands.tokens == VcoTokens(certificate=certificates.another.pem)


@pytest.mark.usefixtures("interrupts")
@pytest.mark.parametrize("how", [None, "dead", "refused", "lost"])
def test_ctrl_c_during_revoke(commands: Commands, how: str | None) -> None:
    token = commands.save_old("operator")
    commands.at[REVOKE] = interrupt
    told = revoked(commands)
    match how:
        case "dead":
            token.dead = REVOKED
            told = was_dead(commands)
        case "refused":
            commands.vco.failing(REVOKE, "refused")
            told = f"refused: {REVOKE} failed: {REFUSED_ON_PURPOSE}\n"
        case "lost":
            commands.vco.failing(REVOKE, "lost")
            told = f"{commands.host}{CLOSED}\n{MAY_BE_REVOKED}"
        case _:
            pass
    assert commands.revoke("operator") == (130, "", f"{STOPPING}stopped: {told}")
    assert (commands.entry("operator") is None) is (how in {None, "dead"})


@pytest.mark.usefixtures("interrupts")
def test_ctrl_c_during_a_revoke_without_an_answer(
    commands: Commands, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(calls, "_PATIENCE", 0.1)
    _ = commands.save_old("operator")
    before = commands.path.read_bytes()
    ended = threading.Event()

    def held() -> None:
        interrupt()
        assert ended.wait(LIMIT)

    commands.at[REVOKE] = held
    ran = commands.revoke("operator")
    ended.set()
    assert ran == (130, "", f"{STOPPING}stopped: {MAY_BE_REVOKED}")
    assert commands.path.read_bytes() == before


@pytest.mark.usefixtures("interrupts")
@pytest.mark.parametrize("readable", [True, False])
@pytest.mark.parametrize("replaced", [True, False])
def test_ctrl_c_in_the_save_of_revoke_tells_what_is_in_the_file(
    commands: Commands,
    monkeypatch: pytest.MonkeyPatch,
    *,
    replaced: bool,
    readable: bool,
) -> None:
    _ = commands.save_old("operator")
    stopped_in_the_save(monkeypatch, replaced=replaced, readable=readable)
    ran = commands.revoke("operator")
    assert ran[:2] == (130, "")
    if not readable:
        told = still_in_file(commands).replace("but still", "but may still be")
    else:
        told = revoked(commands) if replaced else still_in_file(commands)
    assert ran.err.endswith(f"stopped: {told}")


def test_a_signal_while_the_token_is_revoked_waits_for_the_answer(
    commands: Commands,
) -> None:
    _ = commands.save_old("operator")
    commands.at[REVOKE] = lambda: os.kill(commands.child, signal.SIGTERM)
    trusting = ("--trust-certificate", commands.trusted)
    ran = commands.command("", "revoke", commands.host, "operator", *trusting)
    assert ran == (143, "", f"{STOPPING}stopped: {revoked(commands)}")
    assert commands.entry("operator") is None


def _when_the_lock_is_waited_for(
    commands: Commands, monkeypatch: pytest.MonkeyPatch, act: Callable[[], None]
) -> ExitStack:
    held = ExitStack()
    held.enter_context(changing_tokens(commands.path))

    def waiting() -> None:
        held.close()
        act()

    monkeypatch.setattr(revoke, "tell_waiting", waiting)
    return held


def test_the_entry_is_chosen_again_under_the_lock(
    commands: Commands, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = commands.save_old("msp")
    saved: list[Token] = []

    def replaced() -> None:
        saved.append(commands.save_old("msp"))

    with _when_the_lock_is_waited_for(commands, monkeypatch, replaced):
        ran = commands.revoke("msp")
    assert ran == (0, revoked(commands, "msp"), "")
    (new,) = saved
    assert signers_of_revokes(commands) == [(new.value, new.id_)]
    assert commands.live == [old]
    assert commands.entry("msp") is None


def test_an_entry_that_is_gone_under_the_lock_is_refused(
    commands: Commands, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = commands.save_old("msp")

    def removed() -> None:
        commands.keep(VcoTokens())

    with _when_the_lock_is_waited_for(commands, monkeypatch, removed):
        ran = commands.revoke("msp")
    assert ran.status == 3
    assert commands.live == [token]


@pytest.mark.usefixtures("interrupts")
def test_ctrl_c_before_the_revoke_sends_nothing(
    commands: Commands, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = commands.save_old("operator")
    before = commands.path.read_bytes()
    with _when_the_lock_is_waited_for(commands, monkeypatch, interrupt):
        ran = commands.revoke("operator")
    assert ran == (130, "", "stopped: nothing was sent\n")
    assert commands.path.read_bytes() == before
    assert commands.live == [token]
