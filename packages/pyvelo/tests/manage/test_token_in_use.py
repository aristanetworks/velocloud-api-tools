import stat
import threading
from contextlib import ExitStack
from pathlib import Path
from typing import Final

import pytest
from fake_vco_groups import INSERT_GROUP
from pyvelo.manage.tokens.messages import CommandEndedError
from pyvelo.manage.tokens.runs import access
from pyvelo.manage.tokens.saved.file import TokenFileError
from pyvelo.manage.tokens.saved.in_use import tell_renewal, token_not_used, token_used
from pyvelo.manage.tokens.vco.levels import ENTERPRISE, MSP, OperatorLevel, OwnedLevel
from saved_token_runs import (
    CREATE_GROUP,
    GROUPS_READ,
    LONG,
    OWN,
    OWN_LINE,
    PARTNER,
    READING,
    Runs,
)
from state_helpers import needs_permissions, started
from tls_support import LIMIT, Certificates
from token_command_helpers import WHO, Ran
from token_vco import LEVELS, REVOKED, LevelName

RENEWALS_LIMIT: Final = 4 * LIMIT
STILL_WAITING: Final = 0.3
WAITED: Final = "a saved token is being renewed; waiting for that to end\n"
OPERATOR: Final = OperatorLevel()
OWN_LEVEL: Final = OwnedLevel(
    kind=ENTERPRISE,
    owner_id=LEVELS["enterprise"].owner_id,
    name="",
    user_id=LEVELS["enterprise"].user_id,
)
MSP_LEVEL: Final = OwnedLevel(
    kind=MSP, owner_id=LEVELS["msp"].owner_id, name="", user_id=LEVELS["msp"].user_id
)
HOST: Final = "vco.example.net"


def refused(runs: Runs, level: LevelName) -> str:
    return (
        f"refused: the token for {WHO[level]} on {runs.commands.host} is in use by a"
        " running command, which could not go on without it; wait for that command to"
        " end, then run this one again\n"
    )


def during(runs: Runs, at: str, *words: str) -> list[Ran]:
    ran: list[Ran] = []
    runs.commands.at[at] = lambda: ran.append(runs.commands.command("", *words))
    return ran


@pytest.mark.parametrize("command", ["apply", "plan", "rollback", *READING])
def test_renew_is_refused_while_a_run_uses_the_token(runs: Runs, command: str) -> None:
    token = runs.save("enterprise")
    if command != "apply":
        assert runs("apply").status == 0
    renewal = during(runs, GROUPS_READ, "renew", runs.commands.host, "enterprise")
    ran = runs(command)
    assert renewal == [(3, refused(runs, "enterprise"), "")]
    assert ran.status == (3 if command in ("rollback", "adopt") else 0)
    assert ran.err == ""
    assert token.dead is None
    assert not any("ApiToken" in one for one in runs.commands.vco.methods)
    assert runs.commands.renew("enterprise").status == 0


def test_renew_of_another_token_of_the_same_vco_works_during_a_run(runs: Runs) -> None:
    own, msp = runs.save("enterprise"), runs.save("msp")
    renewal = during(runs, INSERT_GROUP, "renew", runs.commands.host, "msp")
    ran = runs("apply")
    assert (ran.status, ran.err) == (0, "")
    assert [one.status for one in renewal] == [0]
    assert (own.dead, msp.dead) == (None, REVOKED)


def test_a_token_that_was_passed_over_can_be_renewed_during_the_run(runs: Runs) -> None:
    own, msp = runs.save("enterprise", CREATE_GROUP), runs.save("msp")
    renewal = during(runs, INSERT_GROUP, "renew", runs.commands.host, "enterprise")
    ran = runs("apply")
    assert (ran.status, ran.err) == (0, "")
    assert ran.out.startswith(f"token: {PARTNER}, because\n")
    assert [one.status for one in renewal] == [0]
    assert (own.dead, msp.dead) == (REVOKED, None)


def test_a_run_that_starts_during_a_renewal_uses_the_new_token(
    runs: Runs, monkeypatch: pytest.MonkeyPatch
) -> None:
    old, _ = runs.save("enterprise"), runs.save("msp")
    in_work, waited = threading.Event(), threading.Event()

    def held() -> None:
        runs.commands.new.expires = old.expires + LONG
        in_work.set()
        assert waited.wait(LIMIT)

    def waiting() -> None:
        tell_renewal()
        runs.commands.vco.arrived.clear()
        waited.set()

    runs.commands.at["enterprise/downloadApiToken"] = held
    monkeypatch.setattr(access, "tell_renewal", waiting)
    renewal = started(
        lambda: runs.commands.command("", "renew", runs.commands.host, "enterprise")
    )
    try:
        assert in_work.wait(LIMIT)
        ran = runs("plan")
    finally:
        waited.set()
        renewed = renewal.result(RENEWALS_LIMIT)
    assert renewed.status == 0
    assert old.dead == REVOKED
    assert (ran.status, ran.err) == (0, WAITED)
    assert ran.out.startswith(OWN_LINE)


def test_what_a_run_takes_from_the_file_is_what_it_has_after_the_wait(
    runs: Runs, certificates: Certificates, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, host = runs.commands.path, runs.commands.host
    _ = runs.save("msp", certificate=certificates.another.pem)
    renewal = during(runs, INSERT_GROUP, "renew", host, "enterprise")
    with ExitStack() as held:

        def waiting() -> None:
            _ = runs.save("enterprise")
            held.close()

        held.enter_context(token_not_used(path, host, MSP_LEVEL, named=""))
        monkeypatch.setattr(access, "tell_renewal", waiting)
        release = threading.Timer(LIMIT, held.close)
        release.start()
        try:
            ran = runs("apply")
        finally:
            release.cancel()
            release.join(LIMIT)
    assert (ran.status, ran.err) == (0, "")
    assert ran.out.startswith(OWN_LINE)
    assert renewal == [(3, refused(runs, "enterprise"), "")]


def test_a_run_tells_only_once_that_it_waits(runs: Runs) -> None:
    path, host = runs.commands.path, runs.commands.host
    _, _ = runs.save("enterprise"), runs.save("msp")
    with ExitStack() as own, ExitStack() as msp:
        own.enter_context(token_not_used(path, host, OWN_LEVEL, named=""))
        msp.enter_context(token_not_used(path, host, MSP_LEVEL, named=""))
        timers = [
            threading.Timer(STILL_WAITING, own.close),
            threading.Timer(2 * STILL_WAITING, msp.close),
        ]
        for one in timers:
            one.start()
        ran = runs("plan")
        for one in timers:
            one.join(LIMIT)
    assert (ran.status, ran.err) == (0, WAITED)


def test_renew_expiring_names_the_token_in_use_and_renews_the_others(
    runs: Runs,
) -> None:
    soon = LONG / 10
    own, msp = runs.save("enterprise", left=soon), runs.save("msp", left=soon)
    renewal = during(runs, INSERT_GROUP, "renew", "--expiring")
    assert runs("apply").status == 0
    ((status, out, err),) = renewal
    assert (status, out.count("\n")) == (5, 1)
    assert out.startswith(f"renewed the token for {PARTNER} on ")
    named = f"the token for {OWN} on {runs.commands.host}:\n"
    assert err == named + refused(runs, "enterprise")
    assert (own.dead, msp.dead) == (None, REVOKED)


@needs_permissions
def test_a_run_goes_on_when_the_folder_of_the_tokens_cannot_be_written(
    runs: Runs,
) -> None:
    _ = runs.save("enterprise")
    folder = runs.commands.path.parent
    folder.chmod(0o500)
    try:
        ran = runs("apply")
    finally:
        folder.chmod(0o700)
    assert (ran.status, ran.err) == (0, "")
    assert not (folder / "in-use").exists()


def test_revoke_works_during_a_run(runs: Runs) -> None:
    token = runs.save("enterprise")
    revoke = during(runs, INSERT_GROUP, "revoke", runs.commands.host, "enterprise")
    ran = runs("apply")
    assert [one.status for one in revoke] == [0]
    assert token.dead == REVOKED
    assert ran.status == 5


def test_the_lock_files_are_private_and_named_after_host_level_and_owner(
    tmp_path: Path,
) -> None:
    hosts = [HOST, f"{HOST}:8443", "[2001:db8::1]:8443", f"{HOST}-msp-5"]
    longest = ".".join(["a" * 63] * 4)[:253]
    path = tmp_path / "tokens.yaml"
    with ExitStack() as held:
        for host in [*hosts, longest, f"{longest}:8443"]:
            for level in (OPERATOR, MSP_LEVEL, OWN_LEVEL):
                held.enter_context(token_not_used(path, host, level, named=""))
    files = [*(tmp_path / "in-use").iterdir()]
    names = {one.name for one in files}
    assert len(names) == 3 * (len(hosts) + 2)
    assert {
        f"{HOST}-operator.lock",
        f"{HOST}:8443-msp-{MSP_LEVEL.owner_id}.lock",
        f"[2001:db8::1]:8443-enterprise-{OWN_LEVEL.owner_id}.lock",
    } < names
    assert {stat.S_IMODE(one.stat().st_mode) for one in files} == {0o600}
    assert stat.S_IMODE((tmp_path / "in-use").stat().st_mode) == 0o700
    assert {one.read_bytes() for one in files} == {b""}


def test_commands_share_a_token_and_a_renewal_does_not(tmp_path: Path) -> None:
    path = tmp_path / "tokens.yaml"

    def renewing() -> None:
        with token_not_used(path, HOST, OPERATOR, named="the token"):
            pass

    with token_used(path, HOST, OPERATOR), token_used(path, HOST, OPERATOR):
        with pytest.raises(CommandEndedError, match="the token is in use") as ended:
            renewing()
        assert ended.value.status == 3
    renewing()


@pytest.mark.parametrize("error", [KeyboardInterrupt, OSError])
def test_an_error_of_the_command_is_not_taken_for_one_of_the_lock(
    tmp_path: Path, error: type[BaseException]
) -> None:
    with pytest.raises(error), token_used(tmp_path / "tokens.yaml", HOST, OPERATOR):
        raise error


def test_a_renewal_that_cannot_look_for_running_commands_is_refused(
    tmp_path: Path,
) -> None:
    (tmp_path / "in-use").write_text("")
    path = tmp_path / "tokens.yaml"
    with token_used(path, HOST, OPERATOR):
        pass
    with (
        pytest.raises(TokenFileError, match="cannot be locked"),
        token_not_used(path, HOST, OPERATOR, named="the token"),
    ):
        pytest.fail("the token was held")
