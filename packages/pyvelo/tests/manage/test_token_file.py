import errno
import os
import pwd
import stat
import subprocess
import sys
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Final

import pytest
from pydantic import SecretStr, ValidationError
from pyvelo.manage.tokens.saved.file import (
    OwnedToken,
    SavedToken,
    TokenFile,
    TokenFileError,
    VcoTokens,
    changing_tokens,
    prove_changeable,
    read_tokens,
    tokens_path,
)
from state_helpers import LIMIT, needs_permissions, started

SECRET: Final = "invented-token-value"
HOST: Final = "vco.example.net"
CERTIFICATE: Final = (
    "-----BEGIN CERTIFICATE-----\n"
    "aW52ZW50ZWQgY2VydGlmaWNhdGUgdGV4dCBmb3IgdGhpcyB0ZXN0IG9ubHkuLi4u\n"
    "AAECAwQ=\n"
    "-----END CERTIFICATE-----\n"
)
EXPIRES: Final = datetime(2027, 1, 28, 12, 30, 15, tzinfo=UTC)
OPERATOR: Final = SavedToken(
    token=SecretStr(SECRET),
    token_id=11,
    user="pat@example.net",
    user_id=21,
    expires=EXPIRES,
    lifetime_days=30,
)
MSP: Final = OwnedToken(
    token=SecretStr("invented-msp-token"),
    token_id=12,
    user="sam@example.net",
    user_id=22,
    expires=EXPIRES,
    lifetime_days=1,
    name="North: \"West\" & 'East' # Zürich",
)
ENTERPRISE: Final = MSP.model_copy(update={"token_id": 13, "name": "1e5"})
SAVED: Final = TokenFile(
    vcos={
        HOST: VcoTokens(
            certificate=CERTIFICATE,
            operator=OPERATOR,
            msps={7: MSP},
            enterprises={8: ENTERPRISE},
        )
    }
)
SAVED_TEXT: Final = f"""\
vcos:
  vco.example.net:
    certificate: |
      -----BEGIN CERTIFICATE-----
      aW52ZW50ZWQgY2VydGlmaWNhdGUgdGV4dCBmb3IgdGhpcyB0ZXN0IG9ubHkuLi4u
      AAECAwQ=
      -----END CERTIFICATE-----
    operator:
      token: {SECRET}
      token_id: 11
      user: pat@example.net
      user_id: 21
      expires: 2027-01-28T12:30:15+00:00
      lifetime_days: 30
    msps:
      7:
        token: invented-msp-token
        token_id: 12
        user: sam@example.net
        user_id: 22
        expires: 2027-01-28T12:30:15+00:00
        lifetime_days: 1
        name: 'North: "West" & ''East'' # Zürich'
    enterprises:
      8:
        token: invented-msp-token
        token_id: 13
        user: sam@example.net
        user_id: 22
        expires: 2027-01-28T12:30:15+00:00
        lifetime_days: 1
        name: '1e5'
"""
ADDS_TWENTY: Final = """
import signal, sys
signal.alarm(60)
from pathlib import Path
from pyvelo.manage.tokens.saved.file import VcoTokens, changing_tokens
path, name = Path(sys.argv[1]), sys.argv[2]
print("ready", flush=True)
sys.stdin.readline()
for number in range(20):
    with changing_tokens(path) as opened:
        added = VcoTokens(certificate="invented")
        opened.save(opened.tokens.with_vco(f"{name}-{number}", added))
"""


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "config/pyvelo/tokens.yaml"


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def save(path: Path, tokens: TokenFile = SAVED) -> None:
    with changing_tokens(path) as opened:
        opened.save(tokens)


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, mode=0o700)
    path.touch(0o600)
    _ = path.write_text(text, encoding="utf-8")


@contextmanager
def umask(value: int) -> Generator[None]:
    before = os.umask(value)
    try:
        yield
    finally:
        _ = os.umask(before)


def refusal(path: Path) -> str:
    with pytest.raises(TokenFileError) as refused:
        _ = read_tokens(path)
    return str(refused.value)


def test_the_file_is_in_the_users_configuration_folder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HOME", "/home/pat")
    usual = Path("/home/pat/.config/pyvelo/tokens.yaml")
    assert tokens_path({}) == usual
    assert tokens_path({"XDG_CONFIG_HOME": ""}) == usual
    assert tokens_path({"XDG_CONFIG_HOME": "relative"}) == usual
    assert tokens_path({"XDG_CONFIG_HOME": "/etc/pat"}) == Path(
        "/etc/pat/pyvelo/tokens.yaml"
    )


def test_a_user_without_a_home_folder_is_told_what_to_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unknown(_user: int) -> None:
        raise KeyError

    monkeypatch.delenv("HOME")
    monkeypatch.setattr(pwd, "getpwuid", unknown)
    with pytest.raises(TokenFileError, match="XDG_CONFIG_HOME"):
        _ = tokens_path({})
    assert tokens_path({"XDG_CONFIG_HOME": "/etc/pat"}).is_absolute()


def test_a_missing_file_is_an_empty_one(path: Path) -> None:
    assert read_tokens(path) == TokenFile()
    assert not path.parent.exists()


@pytest.mark.parametrize("mask", [0, 0o022, 0o077])
def test_a_new_file_and_folder_are_private(path: Path, mask: int) -> None:
    with umask(mask):
        save(path)
    assert mode(path.parent.parent) == 0o700
    assert mode(path.parent) == 0o700
    assert mode(path) == 0o600
    assert mode(path.with_name("tokens.lock")) == 0o600


def test_a_folder_that_exists_keeps_its_mode(path: Path) -> None:
    path.parent.mkdir(parents=True)
    path.parent.chmod(0o755)
    save(path)
    assert (mode(path.parent), mode(path)) == (0o755, 0o600)


@pytest.mark.parametrize("wrong", [0o640, 0o604, 0o660, 0o610])
def test_a_file_others_can_read_is_refused(path: Path, wrong: int) -> None:
    save(path)
    path.chmod(wrong)
    message = refusal(path)
    assert f"chmod 600 {path}" in message
    assert SECRET not in message
    with pytest.raises(TokenFileError, match="chmod 600"), changing_tokens(path):
        pytest.fail("the file was opened")
    path.chmod(0o600)
    assert read_tokens(path) == SAVED


@pytest.mark.parametrize("wrong", [0o720, 0o702, 0o777])
def test_a_folder_others_can_write_is_refused(path: Path, wrong: int) -> None:
    save(path)
    path.parent.chmod(wrong)
    assert f"chmod go-w {path.parent}" in refusal(path)
    with pytest.raises(TokenFileError, match="chmod go-w"), changing_tokens(path):
        pytest.fail("the file was opened")
    path.parent.chmod(wrong & ~0o022)
    assert read_tokens(path) == SAVED


def test_the_command_that_repairs_a_mode_quotes_the_path(tmp_path: Path) -> None:
    path = tmp_path / "my config/tokens.yaml"
    save(path)
    path.chmod(0o644)
    assert f"chmod 600 '{path}'" in refusal(path)


def test_what_is_saved_is_read_back(path: Path) -> None:
    save(path)
    assert path.read_text(encoding="utf-8") == SAVED_TEXT
    assert read_tokens(path) == SAVED


def test_an_expiry_is_kept_in_utc_to_the_second(path: Path) -> None:
    local = EXPIRES.astimezone(timezone(timedelta(hours=-6)))
    fields = dict(OPERATOR) | {"expires": local.replace(microsecond=999)}
    token = SavedToken.model_validate(fields)
    save(path, TokenFile(vcos={HOST: VcoTokens(operator=token)}))
    assert "expires: 2027-01-28T12:30:15+00:00\n" in path.read_text(encoding="utf-8")


def test_a_token_shows_only_in_the_file() -> None:
    shown = [repr(SAVED), str(SAVED), repr(SAVED.model_dump()), SAVED.model_dump_json()]
    assert [text for text in shown if SECRET in text] == []


@pytest.mark.parametrize("days", [0, 366])
def test_a_lifetime_is_one_to_365_days(days: int) -> None:
    with pytest.raises(ValidationError):
        _ = SavedToken.model_validate(dict(OPERATOR) | {"lifetime_days": days})


def test_an_entry_the_file_could_not_give_back_is_not_saved(path: Path) -> None:
    save(path)
    wrong = OPERATOR.model_copy(update={"lifetime_days": 400})
    with (
        pytest.raises(TokenFileError, match="operator, lifetime_days") as refused,
        changing_tokens(path) as opened,
    ):
        opened.save(TokenFile(vcos={HOST: VcoTokens(operator=wrong)}))
    assert SECRET not in str(refused.value)
    assert path.read_text(encoding="utf-8") == SAVED_TEXT


@pytest.mark.parametrize(
    ("text", "where"),
    [
        pytest.param(
            SAVED_TEXT.replace(f"      token: {SECRET}", f"\ttoken: {SECRET}"),
            "line 9",
            id="a tab before the token",
        ),
        pytest.param(
            SAVED_TEXT.replace("      token_id: 11", f"      {SECRET}: 11"),
            "vcos, entry 1, operator, entry 2: ",
            id="the token as a key",
        ),
        pytest.param(
            f"{SECRET}:\n  operator: 1\n", "entry 1: ", id="an unknown key at the top"
        ),
        pytest.param(
            f"vcos:\n  a: {{}}\n  {SECRET}: 1\n", "vcos, entry 2: ", id="as a host"
        ),
        pytest.param(
            f"vcos:\n  a:\n    msps:\n      {SECRET}: {{}}\n",
            "vcos, entry 1, msps, entry 1, its key: ",
            id="as an ID",
        ),
        pytest.param(
            f"vcos:\n  a:\n    msps:\n      7: {{token: {SECRET}}}\n      '7': {{}}\n",
            "vcos, entry 1, msps, entry 2, its key: ",
            id="one ID in two forms",
        ),
        pytest.param(
            SAVED_TEXT.replace(f"token: {SECRET}", f"token: [{SECRET}]"),
            "vcos, entry 1, operator, token: ",
            id="a token given as a list",
        ),
        pytest.param(
            SAVED_TEXT.replace("token_id: 11", f"token_id: {SECRET}"),
            "vcos, entry 1, operator, token_id: ",
            id="a token as its ID",
        ),
        pytest.param(
            SAVED_TEXT.replace("2027-01-28T12:30:15+00:00", SECRET, 1),
            "vcos, entry 1, operator, expires: ",
            id="a token as its expiry",
        ),
        pytest.param(
            SAVED_TEXT.replace("12:30:15+00:00", "12:30:15", 1),
            "vcos, entry 1, operator, expires: ",
            id="an expiry without an offset",
        ),
        pytest.param(
            SAVED_TEXT[: SAVED_TEXT.index(SECRET) + len(SECRET)],
            "vcos, entry 1, operator, token_id: ",
            id="cut off after the token",
        ),
        pytest.param(
            f'vcos:\n  a:\n    operator:\n      token: "{SECRET}',
            "line 4",
            id="cut off in a quoted token",
        ),
        pytest.param(f"{SECRET}: 1\n{SECRET}: 2\n", "line 2", id="a key twice"),
        pytest.param(f"vcos: {{}}\n{SECRET}\x00: 1\n", "line 2", id="a zero byte"),
        pytest.param(
            f"vcos:\n  {SECRET}:\n    operator:\n",
            "vcos, entry 1, operator: ",
            id="an empty value",
        ),
        *(
            pytest.param(
                f"vcos:\n  a:\n    operator:\n      token: !!{tag} {SECRET}\n",
                "line 4: ",
                id=f"a token tagged {tag}",
            )
            for tag in ("int", "float", "timestamp", "binary", "set", "other")
        ),
        pytest.param(f"vcos: {{}}\na: {'1' * 5000}\n", "line 2: ", id="5000 digits"),
        pytest.param(f"vcos:\n  {'[' * 3000}", "line 2: ", id="3000 brackets"),
        pytest.param(
            f'vcos: {{}}\n{SECRET}: "\\UFFFFFFFF"\n', "line 2: ", id="no character"
        ),
        *(
            pytest.param(
                SAVED_TEXT.replace("2027-01-28T12:30:15+00:00", moment, 1),
                "vcos, entry 1, operator, expires: ",
                id=f"expires {moment}",
            )
            for moment in ("9999-12-31T23:59:59-05:00", "0001-01-01T00:00:00+05:00")
        ),
        pytest.param(SECRET, "", id="the token alone"),
        pytest.param("", "empty", id="an empty file"),
    ],
)
def test_a_mistake_is_located_without_quoting_the_file(
    path: Path, text: str, where: str
) -> None:
    write(path, text)
    with pytest.raises(TokenFileError) as refused:
        _ = read_tokens(path)
    error = refused.value
    assert str(error).startswith(f"{path}: ")
    assert where in str(error)
    assert SECRET not in str(error)
    assert (error.__cause__, error.__context__) == (None, None)


def test_a_file_that_is_not_utf_8_is_located_without_quoting_it(path: Path) -> None:
    write(path, "")
    _ = path.write_bytes(b"vcos: {}\n" + SECRET.encode() + b"\xff: 1\n")
    with pytest.raises(TokenFileError, match="line 2") as refused:
        _ = read_tokens(path)
    assert SECRET not in str(refused.value)
    assert (refused.value.__cause__, refused.value.__context__) == (None, None)


def test_a_full_disk_leaves_the_old_file_whole(
    path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    save(path)
    before = path.read_bytes()

    def full(_descriptor: int) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    with changing_tokens(path) as opened:
        monkeypatch.setattr(os, "fsync", full)
        with pytest.raises(TokenFileError, match="No space left on device"):
            opened.save(TokenFile())
        assert opened.tokens == SAVED
    assert path.read_bytes() == before
    assert {p.name for p in path.parent.iterdir()} == {"tokens.yaml", "tokens.lock"}


def test_a_replaced_file_that_may_not_last_is_reported_and_kept(
    path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    save(path, TokenFile())
    sync = os.fsync

    def folders_fail(descriptor: int) -> None:
        if stat.S_ISDIR(os.fstat(descriptor).st_mode):
            raise OSError(errno.EIO, "Input/output error")
        sync(descriptor)

    with changing_tokens(path) as opened:
        monkeypatch.setattr(os, "fsync", folders_fail)
        with pytest.raises(TokenFileError, match=r"replaced.*power loss"):
            opened.save(SAVED)
        assert opened.tokens == SAVED
    assert path.read_text(encoding="utf-8") == SAVED_TEXT


def test_a_file_is_proved_changeable_while_another_command_holds_it(
    path: Path,
) -> None:
    prove_changeable(path)
    assert (mode(path.parent), [*path.parent.iterdir()]) == (0o700, [])
    with changing_tokens(path):
        prove_changeable(path)
    path.parent.chmod(0o720)
    with pytest.raises(TokenFileError, match="chmod go-w"):
        prove_changeable(path)


@needs_permissions
@pytest.mark.parametrize("there", [True, False], ids=["with a file", "new"])
def test_a_folder_that_cannot_be_written_is_found_before_anything_else(
    path: Path, *, there: bool
) -> None:
    if there:
        save(path)
        folder = path.parent
    else:
        folder = path.parent.parent
        folder.mkdir()
    folder.chmod(0o500)
    try:
        with (
            pytest.raises(TokenFileError, match="Permission denied"),
            changing_tokens(path),
        ):
            pytest.fail("the file was opened")
        with pytest.raises(TokenFileError, match="Permission denied"):
            prove_changeable(path)
        assert (read_tokens(path) == SAVED) is there
    finally:
        folder.chmod(0o700)


def test_two_commands_at_once_lose_nothing(path: Path) -> None:
    commands = [
        subprocess.Popen(  # noqa: S603  # runs this file's own script
            [sys.executable, "-c", ADDS_TWENTY, str(path), name],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        for name in ("one", "other")
    ]
    try:
        for command in commands:
            assert command.stdout is not None
            assert command.stdout.readline() == "ready\n"
        for command in commands:
            assert command.stdin is not None
            _ = command.stdin.write("\n")
            command.stdin.flush()
        for command in commands:
            _ = command.communicate(timeout=LIMIT)
            assert command.returncode == 0
    finally:
        for command in commands:
            command.kill()
            _ = command.communicate()
    names = {f"{name}-{n}" for name in ("one", "other") for n in range(20)}
    assert read_tokens(path).vcos.keys() == names


def test_a_second_command_waits_and_sees_what_the_first_saved(path: Path) -> None:
    def second() -> TokenFile:
        with changing_tokens(path) as opened:
            return opened.tokens

    with changing_tokens(path) as opened:
        waiting = started(second)
        with pytest.raises(TimeoutError):
            _ = waiting.result(0.3)
        opened.save(SAVED)
    assert waiting.result(LIMIT) == SAVED


def test_a_link_stays_and_the_file_it_points_to_is_checked_and_written(
    path: Path, tmp_path: Path
) -> None:
    kept = tmp_path / "kept/secret.yaml"
    path.parent.mkdir(parents=True, mode=0o700)
    path.symlink_to(kept)
    save(path)
    assert path.is_symlink()
    assert {p.name for p in kept.parent.iterdir()} == {"secret.yaml", "tokens.lock"}
    assert (mode(kept.parent), mode(kept)) == (0o700, 0o600)
    assert kept.read_text(encoding="utf-8") == SAVED_TEXT
    save(path, TokenFile())
    assert path.is_symlink()
    assert read_tokens(kept) == TokenFile()
    kept.chmod(0o640)
    assert f"chmod 600 {kept}" in refusal(path)
    kept.chmod(0o600)
    kept.parent.chmod(0o770)
    assert f"chmod go-w {kept.parent}" in refusal(path)


def test_a_link_others_could_replace_is_refused(path: Path, tmp_path: Path) -> None:
    path.parent.mkdir(parents=True)
    path.symlink_to(tmp_path / "kept/tokens.yaml")
    path.parent.chmod(0o777)
    assert f"chmod go-w {path.parent}" in refusal(path)


def test_a_system_without_file_locks_is_named(
    path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "fcntl", None)
    with (
        pytest.raises(TokenFileError, match=r"^saving tokens needs Linux or macOS$"),
        changing_tokens(path),
    ):
        pytest.fail("the file was opened")
    assert not path.parent.exists()


def test_one_entry_is_put_in_replaced_and_taken_out(path: Path) -> None:
    changes = (
        lambda vco: vco.with_owned("msps", 7, MSP),
        lambda vco: vco.with_owned("enterprises", 7, ENTERPRISE),
        lambda vco: vco.with_operator(OPERATOR),
        lambda vco: vco.with_owned("msps", 7, ENTERPRISE),
        lambda vco: vco.with_owned("msps", 7, None),
        lambda vco: vco.with_operator(None),
    )
    expected = (
        VcoTokens(msps={7: MSP}),
        VcoTokens(msps={7: MSP}, enterprises={7: ENTERPRISE}),
        VcoTokens(operator=OPERATOR, msps={7: MSP}, enterprises={7: ENTERPRISE}),
        VcoTokens(operator=OPERATOR, msps={7: ENTERPRISE}, enterprises={7: ENTERPRISE}),
        VcoTokens(operator=OPERATOR, enterprises={7: ENTERPRISE}),
        VcoTokens(enterprises={7: ENTERPRISE}),
    )
    for change, wanted in zip(changes, expected, strict=True):
        with changing_tokens(path) as opened:
            vco = opened.tokens.vcos.get(HOST, VcoTokens())
            opened.save(opened.tokens.with_vco(HOST, change(vco)))
        assert read_tokens(path) == TokenFile(vcos={HOST: wanted})


def test_a_vco_with_nothing_left_goes_and_one_with_a_certificate_stays() -> None:
    trusted = VcoTokens(certificate=CERTIFICATE, operator=OPERATOR)
    tokens = TokenFile(vcos={HOST: trusted, "b": VcoTokens(operator=OPERATOR)})
    for host, vco in tokens.vcos.items():
        tokens = tokens.with_vco(host, vco.with_operator(None))
    assert tokens == TokenFile(vcos={HOST: VcoTokens(certificate=CERTIFICATE)})
