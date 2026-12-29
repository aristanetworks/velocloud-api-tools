import os
import re
from datetime import UTC, datetime, timedelta
from typing import Final

import pytest
from pydantic import SecretStr
from pyvelo.manage.token_file import (
    OwnedToken,
    SavedToken,
    VcoTokens,
)
from tls_support import (
    Certificates,
)
from token_command_helpers import (
    CLOSED_OUTPUT,
    Commands,
    needs_full,
)
from token_vco import (
    CREATED,
)

DAY: Final = timedelta(days=1)
LATER: Final = datetime(2999, 1, 28, tzinfo=UTC)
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
