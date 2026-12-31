import errno
import getpass
import io
import json
import os
import signal
import ssl
import stat
import subprocess
import sys
import threading
import traceback
import warnings
from collections.abc import Callable, Generator
from contextlib import ExitStack, contextmanager
from hashlib import sha256
from pathlib import Path
from types import ModuleType
from typing import Final, NamedTuple, final

import httpx2
import pytest
from pydantic import SecretStr
from pyvelo.core.json import Json, dig
from pyvelo.manage.__main__ import main
from pyvelo.manage.tokens.saved.file import (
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
)
from token_vco import (
    ALREADY_REVOKED,
    COOKIE_START,
    EXPIRED,
    LEVELS,
    NO_SUCH_TOKEN,
    OWNER_NAMES,
    PASSWORD,
    PASSWORD_HASH,
    REFRESHED,
    REVOKED,
    SALT,
    Failure,
    LevelName,
    Token,
    TokenVco,
    leaked,
)

ALL_LEVELS: Final = tuple(LEVELS)
USER: Final = LEVELS["operator"].username
CLOSED: Final = " closed the connection before it answered"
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


def with_saved(  # noqa: PLR0913 (what an entry says)
    kept: VcoTokens,
    level: LevelName,
    token: Token,
    *,
    owner_id: int,
    name: str,
    saved_id: int | None = None,
) -> VcoTokens:
    entry = SavedToken(
        token=SecretStr(token.value),
        token_id=token.id_ if saved_id is None else saved_id,
        user=LEVELS[level].username,
        user_id=LEVELS[level].user_id,
        expires=token.expires,
        lifetime_days=30,
    )
    if level == "operator":
        return kept.with_operator(entry)
    section = "msps" if level == "msp" else "enterprises"
    return kept.with_owned(section, owner_id, entry.owned_by(name))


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
        self.child = 0
        self.piped = PASSWORD.encode()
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
        return self.manage("token", *words)

    def manage(self, *words: str) -> Ran:
        try:
            status = main(words)
        except SystemExit as ended:
            status = ended.code if isinstance(ended.code, int) else -1
        out, err = self._capsys.readouterr()
        self.shown += [out, err]
        return Ran(status, out, err)

    def run_into(self, error: type[Exception], *words: str) -> tuple[str, str]:
        with pytest.raises(error) as raised:
            _ = main(["token", *words])
        shown = self._capsys.readouterr()
        self.shown += [*shown, *traceback.format_exception(raised.value)]
        return shown.out, shown.err

    def create(
        self, *words: str, level: LevelName = "operator", trust: str | None = None
    ) -> Ran:
        return self.run(
            *("create", self.host, "--username", LEVELS[level].username),
            *(["--operator"] if level == "operator" else []),
            *self._trusting(trust),
            *words,
        )

    def add(self, token: str, *words: str, trust: str | None = None) -> Ran:
        self.typed = token
        return self.run("add", self.host, *self._trusting(trust), *words)

    def revoke(self, level: LevelName, *words: str, trust: str | None = None) -> Ran:
        return self.run("revoke", self.host, level, *words, *self._trusting(trust))

    def renew(self, level: LevelName, *words: str, trust: str | None = None) -> Ran:
        return self.run("renew", self.host, level, *words, *self._trusting(trust))

    def print_renewed(self, token: str, *words: str, host: str | None = None) -> Ran:
        self.secrets.append(token)
        self._monkeypatch.setenv("VCO_HOST", self.host if host is None else host)
        self._monkeypatch.setenv("VCO_TOKEN", token)
        return self.run("renew", "--print", *self._trusting(None), *words)

    def _trusting(self, trust: str | None) -> list[str]:
        accepted = self.trusted if trust is None else trust
        return ["--trust-certificate", accepted] if accepted else []

    def process(self, redirected: str, *words: str, before: str = "") -> Ran:
        return self.command(
            redirected,
            *("create", self.host, "--username", USER, "--operator"),
            *("--password-stdin", "--trust-certificate", self.trusted, *words),
            before=before,
        )

    def command(
        self,
        redirected: str,
        *words: str,
        before: str = "",
        stdout: int = subprocess.PIPE,
    ) -> Ran:
        with subprocess.Popen(  # noqa: S603  # the command itself, with invented values
            [  # each system keeps sh elsewhere
                *("sh", "-c", f'{before} exec "$@" {redirected}', "sh"),
                *(sys.executable, "-m", "pyvelo.manage", "token", *words),
            ],
            stdin=subprocess.PIPE,
            stdout=stdout,
            stderr=subprocess.PIPE,
        ) as child:
            self.child = child.pid
            try:
                out, err = child.communicate(self.piped, timeout=3 * LIMIT)
            finally:
                child.kill()
        ran = Ran(child.returncode, (out or b"").decode(), err.decode())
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

    def save_old(
        self,
        level: LevelName,
        *,
        certificate: str | None = None,
        token: Token | None = None,
        saved_id: int | None = None,
    ) -> Token:
        old = self.vco.add_token(level) if token is None else token
        self.secrets += old.values
        there = self.saved.vcos.get(self.host, VcoTokens())
        kept = there.model_copy(update={"certificate": certificate})
        self.keep(
            with_saved(
                kept,
                level,
                old,
                owner_id=LEVELS[level].owner_id,
                name=OWNER_NAMES[level],
                saved_id=saved_id,
            )
        )
        return old

    def save_old_with_wrong_id(
        self, level: LevelName, *, of_other: bool
    ) -> tuple[Token, list[Token]]:
        """An old token and, if *of_other*, the live one whose ID is saved for it."""
        others = [self.vco.add_token(level)] if of_other else []
        old = self.vco.add_token(level)
        wrong = others[0].id_ if of_other else 999
        return self.save_old(level, token=old, saved_id=wrong), others

    def keep(self, kept: VcoTokens) -> None:
        with changing_tokens(self.path) as file:
            file.save(file.tokens.with_vco(self.host, kept))

    def assert_secrets_hidden(self, logged: list[str]) -> None:
        text = "\n".join([*self.shown, *logged])
        if self.printed is not None:
            assert text.count(self.printed) == 1
            text = text.replace(self.printed, "")
        values = [value for one in self.vco.tokens.values() for value in one.values]
        assert not leaked(text, *self.secrets, *values)

    @property
    def new(self) -> Token:
        return [*self.vco.tokens.values()][-1]

    @property
    def live(self) -> list[Token]:
        return [token for token in self.vco.tokens.values() if token.dead is None]


MSP_ID: Final = LEVELS["msp"].owner_id
OTHER_ID: Final = 99


def save_other_msp(commands: Commands, name: str) -> Token:
    token = commands.vco.add_token("msp")
    commands.secrets += token.values
    kept = commands.tokens
    changes = {"token": SecretStr(token.value), "token_id": token.id_, "name": name}
    other = kept.msps[MSP_ID].model_copy(update=changes)
    commands.keep(kept.with_owned("msps", OTHER_ID, other))
    return token


CHANGED: Final = "the saved tokens changed meanwhile: run the command again\n"
MISTAKE: Final = "vcos: [hidden-word]\n"


def write_by_hand(commands: Commands, text: str) -> None:
    commands.path.write_text(text, encoding="utf-8")


def edit_by_hand(commands: Commands, at: str, change: Callable[[], object]) -> str:
    before = commands.path.read_text(encoding="utf-8")
    change()
    after = commands.path.read_text(encoding="utf-8")
    write_by_hand(commands, before)
    commands.at[at] = lambda: write_by_hand(commands, after)
    return after


def not_saved(name: str) -> str:
    return f'; the new token "{name}" is not saved\n'


def interrupt() -> None:
    os.kill(os.getpid(), signal.SIGINT)


def stopped_at_the_prompt() -> None:
    raise KeyboardInterrupt


def cannot_hide() -> None:
    warnings.warn("cannot hide it", getpass.GetPassWarning, stacklevel=2)


def one_of_two_saved(commands: Commands, new: Token, old: Token, named: str) -> str:
    return (
        f"{commands.path} has one of these two tokens, and which one is not known:\n"
        f"  {named} (ID {new.id_}, valid until {new.expires.date()})\n"
        f"  the old token (ID {old.id_}, valid until {old.expires.date()})\n"
        "look for the token_id in the file, and revoke the one that is not there in the"
        " VCO's web interface\n"
    )


def may_be_saved(commands: Commands, named: str) -> str:
    return f"{named} may be saved in {commands.path}: see token list\n"


def kill(token: Token) -> None:
    token.dead = REVOKED


def old_revoked(old: Token) -> str:
    user = LEVELS[old.level].username
    return f"the old token (ID {old.id_}, made for {user}) was revoked"


def old_was_dead(old: Token) -> str:
    return old_revoked(old).replace("was revoked", "did not work any more")


def signers_of_revokes(commands: Commands) -> list[tuple[str | None, Json]]:
    return [
        (one.credential, one.params["id"])
        for one in commands.vco.arrived
        if one.method.endswith("/revokeApiToken")
    ]


def stopped_in_the_save(
    monkeypatch: pytest.MonkeyPatch, *, replaced: bool, readable: bool = True
) -> None:
    replace = os.replace

    def stopped(source: str, target: Path) -> None:
        if replaced:
            replace(source, target)
        if not readable:
            target.chmod(0o644)
        interrupt()
        interrupt()

    monkeypatch.setattr(os, "replace", stopped)


needs_full = pytest.mark.skipif(
    not Path("/dev/full").exists(), reason="needs /dev/full"
)
CREATE: Final = "network/createApiToken"
FETCH: Final = "network/downloadApiToken"
REVOKE: Final = "network/revokeApiToken"
TOKEN_ROWS: Final = "network/getApiTokens"
DEAD: Final = pytest.mark.parametrize(
    "why",
    [REFRESHED, REVOKED, EXPIRED],
    ids=["refreshed", "revoked", "expired"],
)
NO_LONGER_THERE: Final = pytest.mark.parametrize(
    "why", [ALREADY_REVOKED, NO_SUCH_TOKEN], ids=["revoked before", "unknown"]
)
WRONG_ID: Final = pytest.mark.parametrize(
    "of_other", [True, False], ids=["ID of another live token", "unknown ID"]
)
WHOSE_ID: Final = pytest.mark.parametrize(
    "of_new", [True, False], ids=["ID of the new token", "ID of another user's token"]
)
NOT_REVOKED: Final = [
    pytest.param(b'{"rows":0}', "the VCO did not confirm it", id="no rows"),
    pytest.param(b'{"rows":1,"error":"kept"}', "kept", id="an error"),
    pytest.param(
        b'{"rows":"?"}', "the answer to network/revokeApiToken cannot be read", id="odd"
    ),
    pytest.param(
        b"null",
        "VCO API returned an empty result for network/revokeApiToken",
        id="null",
    ),
]


def cannot_save(_descriptor: int) -> None:
    raise OSError(errno.ENOSPC, "No space left on device")


_SYNC: Final = os.fsync


def folders_fail(descriptor: int) -> None:
    if stat.S_ISDIR(os.fstat(descriptor).st_mode):
        raise OSError(errno.EIO, "Input/output error")
    _SYNC(descriptor)


def folders_cannot_be_synced(
    commands: Commands, monkeypatch: pytest.MonkeyPatch, *, at: str = OPERATOR_READ
) -> None:
    commands.at[at] = lambda: monkeypatch.setattr(os, "fsync", folders_fail)


def fail_second_operator_read(commands: Commands, how: Failure) -> None:
    def first() -> None:
        commands.at[OPERATOR_READ] = lambda: commands.vco.failing(OPERATOR_READ, how)

    commands.at[OPERATOR_READ] = first


@contextmanager
def when_the_lock_is_waited_for(
    commands: Commands,
    monkeypatch: pytest.MonkeyPatch,
    command: ModuleType,
    act: Callable[[], None],
) -> Generator[None]:
    called: list[bool] = []
    with ExitStack() as held:
        held.enter_context(changing_tokens(commands.path))

        def waiting() -> None:
            called.append(True)
            held.close()
            act()

        monkeypatch.setattr(command, "tell_waiting", waiting)
        release = threading.Timer(LIMIT / 2, held.close)
        release.start()
        try:
            yield
        finally:
            release.cancel()
            release.join(LIMIT)
    assert called


CLOSED_OUTPUT: Final = ">&-"
