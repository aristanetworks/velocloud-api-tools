"""What the token commands share: their arguments, the certificate and their ends."""

import argparse
import asyncio
import getpass
import os
import re
import sys
import warnings
from collections.abc import Callable, Sequence
from contextlib import suppress
from pathlib import Path
from typing import Final, NamedTuple, NoReturn, TextIO, override

import httpx2
from pydantic import SecretStr, ValidationError

from pyvelo.client.certificates import (
    ShownCertificate,
    only_certificate,
    refusal_of_accepted,
    same_fingerprint,
    untrusted_certificate,
)
from pyvelo.client.exceptions import VcoHttpError, VcoOperationError
from pyvelo.core.errors import VcoError
from pyvelo.core.json import Json
from pyvelo.manage.exit_codes import REFUSED
from pyvelo.manage.token_calls import CertificateCheck, UnreadableAnswerError
from pyvelo.manage.token_file import (
    VcoTokens,
    prove_changeable,
    read_tokens,
    tokens_path,
)

_LONGEST_SECRET: Final = 4096
_HOST: Final = re.compile(r"([a-z0-9._-]+|\[[0-9a-f:.]+\])(:[0-9]+)?")
_DEFAULT_PORT: Final = 443
_LAST_PORT: Final = 65535
_LONGEST_NAME: Final = 253
_LONGEST_LABEL: Final = 63


class CommandEndedError(Exception):
    """Ends a token command with an exit status; the message is for the user."""

    def __init__(self, status: int, message: str) -> None:
        """The end with *status*, told as *message*, which holds no secret."""
        self.status: int = status
        super().__init__(message)


def refusal(message: str) -> CommandEndedError:
    """The end of a command that is refused before anything changed."""
    return CommandEndedError(REFUSED, f"refused: {message}")


VCO_FAILURES: Final = (
    OSError,
    VcoError,
    UnreadableAnswerError,
    ValidationError,
)
"""What a login or a client can raise when a call fails."""


def told(error: Exception) -> str:
    """One of `VCO_FAILURES` as text that quotes no request, and escapes the VCO's."""
    match error:
        case VcoHttpError():
            return f"the VCO answered with HTTP {error.status_code}"
        case ValidationError():
            return "an answer of the VCO cannot be read"
        case VcoOperationError():
            # Built again, because its text has line breaks that are not the VCO's.
            shown = VcoOperationError(
                error.operation,
                printable(error.error),
                code=error.code,
                data=_printable_json(error.data),
            )
            return str(shown)
        case _:
            return printable(str(error))


def _printable_json(value: Json) -> Json:
    if isinstance(value, str):
        return printable(value)
    if isinstance(value, list):
        return [_printable_json(one) for one in value]
    if isinstance(value, dict):
        return {name: _printable_json(one) for name, one in value.items()}
    return value


def printable(name: str) -> str:
    """*name* with its line breaks, escape sequences and the like escaped."""
    return "".join(
        one if one.isprintable() else one.encode("unicode_escape").decode()
        for one in name
    )


class Unwritten(NamedTuple):
    """Why a text could not be written."""

    reason: str
    reader_gone: bool = False


def unwritten(stream: TextIO | None, text: str) -> Unwritten | None:
    """Write *text* to *stream* at once; why that failed, or None.

    What *stream* cannot encode is escaped.
    """
    if stream is None:
        return Unwritten("it is closed")
    encoding = stream.encoding or "utf-8"
    try:
        _ = stream.write(text.encode(encoding, "backslashreplace").decode(encoding))
        stream.flush()
    except OSError as error:
        # The text is still in the buffer, and Python writes that again when it ends.
        with suppress(OSError), open(os.devnull, "wb") as nowhere:  # noqa: PTH123  # not a path of ours
            _ = os.dup2(nowhere.fileno(), stream.fileno())
        return Unwritten(
            error.strerror or type(error).__name__,
            reader_gone=isinstance(error, BrokenPipeError),
        )
    return None


def note(text: str) -> None:
    """Write *text* to standard error, if there is one."""
    _ = unwritten(sys.stderr, text)


def conclude(text: str) -> None:
    """Write *text* to standard output, or to standard error if that is not possible."""
    if unwritten(sys.stdout, text) is not None:
        note(text)


class CommandParser(argparse.ArgumentParser):
    """A parser that can be told not to repeat what was typed."""

    hides_typing: bool = False

    @override
    def parse_known_args(  # pyright: ignore[reportIncompatibleMethodOverride]  # typeshed overloads it by the type of the namespace
        self,
        args: Sequence[str] | None = None,
        namespace: argparse.Namespace | None = None,
    ) -> tuple[argparse.Namespace, list[str]]:
        """The arguments, and those it does not know, which can be an error at once."""
        into = argparse.Namespace() if namespace is None else namespace
        known, unknown = super().parse_known_args(args, into)
        if unknown and self.hides_typing:
            self.error("there is an argument that this command does not know")
        return known, unknown

    @override
    def error(self, message: str) -> NoReturn:
        """End with status 2 and *message*, up to where it quotes what was typed."""
        told, quote, _ = re.split(r"(['\"]|$)", message, maxsplit=1)
        super().error(f"{told}…" if quote and self.hides_typing else message)


class SecretiveParser(CommandParser):
    """A parser whose errors never repeat what was typed: it can be a password."""

    hides_typing: bool = True


def _vco_host(text: str) -> str:
    """*text* as the tokens file names a VCO: in lowercase, with a port if it has one.

    Raises `CommandEndedError` when it is more than a name, or malformed.
    """
    try:
        url = httpx2.URL(text if "://" in text else f"https://{text}")
    except (httpx2.InvalidURL, UnicodeError):
        url = httpx2.URL()
    name = url.netloc.decode("ascii")
    port = _DEFAULT_PORT if url.port is None else url.port
    if (
        not _HOST.fullmatch(name)
        or not 1 <= port <= _LAST_PORT
        or _too_long(url.raw_host.decode("ascii"))
    ):
        raise refusal(
            "HOST is not the name of a VCO; write it like vco.example.net, or"
            " vco.example.net:8443 when it has a port"
        )
    if text.lower() not in (name, f"{name}:{_DEFAULT_PORT}"):
        raise refusal(
            f"HOST is the name of the VCO and nothing else; write it as {name}"
        )
    return name


def _too_long(name: str) -> bool:
    """Whether DNS allows no name like *name*, which is then perhaps an API token."""
    name = name.removesuffix(".")
    return len(name) > _LONGEST_NAME or max(map(len, name.split("."))) > _LONGEST_LABEL


class SecretKind(NamedTuple):
    """A secret that a command asks for."""

    name: str
    prompt: str
    option: str
    """The option to read it from standard input."""
    stripped: bool
    """Whether blanks around it are no part of it."""


PASSWORD: Final = SecretKind(
    "password", "Password: ", "--password-stdin", stripped=False
)
API_TOKEN: Final = SecretKind(
    "API token", "API token: ", "--token-stdin", stripped=True
)


def asked_secret(kind: SecretKind, *, piped: bool) -> SecretStr:
    """The secret, from standard input if *piped*, else asked for at the terminal."""
    text = _piped(kind.name) if piped else _typed(kind)
    if kind.stripped:
        text = text.strip()
    if not text:
        raise refusal(f"the {kind.name} is empty")
    return SecretStr(text)


def _typed(kind: SecretKind) -> str:
    """What is typed at the terminal, which does not show it."""
    try:
        with warnings.catch_warnings():
            # The warning comes before anything is typed.
            warnings.simplefilter("error", getpass.GetPassWarning)
            return getpass.getpass(kind.prompt)
    except getpass.GetPassWarning as error:
        raise refusal(
            f"this terminal would show the {kind.name} while it is typed; use another"
            f" one, or {kind.option}"
        ) from error
    except EOFError:
        return ""
    except UnicodeDecodeError:
        raise refusal(f"the {kind.name} is not text this terminal can send") from None


def _piped(what: str) -> str:
    """The one line on standard input, without its line end; *what* names it."""
    if sys.stdin is None:  # pyright: ignore[reportUnnecessaryComparison]  # it is None when the process starts with it closed
        raise refusal("standard input is closed")
    piped = sys.stdin.buffer.read(_LONGEST_SECRET + len("\r\n") + 1)
    line, ended, more = piped.partition(b"\n")
    if ended:
        line = line.removesuffix(b"\r")
    if len(line) > _LONGEST_SECRET:
        raise refusal(f"the {what} is longer than {_LONGEST_SECRET} bytes")
    if more:
        raise refusal(f"standard input holds more than the one line of the {what}")
    try:
        return line.decode()
    except UnicodeDecodeError:
        raise refusal(f"the {what} is not UTF-8 text") from None


class Opening(NamedTuple):
    """What a command that contacts a VCO knows before it asks for a secret."""

    host: str
    path: Path
    certificate: str | None
    """The one certificate to accept, as PEM; None for normal checking."""


def opened(
    host: str,
    *,
    trust: str | None,
    changes: bool = True,
    check: Callable[[str, VcoTokens], None] | None = None,
) -> Opening:
    """The opening steps for *host* as typed: the tokens file, then the certificate.

    *trust* is the fingerprint given, *changes* whether the file will be changed.
    *check* gets the host and what is kept for it, and can refuse before any contact.
    """
    name = _vco_host(host)
    path = tokens_path(os.environ)
    if changes:
        prove_changeable(path)
    kept = read_tokens(path).kept_for(name)
    if check is not None:
        check(name, kept)
    certificate = _accepted_certificate(name, saved=kept.certificate, given=trust)
    return Opening(name, path, certificate)


def _accepted_certificate(
    host: str, *, saved: str | None, given: str | None
) -> str | None:
    """The one certificate to accept from *host*, as PEM; None for normal checking.

    *saved* is the one in the tokens file, *given* a fingerprint. Contacts *host*, and
    raises `CommandEndedError` when a person must decide or *host* cannot be reached.
    """
    try:
        return asyncio.run(_accepted(host, saved=saved, given=given))
    except OSError as error:
        raise CommandEndedError(1, told(error)) from error
    except ImportError as error:
        raise CommandEndedError(1, f"the proxy cannot be used: {error}") from error
    except (ValueError, httpx2.InvalidURL) as error:
        # Its text can quote the password of the proxy.
        raise CommandEndedError(
            1, "the proxy cannot be used: HTTPS_PROXY or ALL_PROXY is not its address"
        ) from error


async def _accepted(host: str, *, saved: str | None, given: str | None) -> str | None:
    shown = await untrusted_certificate(host)
    if shown is None:
        if given is not None:
            note(
                "--trust-certificate was not needed: normal checking accepts the"
                f" certificate of {host}\n"
            )
        return None
    if given is not None:
        if not same_fingerprint(given, shown.fingerprint):
            raise _undecided(
                shown,
                f"the certificate of {host} does not have the fingerprint that"
                " --trust-certificate gives",
            )
    elif saved is None:
        raise _undecided(
            shown,
            f"the certificate of {host} is not one that normal checking accepts",
        )
    elif saved.split() != shown.pem.split():
        raise _undecided(
            shown, f"the certificate of {host} has changed since it was accepted"
        )
    reason = await refusal_of_accepted(host, shown.pem)
    if reason is not None:
        raise refusal(
            f"the certificate of {host} is the accepted one, but it cannot be used:"
            f" {reason}"
        )
    return shown.pem


def _undecided(shown: ShownCertificate, why: str) -> CommandEndedError:
    return refusal(
        f"{why}\n"
        f"its SHA-256 fingerprint is {shown.fingerprint}\n"
        "compare it with the one the VCO's administrator gives you, then run the"
        " command again with\n"
        f"  --trust-certificate {shown.fingerprint}"
    )


def checking(certificate: str | None) -> CertificateCheck:
    """How a login or a client checks a VCO whose accepted *certificate* this is."""
    return True if certificate is None else only_certificate(certificate)
