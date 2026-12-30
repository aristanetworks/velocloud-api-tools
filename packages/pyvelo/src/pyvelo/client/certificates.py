"""Certificates that normal checking refuses: shown to a person, accepted one by one."""

import asyncio
import hashlib
import ssl
from collections.abc import AsyncGenerator, Mapping
from contextlib import asynccontextmanager
from typing import Final, NamedTuple, Protocol, final, runtime_checkable

import httpx2
from anyio import CancelScope

from pyvelo.client.connection_errors import connection_error, no_answer

_TIME_LIMIT: Final = 10.0


class ShownCertificate(NamedTuple):
    """The certificate a host presented."""

    pem: str
    fingerprint: str
    """Its SHA-256, as browsers and openssl show it: "AB:CD:…"."""


async def untrusted_certificate(host: str) -> ShownCertificate | None:
    """The certificate of *host* if the client refuses it, None if it is trusted.

    It is read the way the client connects, through a proxy where one is set, and no
    request is sent to *host*. Raises `httpx2.InvalidURL` when *host* is malformed, and
    `OSError` when it cannot be reached, does not answer in time or is behind a proxy
    whose own certificate is refused.
    """
    async with _in_time(host):
        if isinstance(await _presented(host, verify=True), bytes):
            return None
        # Unchecked, to read the refused certificate; nothing is sent to the host.
        certificate = await _presented(host, verify=False)
    if not isinstance(certificate, bytes):
        raise certificate
    return ShownCertificate(
        ssl.DER_cert_to_PEM_cert(certificate),
        hashlib.sha256(certificate).digest().hex(":").upper(),
    )


async def refusal_of_accepted(host: str, pem: str) -> str | None:
    """Why the client refuses *host* even with `only_certificate` of *pem*, or None.

    The certificate can have expired, or not be meant for a server. No request is sent.
    Raises `OSError` as `untrusted_certificate` does.
    """
    async with _in_time(host):
        presented = await _presented(host, verify=only_certificate(pem))
    return None if isinstance(presented, bytes) else presented.verify_message


def only_certificate(pem: str) -> ssl.SSLContext:
    """A context that accepts the certificate *pem*, under any host name.

    It accepts no other, except those *pem* itself signed when it is an authority.
    """
    context = ssl.create_default_context(cadata=pem)
    context.check_hostname = False
    # Lets a certificate that an unknown authority signed be trusted by itself.
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return context


def same_fingerprint(one: str, other: str) -> bool:
    """Whether two fingerprints are equal, whatever their case and colons."""
    return _digits(one) == _digits(other)


def _digits(fingerprint: str) -> str:
    return fingerprint.replace(":", "").upper()


@asynccontextmanager
async def _in_time(host: str) -> AsyncGenerator[None]:
    try:
        async with asyncio.timeout(_TIME_LIMIT):
            yield
    except TimeoutError as error:
        raise no_answer(host) from error


async def _presented(
    host: str, *, verify: bool | ssl.SSLContext
) -> bytes | ssl.SSLCertVerificationError:
    """The certificate *host* presents, as DER, or why *verify* refuses it."""
    url = httpx2.URL(f"https://{host}")
    handshake = _Handshake(url)
    try:
        async with httpx2.AsyncClient(verify=verify, timeout=None) as client:
            _ = await client.get(url, extensions={"trace": handshake.trace})
    except _HandshakeEndedError as ended:
        if ended.outcome is None:
            raise ssl.SSLError(f"{host} presented no certificate") from None
        return ended.outcome
    except httpx2.TransportError as error:
        raise connection_error(host, error) from error
    finally:
        await handshake.close()
    raise ssl.SSLError(f"{host} was reached without a TLS handshake")


class _HandshakeEndedError(Exception):
    """Stops a request before it is sent: the handshake with its host has ended."""

    def __init__(self, outcome: bytes | ssl.SSLCertVerificationError | None) -> None:
        super().__init__()
        self.outcome: bytes | ssl.SSLCertVerificationError | None = outcome


@runtime_checkable
class _Stream(Protocol):
    def get_extra_info(self, info: str) -> object: ...

    async def aclose(self) -> None: ...


@final
class _Handshake:
    """Follows a request to *url* until the TLS handshake with its host ends."""

    def __init__(self, url: httpx2.URL) -> None:
        self._target = (url.raw_host.decode("ascii"), url.port or 443)
        self._direct = False
        self._opened: _Stream | None = None

    async def trace(self, event: str, info: Mapping[str, object]) -> None:
        """The request's `trace` extension; raises `_HandshakeEndedError`."""
        layer, _, step = event.partition(".")
        # "connection" is the first hop: the host itself, or a proxy before it.
        of_host = layer != "connection" or self._direct
        match step:
            case "connect_tcp.started":
                self._direct = (info["host"], info["port"]) == self._target
            case "connect_tcp.complete":
                self._opened = _stream(info)
            case "start_tls.complete" if of_host:
                connection = _stream(info).get_extra_info("ssl_object")
                raise _HandshakeEndedError(
                    connection.getpeercert(binary_form=True)
                    if isinstance(connection, ssl.SSLObject)
                    else None
                )
            case "start_tls.failed":
                refusal = _refusal(info["exception"])
                if refusal is not None and of_host:
                    raise _HandshakeEndedError(refusal) from refusal
                if refusal is not None:
                    raise OSError(
                        f"the certificate of the proxy is refused: {refusal}"
                    ) from refusal
            case _:
                pass

    async def close(self) -> None:
        """Close the connection: the client does not own it until the request starts."""
        if self._opened is not None:
            with CancelScope(shield=True):
                await self._opened.aclose()


def _stream(info: Mapping[str, object]) -> _Stream:
    stream = info["return_value"]
    if not isinstance(stream, _Stream):
        raise TypeError(f"not a network stream: {type(stream).__name__}")
    return stream


def _refusal(error: object) -> ssl.SSLCertVerificationError | None:
    """The refused certificate among the causes of *error*."""
    while isinstance(error, BaseException):
        if isinstance(error, ssl.SSLCertVerificationError):
            return error
        error = error.__cause__
    return None
