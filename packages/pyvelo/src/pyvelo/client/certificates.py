"""Certificates that normal checking refuses: shown to a person, accepted one by one."""

import asyncio
import hashlib
import ssl
from typing import Final, NamedTuple

import httpx2

_TIME_LIMIT: Final = 10.0


class ShownCertificate(NamedTuple):
    """The certificate a host presented."""

    pem: str
    fingerprint: str
    """Its SHA-256, as browsers and openssl show it: "AB:CD:…"."""


async def untrusted_certificate(host: str) -> ShownCertificate | None:
    """The certificate of *host* if the client refuses it, None if it is trusted.

    Raises `OSError` when *host* cannot be reached or does not answer in time.
    """
    try:
        async with asyncio.timeout(_TIME_LIMIT):
            try:
                _ = await _presented(host, httpx2.create_ssl_context())
            except ssl.SSLCertVerificationError:
                return _shown(await _presented(host, _unchecked()))
    except TimeoutError as error:
        raise TimeoutError(f"{host} did not answer in time") from error
    return None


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


def _unchecked() -> ssl.SSLContext:
    """A context for reading a refused certificate only: nothing is sent over it."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


async def _presented(host: str, context: ssl.SSLContext) -> bytes:
    """The certificate *host* presents in a handshake under *context*, as DER."""
    url = httpx2.URL(f"https://{host}")
    name = url.raw_host.decode("ascii")
    _, writer = await asyncio.open_connection(
        name, url.port or 443, ssl=context, happy_eyeballs_delay=0.25
    )
    try:
        connection: ssl.SSLObject = writer.get_extra_info("ssl_object")
        certificate = connection.getpeercert(binary_form=True)
    finally:
        # A plain close waits for the host to close its side too.
        writer.transport.abort()
        await writer.wait_closed()
    if certificate is None:
        raise ssl.SSLError(f"{host} presented no certificate")
    return certificate


def _shown(certificate: bytes) -> ShownCertificate:
    return ShownCertificate(
        ssl.DER_cert_to_PEM_cert(certificate),
        hashlib.sha256(certificate).digest().hex(":").upper(),
    )
