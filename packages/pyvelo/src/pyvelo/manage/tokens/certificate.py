"""Which certificate to accept from a VCO, as a person decides it."""

import asyncio
from typing import Final

import httpx2

from pyvelo.client.certificates import (
    ShownCertificate,
    only_certificate,
    refusal_of_accepted,
    same_fingerprint,
    untrusted_certificate,
)
from pyvelo.manage.exit_codes import FAILED
from pyvelo.manage.tokens.messages import (
    CommandEndedError,
    note,
    refusal,
    told,
)
from pyvelo.manage.tokens.vco.calls import CertificateCheck

_AGAIN: Final = "the command again"


def accepted_certificate(
    host: str, *, saved: str | None, given: str | None, again: str = _AGAIN
) -> str | None:
    """The one certificate to accept from *host*, as PEM; None for normal checking.

    *saved* is the one kept, *given* a fingerprint; a refusal says to run *again*.
    """
    try:
        return asyncio.run(_accepted(host, saved=saved, given=given, again=again))
    except OSError as error:
        raise CommandEndedError(FAILED, told(error)) from error
    except ImportError as error:
        raise CommandEndedError(FAILED, f"the proxy cannot be used: {error}") from error
    except (ValueError, httpx2.InvalidURL) as error:
        # Its text can quote the password of the proxy.
        raise CommandEndedError(
            FAILED,
            "the proxy cannot be used: HTTPS_PROXY or ALL_PROXY is not its address",
        ) from error


async def _accepted(
    host: str, *, saved: str | None, given: str | None, again: str
) -> str | None:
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
                again,
            )
    elif saved is None:
        raise _undecided(
            shown,
            f"the certificate of {host} is not one that normal checking accepts",
            again,
        )
    elif saved.split() != shown.pem.split():
        raise _undecided(
            shown,
            f"the certificate of {host} has changed since it was accepted",
            again,
        )
    reason = await refusal_of_accepted(host, shown.pem)
    if reason is not None:
        raise refusal(
            f"the certificate of {host} is the accepted one, but it cannot be used:"
            f" {reason}"
        )
    return shown.pem


def _undecided(shown: ShownCertificate, why: str, again: str) -> CommandEndedError:
    return refusal(
        f"{why}\n"
        f"its SHA-256 fingerprint is {shown.fingerprint}\n"
        "compare it with the one the VCO's administrator gives you, then run"
        f" {again} with\n"
        f"  --trust-certificate {shown.fingerprint}"
    )


def checking(certificate: str | None) -> CertificateCheck:
    """How a login or a client checks a VCO whose accepted *certificate* this is."""
    return True if certificate is None else only_certificate(certificate)
