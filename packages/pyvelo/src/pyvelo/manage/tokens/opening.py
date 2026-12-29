"""What a token command does before it asks for a secret."""

import os
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple

from pyvelo.manage.tokens.certificate import accepted_certificate
from pyvelo.manage.tokens.hosts import vco_host
from pyvelo.manage.tokens.saved.file import (
    VcoTokens,
    prove_changeable,
    read_tokens,
    tokens_path,
)


class Opening(NamedTuple):
    """What a command that contacts a VCO knows before it asks for a secret."""

    host: str
    path: Path
    certificate: str | None
    """The one certificate to accept, as PEM; None for normal checking."""
    kept: VcoTokens
    """What the file had for the host."""


def opened(
    host: str,
    *,
    trust: str | None,
    changes: bool = True,
    check: Callable[[str, VcoTokens], object] | None = None,
    again: str = "the command again",
) -> Opening:
    """The opening steps for *host* as typed: the tokens file, then the certificate.

    *trust* is the fingerprint given, *changes* whether the file will be changed.
    *check* gets the host and what is kept for it, and can refuse before any contact.
    *again* is what the user runs once a certificate is to be accepted.
    """
    name = vco_host(host)
    path = tokens_path(os.environ)
    if changes:
        prove_changeable(path)
    kept = read_tokens(path).kept_for(name)
    if check is not None:
        check(name, kept)
    certificate = accepted_certificate(
        name, saved=kept.certificate, given=trust, again=again
    )
    return Opening(name, path, certificate, kept)
