"""What a command does before it uses a saved token or asks for a secret."""

import os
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


class KnownHost(NamedTuple):
    """A VCO as the tokens file has it, before it is contacted."""

    host: str
    path: Path
    """The tokens file."""
    kept: VcoTokens
    """What the file has for the host."""

    def opened(self, *, trust: str | None) -> "Opening":
        """The host with its certificate, for which *trust* is the fingerprint given."""
        certificate = accepted_certificate(
            self.host, saved=self.kept.certificate, given=trust
        )
        return Opening(self.host, self.path, certificate)


class Opening(NamedTuple):
    """What a command that contacts a VCO knows before it asks for a secret."""

    host: str
    path: Path
    certificate: str | None
    """The one certificate to accept, as PEM; None for normal checking."""


def looked_up(host: str, *, changes: bool = True) -> KnownHost:
    """*host* as typed in the tokens file, which must be writable if it *changes*."""
    name = vco_host(host)
    path = tokens_path(os.environ)
    if changes:
        prove_changeable(path)
    return KnownHost(name, path, read_tokens(path).kept_for(name))
