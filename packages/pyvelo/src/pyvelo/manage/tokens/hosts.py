"""The names of VCOs, as the tokens file has them."""

import re
from typing import Final

import httpx2

from pyvelo.manage.tokens.messages import CommandEndedError, refusal

_HOST: Final = re.compile(r"([a-z0-9._-]+|\[[0-9a-f:.]+\])(:[0-9]+)?")
_DEFAULT_PORT: Final = 443
_LAST_PORT: Final = 65535
_LONGEST_NAME: Final = 253
_LONGEST_LABEL: Final = 63


def vco_host(text: str) -> str:
    """*text* as the tokens file names a VCO: in lowercase, with a port if it has one.

    Raises `CommandEndedError` when it is more than a name, or malformed.
    """
    name = _name_in(text, "HOST")
    if text.lower() not in (name, f"{name}:{_DEFAULT_PORT}"):
        raise _more_than_a_name("HOST", name)
    return name


def client_host(text: str, *, variable: str) -> str:
    """*text*, which *variable* has, as the tokens file names that VCO.

    What `VcoClient` can use as a host is accepted, such as one with a slash at its end.
    Raises `CommandEndedError` for any other.
    """
    name = _name_in(text, variable)
    if "://" in text or httpx2.URL(f"https://{text}").raw_path != b"/":
        raise _more_than_a_name(variable, name)
    return name


def _more_than_a_name(what: str, name: str) -> CommandEndedError:
    return refusal(
        f"{what} is the name of the VCO and nothing else; write it as {name}"
    )


def _name_in(text: str, what: str) -> str:
    """The name, with a port if it has one, in *text*, which can be a URL."""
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
            f"{what} is not the name of a VCO; write it like vco.example.net, or"
            " vco.example.net:8443 when it has a port"
        )
    return name


def _too_long(name: str) -> bool:
    """Whether DNS allows no name like *name*, which is then perhaps an API token."""
    name = name.removesuffix(".")
    return len(name) > _LONGEST_NAME or max(map(len, name.split("."))) > _LONGEST_LABEL
