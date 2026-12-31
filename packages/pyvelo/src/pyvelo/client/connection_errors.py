"""Why a VCO did not answer, as text that quotes nothing of the request."""

from typing import Final

import httpx2

_CLOSED: Final = "Server disconnected without sending a response."
"""What httpcore2 says of a connection that ended before an answer began."""


def no_answer(host: str) -> TimeoutError:
    """The error for a *host* that took too long."""
    return TimeoutError(f"{host} did not answer in time")


def host_of(url: httpx2.URL) -> str:
    """The host in *url*, with its port if it states one."""
    return url.netloc.decode("ascii")


def connection_error(host: str, error: httpx2.RequestError) -> OSError:
    """*error* of a request to *host*, without the request that it holds."""
    if isinstance(error, httpx2.TimeoutException):
        return no_answer(host)
    if isinstance(error, httpx2.ReadError | httpx2.WriteError) or str(error) == _CLOSED:
        return OSError(f"{host} closed the connection before it answered")
    # Any other text can quote a header, and so the cookie.
    connecting = isinstance(error, httpx2.ConnectError | httpx2.ProxyError)
    reason = str(error) if connecting else ""
    return OSError(f"{host}: {reason or type(error).__name__}")
