"""The client's errors, each a ``VcoError``.

An HTTP status, a JSON-RPC error, an empty result, a scan budget stop, the rate
limit, the WebSocket and the credentials; and that of a module update: a
stale version.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any, Final, Literal, cast

from pyvelo.core.errors import VcoError


class VcoClientNotInitializedError(VcoError):
    """Raised when the client is used without a connection."""

    def __init__(self) -> None:
        """The error, with a message that says to use the client in ``async with``."""
        super().__init__(
            "VcoClient is not connected. Use it inside "
            "`async with VcoClient(host, token) as client:`; the connection closes "
            "when that block ends, and a client built without a transport has none "
            "before it starts."
        )


class VcoReadOnlyError(VcoError):
    """Raised by a read-only client before it sends a method that can change state."""

    def __init__(self, method: str) -> None:
        """The error for the refused *method*."""
        self.method: str = method
        super().__init__(
            f"read-only client refused {method}: it can change VCO state; "
            "build the client with read_only=False to send it"
        )


class StreamCursorError(VcoError):
    """Raised for a stream cursor that cannot be read, or cannot be polled on a VCO."""


class VcoApiError(VcoError):
    """Raised when the VCO API returns a JSON-RPC error response."""

    def __init__(
        self,
        code: int,
        message: str,
        data: Any = None,
    ) -> None:
        """The JSON-RPC error's *code*, *message* and *data*.

        The message lists the VCO's validation errors and warnings in *data* a line
        each, and shows any other *data* as it is.
        """
        self.code: int = code
        self.message: str = message
        self.data: Any = data
        detail = f"VCO API error {code}: {message}"
        if data:
            if isinstance(data, dict):
                detail += _format_validation_data(data)
            else:
                detail += f" ({data})"
        super().__init__(detail)


class VcoEmptyResultError(VcoError):
    """Raised when the VCO API returns a null result."""

    def __init__(self, method: str | None = None) -> None:
        """The error for an empty result of *method*, which the message names."""
        self.method: str | None = method
        msg = "VCO API returned an empty result"
        if method:
            msg += f" for {method}"
        super().__init__(msg)


class VcoScanBudgetError(VcoError):
    """Raised when a read the scan budget stopped before its last page is awaited.

    A sorted read raises it from every reading mode, since it has no partial result.
    """

    def __init__(
        self,
        *,
        scanned: int,
        matched: int,
        scan_budget: int,
        sorted_read: bool = False,
    ) -> None:
        """The error for a read that stopped after *scanned* rows."""
        self.scanned: int = scanned
        self.matched: int = matched
        self.scan_budget: int = scan_budget
        self.sorted_read: bool = sorted_read
        advice = (
            "a sorted read has no partial result; use within(n) with n above "
            f"{scanned} to read more, or within(0) for no limit"
            if sorted_read
            else "use collect() for a partial result or within(0) to read everything"
        )
        super().__init__(
            f"read stopped after {scanned} VCO rows (scan budget {scan_budget}) "
            f"with {matched} items; {advice}"
        )


class VcoOperationError(VcoError):
    """Raised when a VCO operation returns an error in its result payload."""

    def __init__(
        self,
        operation: str,
        error: str,
        *,
        code: int | None = None,
        data: Any = None,
    ) -> None:
        """The failure of *operation* with the VCO's *error* text.

        *code* and *data* are the JSON-RPC error's, when the failure came as one; the
        message shows *data* as ``VcoApiError`` does.
        """
        self.operation: str = operation
        self.error: str = error
        self.code: int | None = code
        self.data: Any = data
        detail = f"{operation} failed: {error}"
        if data:
            if isinstance(data, dict):
                detail += _format_validation_data(data)
            else:
                detail += f" ({data})"
        super().__init__(detail)


def _format_validation_data(data: Mapping[str, object]) -> str:
    """The errors and warnings in *data* a line each, after all of it if one is odd."""
    errors, warnings = _listed(data, "error"), _listed(data, "warning")
    lines: list[str] = []
    for err in errors:
        path = f"{found}: " if (found := err.get("path")) else ""
        code = f"[{found}] " if (found := err.get("code")) else ""
        lines.append(f"  - {code}{path}{err.get('message', '')}")
    for warn in warnings:
        path, message = warn.get("path", ""), warn.get("message", "")
        lines.append(f"  - [warning] {path}: {message}")
    complete = all(
        not data.get(kind) or data[kind] == listed
        for kind, listed in (("error", errors), ("warning", warnings))
    )
    whole = "" if lines and complete else f" ({data})"
    return whole + "".join(f"\n{line}" for line in lines)


class VcoHttpError(VcoError):
    """Raised when the VCO returns a non-2xx HTTP response.

    ``body`` is the first 500 characters of the answer, which the message
    shows; ``text`` is all of it.
    """

    def __init__(self, status_code: int, body: str) -> None:
        """The error for HTTP *status_code*, with *body* the response's text."""
        self.status_code: int = status_code
        self.text: str = body
        self.body: str = body[:500]
        super().__init__(f"HTTP {status_code}: {self.body}")


class VcoRateLimitError(VcoError):
    """Raised when 429 retries are exhausted."""

    def __init__(self, attempts: int) -> None:
        """The error after *attempts* requests that were each answered 429."""
        self.attempts: int = attempts
        super().__init__(f"Rate limited: retries exhausted after {attempts} attempts")


class VcoWebSocketError(VcoError):
    """Raised when a WebSocket operation fails (connection, send, or receive)."""

    def __init__(self, message: str) -> None:
        """The error, with *message* kept as ``message`` too."""
        self.message: str = message
        super().__init__(message)


class VcoWebSocketConnectionError(VcoWebSocketError):
    """Raised when the WebSocket connection cannot be established.

    Covers handshake failures, upgrade errors, and malformed noop messages.
    """


class VcoWebSocketTimeoutError(VcoWebSocketError):
    """Raised when a WebSocket request or diagnostic times out."""

    def __init__(self, message: str, *, timeout: float) -> None:
        """The error, with the *timeout* that ran out, in seconds."""
        self.timeout: float = timeout
        super().__init__(message)


class VcoWebSocketDisconnectedError(VcoWebSocketError):
    """Raised when the WebSocket disconnects and reconnection fails."""


class VcoWebSocketValidationError(VcoWebSocketError):
    """Raised when the VCO rejects a WebSocket request due to a validation error.

    This is a permanent failure — retrying the same request will not succeed.
    """


class VcoUserTypeUnknownError(VcoError):
    """Raised when none of the user-type probe endpoints succeed."""

    def __init__(self) -> None:
        """The error, with a fixed message: every probe failed."""
        super().__init__("Unable to determine user type: all probes failed")


class VcoTokenOwnerError(VcoError):
    """Raised when the API token's owner cannot be found."""


class VcoTokenFormatError(VcoTokenOwnerError):
    """Raised when the client's token is no API token, or not a whole one."""


class VcoCredentialsError(VcoError):
    """Raised when VCO credentials cannot be loaded from the environment.

    Also raised for a token that is empty or that cannot be sent.
    """


class ConfigConflictError(VcoError):
    """Raised when a module update is refused because its version is stale.

    The module changed on the VCO after it was read. Read it again before
    another update.
    """

    module_id: int
    version: str
    detail: str
    skipped: bool
    """The VCO answered zero rows: it kept its data, but stored the refs sent.

    A firewall or business policy gets its address and service group references from
    the rules sent instead, even with no refs sent. The version moves too, and a
    profile's edges get the change all the same.
    """

    def __init__(
        self, module_id: int, version: str, detail: str, *, skipped: bool = False
    ) -> None:
        """The refusal of an update of module *module_id* at *version*."""
        self.module_id = module_id
        self.version = version
        self.detail = detail
        self.skipped = skipped
        super().__init__(
            f"Configuration module {module_id} changed since it was read "
            f"(version {version}): {detail}"
        )


_DEAD_TOKEN_CODE: Final = -32000
_DEAD_TOKEN_TEXTS: Final = frozenset(
    {
        "tokenError [api token invalid]",  # it was refreshed
        "tokenError [Invalid API Token]",  # it was revoked
        "tokenError [API Token has expired]",
    }
)


def is_dead_token(error: VcoOperationError) -> bool:
    """Whether *error* is the VCO refusing an API token that will never work again.

    That is one that was refreshed or revoked, or has expired. The end of a login's
    session is another error.
    """
    return error.code == _DEAD_TOKEN_CODE and error.error in _DEAD_TOKEN_TEXTS


_VALIDATION_ERROR_CODE: Final = -32003
_ENDED_TOKEN_MESSAGES: Final = frozenset(
    {"Token has already been Revoked", "Token record does not exist"}
)


def is_revoke_of_ended_token(error: VcoOperationError) -> bool:
    """Whether *error* refuses to revoke an API token because it works no more.

    It was revoked before, or the VCO has no record of it.
    """
    listed = _listed(cast("object", error.data), "error")
    return (
        error.code == _VALIDATION_ERROR_CODE
        and bool(listed)
        and listed[0].get("message") in _ENDED_TOKEN_MESSAGES
    )


PRECONDITION_FAILED: Final = "UPDATE_CONFIGURATION_MODULE_PRECONDITION_FAILED"
"""The code of the VCO's refusal of a stale module version, in
``error.data.error[]``."""


def _listed(
    data: object, kind: Literal["error", "warning"]
) -> list[Mapping[str, object]]:
    """The entries of ``error[]`` or ``warning[]`` in a JSON-RPC error's ``data``."""
    if not isinstance(data, Mapping):
        return []
    entries = cast("Mapping[str, object]", data).get(kind)
    if not isinstance(entries, list):
        return []
    return [
        cast("Mapping[str, object]", entry)
        for entry in cast("list[object]", entries)
        if isinstance(entry, Mapping)
    ]


def _lists_precondition(data: object) -> bool:
    """Whether a JSON-RPC error's ``data`` lists a ``PRECONDITION_FAILED`` entry.

    The entry is one of ``error[]`` with the code ``PRECONDITION_FAILED``.
    """
    return any(
        entry.get("code") == PRECONDITION_FAILED for entry in _listed(data, "error")
    )


def is_precondition_failure(error: VcoOperationError) -> bool:
    """Whether *error* is the VCO refusing a stale module version before it writes.

    A VCO with its conditional check on answers an update whose ``version`` is
    not the module's current one with a ``validationError`` whose data lists an
    error with the code ``PRECONDITION_FAILED``, and writes nothing.
    """
    return _lists_precondition(cast("object", error.data))


def is_precondition_answer(text: str) -> bool:
    """Whether *text* is a JSON-RPC answer carrying the precondition refusal.

    The same refusal as :func:`is_precondition_failure`, found in the body of
    an answer that came with a non-2xx HTTP status, and so was never parsed.
    False for text that is not JSON, is not an object, or has no ``error``
    object whose data lists the code.
    """
    try:
        answer = cast("object", json.loads(text))
    except ValueError:
        return False
    if not isinstance(answer, Mapping):
        return False
    error = cast("Mapping[str, object]", answer).get("error")
    if not isinstance(error, Mapping):
        return False
    return _lists_precondition(cast("Mapping[str, object]", error).get("data"))


def is_version_conflict(*, error: str | None, rows: int | None) -> bool:
    """Whether an update result means the module's version was stale.

    Observed against a live Orchestrator: an update that carries a version other
    than the module's current one (an older one, one never issued, one that is
    not a number) is answered with an ordinary result, ``{"rows": 0}``, with no
    error text: the data is kept, but the refs change as
    ``ConfigConflictError.skipped`` says, the version moves, and a profile's
    edges get the change. The current version answers ``{"rows": 1}``, also
    when the data is unchanged, so zero rows never means "nothing to change".
    A request without a version is never checked and writes unconditionally.
    That is a VCO with its conditional check off. With it on, a stale version gets
    no result: it is refused with the JSON-RPC
    ``validationError`` ``UPDATE_CONFIGURATION_MODULE_PRECONDITION_FAILED``
    (:func:`is_precondition_failure`). In a result, a conflict is zero rows with
    no error text, and nothing else.
    """
    return not error and rows == 0
