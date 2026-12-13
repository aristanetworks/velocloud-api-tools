"""The errors pyvelo raises, each a ``VcoError``.

The client's: an HTTP status, a JSON-RPC error, an empty result, a scan budget
stop, the rate limit, the WebSocket and the credentials; then the module write
and layer errors.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any, Final, cast, override

from pyvelo.client.enums.configuration import python_module_name


def _rebuild_error(cls: type[VcoError], args: tuple[Any, ...]) -> VcoError:
    """Build an error of *cls* without calling its constructor.

    Its attributes arrive as state.
    """
    error = cls.__new__(cls)
    error.args = args
    return error


class VcoError(Exception):
    """Base exception for all pyvelo VCO client errors.

    An error is pickled and copied from its class, its ``args`` and its
    attributes (notes included), not by calling the constructor again: most
    constructors take more than the message, and ``args`` holds only the
    message. The attributes are the state of the rebuilt error, so one that
    refers back to the error is copied too. As with any exception,
    ``__cause__``, ``__context__`` and the traceback are not carried.
    """

    @override
    def __reduce__(self) -> tuple[Any, ...]:
        attributes = dict(self.__dict__)
        if "__notes__" in attributes:
            # A shallow copy must not add its notes to this error's list.
            attributes["__notes__"] = list(cast("list[str]", attributes["__notes__"]))
        return (_rebuild_error, (type(self), self.args), attributes)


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


def _format_validation_data(data: dict[str, Any]) -> str:
    """Format VCO validation error data for readable output."""
    errors = data.get("error", [])
    warnings = data.get("warning", [])
    if not errors and not warnings:
        return f" ({data})"

    parts: list[str] = []
    for err in errors:
        msg = err.get("message", "")
        path = err.get("path", "")
        err_code = err.get("code", "")
        parts.append(f"  - [{err_code}] {path}: {msg}")
    for warn in warnings:
        msg = warn.get("message", "")
        path = warn.get("path", "")
        parts.append(f"  - [warning] {path}: {msg}")
    if parts:
        return "\n" + "\n".join(parts)
    return f" ({data})"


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


class VcoCredentialsError(VcoError):
    """Raised when VCO credentials cannot be loaded from the environment.

    Also raised for a token that is empty or that cannot be sent.
    """


class HubListError(VcoError):
    """Raised when one module's plan would change a segment's hub lists.

    The plan would add a hub to them, or remove one.

    A hub in the ``vpn`` lists of a profile's segment (the hub list, the
    bridge list and the backhaul list) needs its role set on the hub's
    service, and a hub taken out needs it cleared. The pipeline does that as a
    step of the save; one module write cannot, so the VCO would list a hub no
    edge can use, or lose one's roles. ``segment`` is the segment's name (None
    when the error is about several), ``lists`` the paths of the lists whose
    members differ from the module as read, from the segment, in attribute
    names (``vpn.backhaul_edges``), ``hubs`` the
    names of the hubs added or removed, and ``edges`` the
    Edges (their IDs and names) that the change would leave with a hub they
    cannot use. The message says what happened and how to do it instead.
    """

    segment: str | None
    lists: tuple[str, ...]
    hubs: tuple[str, ...]
    edges: tuple[tuple[int, str], ...]

    def __init__(
        self,
        message: str,
        *,
        segment: str | None = None,
        lists: Sequence[str] = (),
        hubs: Sequence[str] = (),
        edges: Sequence[tuple[int, str]] = (),
    ) -> None:
        """The error with *message* and the segment, lists, hubs and Edges it names."""
        self.segment = segment
        self.lists = tuple(lists)
        self.hubs = tuple(hubs)
        self.edges = tuple(edges)
        super().__init__(message)


class VersionRequiredError(VcoError):
    """Raised for an update of a module that has no version; nothing was sent."""

    module_name: str

    def __init__(self, module_name: str) -> None:
        """The error for *module_name*, given by either of its names."""
        self.module_name = python_module_name(module_name)
        super().__init__(
            f"{self.module_name}: this module has no version, so the VCO cannot "
            "check that it still holds what was read: an update would overwrite "
            "whatever another writer stored since, and that change would be lost "
            "without a word. Nothing was sent. Every module the VCO stores has a "
            "version, so read the module again and redo the edit."
        )


class ConfigConflictError(VcoError):
    """Raised when the VCO refuses a module write because its version is stale."""

    module_id: int
    version: str
    detail: str

    def __init__(self, module_id: int, version: str, detail: str) -> None:
        """The refusal of the write of *module_id* at *version*, with *detail*."""
        self.module_id = module_id
        self.version = version
        self.detail = detail
        super().__init__(
            f"Configuration module {module_id} changed since it was read "
            f"(version {version}): {detail}"
        )


class LayerUnknownError(VcoError):
    """Raised by an update that was given no layer and answered with a firewall row.

    The update asked for the module row back.

    A firewall module is of the edge layer or the profile layer, and the row
    the VCO answers with does not say which; reading it as the wrong one would
    not raise. The update was sent and the VCO answered with the module's row,
    so the write is most likely stored. ``module_id`` is the row's ``id`` and
    ``answer`` the row as the VCO returned it, as JSON, so that nothing it said
    is lost. Read the module again, or call with ``level=ConfigContext.EDGE`` or
    ``level=ConfigContext.PROFILE``.
    """

    module_id: int | None
    answer: dict[str, object]

    def __init__(
        self, message: str, *, module_id: int | None, answer: dict[str, object]
    ) -> None:
        """The error with *message*, the row's *module_id* and the row as *answer*."""
        self.module_id = module_id
        self.answer = answer
        super().__init__(message)


PRECONDITION_FAILED: Final = "UPDATE_CONFIGURATION_MODULE_PRECONDITION_FAILED"
"""The code of the VCO's refusal of a stale module version, in
``error.data.error[]``."""


def _lists_precondition(data: object) -> bool:
    """Whether a JSON-RPC error's ``data`` lists a ``PRECONDITION_FAILED`` entry.

    The entry is one of ``error[]`` with the code ``PRECONDITION_FAILED``.
    """
    if not isinstance(data, Mapping):
        return False
    entries = cast("Mapping[str, object]", data).get("error")
    if not isinstance(entries, list):
        return False
    return any(
        isinstance(entry, Mapping)
        and cast("Mapping[str, object]", entry).get("code") == PRECONDITION_FAILED
        for entry in cast("list[object]", entries)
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
    error text, and nothing is written. The current version answers
    ``{"rows": 1}``, also when the data is unchanged, so zero rows never means
    "nothing to change". A request without a version is never checked and writes
    unconditionally. That is a VCO with its conditional check off. With it on,
    a stale version gets no result: it is refused with the JSON-RPC
    ``validationError`` ``UPDATE_CONFIGURATION_MODULE_PRECONDITION_FAILED``
    (:func:`is_precondition_failure`). In a result, a conflict is zero rows with
    no error text, and nothing else.
    """
    return not error and rows == 0
