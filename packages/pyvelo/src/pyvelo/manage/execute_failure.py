"""What became of a call that raised: judged once, for what is told and stored."""

from enum import Enum, auto
from http import HTTPStatus
from typing import Final

import httpx2

from pyvelo.client.exceptions import (
    ConfigConflictError,
    VcoHttpError,
    VcoOperationError,
    VcoRateLimitError,
)
from pyvelo.manage.bindings.calls.ids import CallRefusedError

_ANSWER_LOST: Final = (
    httpx2.ReadTimeout,
    httpx2.ReadError,
    httpx2.RemoteProtocolError,
    httpx2.WriteTimeout,
    httpx2.WriteError,
    httpx2.CloseError,
    httpx2.DecodingError,
)


class Fate(Enum):
    """What became of a call that raised."""

    UNSENT = auto()
    """It never left pyvelo."""
    REFUSED = auto()
    """The VCO refused it and did nothing."""
    ANSWER_LOST = auto()
    """It was sent and no answer came: the VCO may have applied it."""
    UNCLEAR = auto()
    """The answer does not say: the VCO may have applied it."""


def fate_of(error: Exception) -> Fate:
    """What became of the call that raised *error*."""
    match error:
        case VcoHttpError():
            failed = error.status_code >= HTTPStatus.INTERNAL_SERVER_ERROR
            return Fate.UNCLEAR if failed else Fate.REFUSED
        case VcoOperationError():
            return Fate.UNCLEAR if error.code is None else Fate.REFUSED
        case VcoRateLimitError() | ConfigConflictError() | CallRefusedError():
            return Fate.REFUSED
        case _:
            lost = isinstance(error, _ANSWER_LOST)
            return Fate.ANSWER_LOST if lost else Fate.UNSENT
