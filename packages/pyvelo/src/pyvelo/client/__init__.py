"""VeloCloud API client."""

from pyvelo.client._event_pages import PageFault
from pyvelo.client._event_poll import EventBatch, EventRecoveryError
from pyvelo.client._event_slices import (
    EnterpriseEvents,
    ReadFailed,
    UnresolvedRange,
    Unverified,
)
from pyvelo.client.auth import VcoAuth
from pyvelo.client.availability import method_availability, parse_vco_version
from pyvelo.client.credentials import get_vco_credentials
from pyvelo.client.enterprise_client import EnterpriseClient
from pyvelo.client.exceptions import (
    ConfigConflictError,
    NotForOneEnterpriseError,
    OtherEnterpriseNamedError,
    StreamCursorError,
    VcoApiError,
    VcoClientNotInitializedError,
    VcoCredentialsError,
    VcoEmptyResultError,
    VcoHiddenSecretError,
    VcoHttpError,
    VcoNothingChangedError,
    VcoOperationError,
    VcoRateLimitError,
    VcoReadOnlyError,
    VcoScanBudgetError,
    VcoUnconfirmedError,
    VcoWebSocketConnectionError,
    VcoWebSocketDisconnectedError,
    VcoWebSocketError,
    VcoWebSocketTimeoutError,
    VcoWebSocketValidationError,
)
from pyvelo.client.filters.spec import FilterError
from pyvelo.client.paged import Collected, Paged
from pyvelo.client.protocol import (
    Exchange,
    ExchangeHook,
    VcoClientProtocol,
    make_file_dump_hook,
)
from pyvelo.client.request_observation import RequestObservation, RequestObserver
from pyvelo.client.vco_client import VcoClient
from pyvelo.client.websocket import PendingDiagnostic, VcoWebSocket
from pyvelo.core.errors import (
    VcoError,
)

__all__ = [
    "Collected",
    "ConfigConflictError",
    "EnterpriseClient",
    "EnterpriseEvents",
    "EventBatch",
    "EventRecoveryError",
    "Exchange",
    "ExchangeHook",
    "FilterError",
    "NotForOneEnterpriseError",
    "OtherEnterpriseNamedError",
    "PageFault",
    "Paged",
    "PendingDiagnostic",
    "ReadFailed",
    "RequestObservation",
    "RequestObserver",
    "StreamCursorError",
    "UnresolvedRange",
    "Unverified",
    "VcoApiError",
    "VcoAuth",
    "VcoClient",
    "VcoClientNotInitializedError",
    "VcoClientProtocol",
    "VcoCredentialsError",
    "VcoEmptyResultError",
    "VcoError",
    "VcoHiddenSecretError",
    "VcoHttpError",
    "VcoNothingChangedError",
    "VcoOperationError",
    "VcoRateLimitError",
    "VcoReadOnlyError",
    "VcoScanBudgetError",
    "VcoUnconfirmedError",
    "VcoWebSocket",
    "VcoWebSocketConnectionError",
    "VcoWebSocketDisconnectedError",
    "VcoWebSocketError",
    "VcoWebSocketTimeoutError",
    "VcoWebSocketValidationError",
    "get_vco_credentials",
    "make_file_dump_hook",
    "method_availability",
    "parse_vco_version",
]
