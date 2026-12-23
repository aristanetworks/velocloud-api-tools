"""Testing helpers for pyvelo and its dependents.

``ModuleStore``, ``MockVcoClient`` and ``MockVcoClientFactory``.
"""

from pyvelo.testing.answers import (
    ANSWERS,
    ERRORS,
    ErrorAnswer,
    Rewrite,
    RpcError,
    stored_as,
)
from pyvelo.testing.fixtures import (
    FakeEdge,
    FakeSegment,
    FakeSegmentData,
    MockVcoClientFactory,
    SegmentSpec,
    make_module_json,
    make_network_service_resolver,
    make_segment_resolver,
    network_segment_wire,
)
from pyvelo.testing.jsonrpc import (
    make_error_response,
    make_jsonrpc_response,
    make_transport,
)
from pyvelo.testing.mock_client import (
    MockVcoClient,
)
from pyvelo.testing.module_store import (
    ModuleStore,
    StoreHook,
    as_stored,
    configuration_row,
    module_row,
    store_of,
)
from pyvelo.testing.object_store import ObjectStore

__all__ = [
    "ANSWERS",
    "ERRORS",
    "ErrorAnswer",
    "FakeEdge",
    "FakeSegment",
    "FakeSegmentData",
    "MockVcoClient",
    "MockVcoClientFactory",
    "ModuleStore",
    "ObjectStore",
    "Rewrite",
    "RpcError",
    "SegmentSpec",
    "StoreHook",
    "as_stored",
    "configuration_row",
    "make_error_response",
    "make_jsonrpc_response",
    "make_module_json",
    "make_network_service_resolver",
    "make_segment_resolver",
    "make_transport",
    "module_row",
    "network_segment_wire",
    "store_of",
    "stored_as",
]
