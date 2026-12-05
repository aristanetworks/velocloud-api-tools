"""Testing helpers for pyvelo and its dependents: ``ModuleStore``, ``MockVcoClient``."""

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
    make_jsonrpc_response,
    make_module_json,
    make_network_service_resolver,
    make_segment_resolver,
    make_transport,
    mock_vco_client_factory,
    network_segment_wire,
)
from pyvelo.testing.mock_client import (
    MockVcoClient,
    make_firewall_module,
    make_firewall_segment,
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
    "ModuleStore",
    "ObjectStore",
    "Rewrite",
    "RpcError",
    "StoreHook",
    "as_stored",
    "configuration_row",
    "make_firewall_module",
    "make_firewall_segment",
    "make_jsonrpc_response",
    "make_module_json",
    "make_network_service_resolver",
    "make_segment_resolver",
    "make_transport",
    "mock_vco_client_factory",
    "module_row",
    "network_segment_wire",
    "store_of",
    "stored_as",
]
