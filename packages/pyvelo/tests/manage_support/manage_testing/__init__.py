"""Testing helpers for pyvelo and its dependents.

``ModuleStore``, ``MockVcoClient`` and ``MockVcoClientFactory``.
"""

from manage_testing.answers import (
    ANSWERS,
    ERRORS,
    ErrorAnswer,
    Rewrite,
    RpcError,
    stored_as,
)
from manage_testing.fixtures import (
    MockVcoClientFactory,
    make_module_json,
)
from manage_testing.jsonrpc import (
    make_error_response,
    make_jsonrpc_response,
    make_transport,
)
from manage_testing.mock_client import (
    MockVcoClient,
)
from manage_testing.module_store import (
    ModuleStore,
    StoreHook,
    as_stored,
    configuration_row,
    module_row,
    store_of,
)
from manage_testing.object_store import ObjectStore

__all__ = [
    "ANSWERS",
    "ERRORS",
    "ErrorAnswer",
    "MockVcoClient",
    "MockVcoClientFactory",
    "ModuleStore",
    "ObjectStore",
    "Rewrite",
    "RpcError",
    "StoreHook",
    "as_stored",
    "configuration_row",
    "make_error_response",
    "make_jsonrpc_response",
    "make_module_json",
    "make_transport",
    "module_row",
    "store_of",
    "stored_as",
]
