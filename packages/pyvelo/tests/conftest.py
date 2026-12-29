"""Shared SDK test fixtures.

JSON-RPC response builders, mock VCO client, segment resolver factory.
"""

import gc
from typing import cast

import pytest
from _pytest.mark.expression import Expression
from pyvelo.testing import (
    FakeEdge,
    FakeSegment,
    FakeSegmentData,
    MockVcoClientFactory,
    make_jsonrpc_response,
    make_transport,
)

from ._tls_support import Certificates, made_certificates
from ._type_support import JsonObject

__all__ = [
    "FakeEdge",
    "FakeSegment",
    "FakeSegmentData",
    "make_jsonrpc_response",
    "make_transport",
]


def pytest_xdist_auto_num_workers(config: pytest.Config) -> int | None:
    """No workers when the live tests are selected, so they run in one process.

    Each worker would connect its own client, each with its own rate limit, so
    together they could send the Orchestrator many times its limit.
    """
    selection = cast("str", config.getoption("markexpr"))
    if not selection:
        return 0
    expression = Expression.compile(selection)
    selects_live = expression.evaluate(lambda name, /, **_: name == "integration")
    return 0 if selects_live else None


def pytest_collection_finish() -> None:
    """Keep the garbage collector from scanning the collected tests again and again."""
    _ = gc.collect()
    gc.freeze()


@pytest.fixture
def sent() -> list[JsonObject]:
    return []


@pytest.fixture
async def mock_vco_client() -> MockVcoClientFactory:
    """Factory that creates a VcoClient backed by a MockTransport."""
    return MockVcoClientFactory()


@pytest.fixture(scope="session")
def certificates(tmp_path_factory: pytest.TempPathFactory) -> Certificates:
    return made_certificates(tmp_path_factory.mktemp("certificates"))
