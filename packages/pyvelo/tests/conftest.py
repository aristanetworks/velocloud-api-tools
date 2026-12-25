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

from ._type_support import JsonObject

__all__ = [
    "FakeEdge",
    "FakeSegment",
    "FakeSegmentData",
    "make_jsonrpc_response",
    "make_transport",
]

# The marks of a live test that only reads, and of one that writes.
_LIVE_MARKS = ({"integration"}, {"integration", "live_write"})


def pytest_xdist_auto_num_workers(config: pytest.Config) -> int | None:
    """No workers when the live tests are selected, so they run in one process.

    Each worker would connect its own client, each with its own rate limit, so
    together they could send the Orchestrator many times its limit. And the
    tests that write would write to the one enterprise at once.
    """
    selection = cast("str", config.getoption("markexpr"))
    if not selection:
        return 0
    expression = Expression.compile(selection)
    if any(_selects(expression, marks) for marks in _LIVE_MARKS):
        return 0
    return None


def pytest_collection_finish() -> None:
    """Keep the garbage collector from scanning the collected tests again and again."""
    _ = gc.collect()
    gc.freeze()


def _selects(expression: Expression, marks: set[str]) -> bool:
    """Whether ``-m`` selects a test with these marks."""
    return expression.evaluate(lambda name, /, **_: name in marks)


@pytest.fixture
def sent() -> list[JsonObject]:
    return []


@pytest.fixture
async def mock_vco_client() -> MockVcoClientFactory:
    """Factory that creates a VcoClient backed by a MockTransport."""
    return MockVcoClientFactory()
