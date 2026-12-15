"""Shared SDK test fixtures.

JSON-RPC response builders, mock VCO client, segment resolver factory.
"""

import os
from typing import cast

import pytest
from hypothesis import settings
from pyvelo.testing import (
    FakeEdge,
    FakeSegment,
    FakeSegmentData,
    make_jsonrpc_response,
    make_transport,
    mock_vco_client_factory,
)
from pyvelo.testing import make_segment_resolver as _make_segment_resolver

from ._type_support import (
    JsonRpcResponseFactory,
    MockVcoClientFactory,
    SegmentResolverFactory,
)

__all__ = [
    "FakeEdge",
    "FakeSegment",
    "FakeSegmentData",
    "make_jsonrpc_response",
    "make_transport",
]


settings.register_profile("deep", max_examples=500, deadline=None)
if os.environ.get("HYPOTHESIS_PROFILE") == "deep":
    settings.load_profile("deep")


@pytest.fixture
def json_rpc_response() -> JsonRpcResponseFactory:
    """Factory fixture for JSON-RPC responses."""
    return cast("JsonRpcResponseFactory", make_jsonrpc_response)


@pytest.fixture
def make_segment_resolver() -> SegmentResolverFactory:
    """Factory fixture for building SegmentResolver from fake segment dicts."""
    return cast("SegmentResolverFactory", _make_segment_resolver)


@pytest.fixture
async def mock_vco_client() -> MockVcoClientFactory:
    """Factory that creates a VcoClient backed by a MockTransport."""
    return cast("MockVcoClientFactory", mock_vco_client_factory())


_SUMMARY: list[str] = []
_OVER_BUDGET: list[str] = []


def _budget() -> float | None:
    seconds = os.environ.get("PYVELO_TEST_BUDGET")
    return float(seconds) if seconds else None


def pytest_runtest_logreport(report: pytest.TestReport) -> None:
    budget = _budget()
    if budget is not None and report.when == "call" and report.duration > budget:
        _OVER_BUDGET.append(f"{report.duration:.1f}s {report.nodeid}")


def pytest_sessionfinish(session: pytest.Session) -> None:
    if getattr(session.config, "workeroutput", None) is not None:
        return
    budget = _budget()
    if _OVER_BUDGET and budget is not None:
        _SUMMARY.append(f"over the {budget:g}s budget per test:")
        _SUMMARY.extend(f"  {line}" for line in sorted(_OVER_BUDGET, reverse=True))
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


def pytest_terminal_summary(terminalreporter: pytest.TerminalReporter) -> None:
    for line in _SUMMARY:
        terminalreporter.write_line(line)
