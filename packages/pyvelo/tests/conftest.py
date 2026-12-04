"""Shared SDK test fixtures.

JSON-RPC response builders, mock VCO client, segment resolver factory.
"""

import os
from collections.abc import Generator, Iterator
from pathlib import Path as FilePath
from typing import Final, cast

import engine_save_parity
import hypothesis.internal.conjecture.engine as hypothesis_engine
import pytest
from _pytest.mark.expression import Expression
from engine_replay_support import Capture
from hypothesis import is_hypothesis_test
from pyvelo.core import VcoModel
from pyvelo.testing import (
    FakeEdge,
    FakeSegment,
    FakeSegmentData,
    make_jsonrpc_response,
    make_transport,
    mock_vco_client_factory,
)
from pyvelo.testing import make_segment_resolver as _make_segment_resolver

from . import sequence_agreement, target_parity
from ._type_support import (
    JsonRpcResponseFactory,
    MockVcoClientFactory,
    SegmentResolverFactory,
)
from .engine import laws

HYPOTHESIS_BUFFER: Final = 32 * 1024
if hypothesis_engine.BUFFER_SIZE not in (8 * 1024, HYPOTHESIS_BUFFER):
    raise RuntimeError("hypothesis changed BUFFER_SIZE; revisit HYPOTHESIS_BUFFER")
# A generated device settings document draws more than hypothesis's default cap.
hypothesis_engine.BUFFER_SIZE = HYPOTHESIS_BUFFER

__all__ = [
    "FakeEdge",
    "FakeSegment",
    "FakeSegmentData",
    "make_jsonrpc_response",
    "make_transport",
]

_CALL_PASSED = pytest.StashKey[bool]()

_PARITY_TESTS = "test_engine_save_parity"
_SLICE_TESTS = "test_engine_save"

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


def _selects(expression: Expression, marks: set[str]) -> bool:
    """Whether ``-m`` selects a test with these marks."""
    return expression.evaluate(lambda name, /, **_: name in marks)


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


def _stem(request: pytest.FixtureRequest) -> str:
    return cast("str", request.node.path.stem)


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item, call: pytest.CallInfo[None]
) -> Generator[None, pytest.TestReport, pytest.TestReport]:
    report = yield
    if call.when == "call":
        item.stash[_CALL_PASSED] = report.passed
    return report


@pytest.fixture(autouse=True)
def _target_parity(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> Iterator[None]:
    if (
        request.node.get_closest_marker("integration")
        or _stem(request) == _PARITY_TESTS
    ):
        yield
        return
    outcomes: list[tuple[str, target_parity.Outcome]] = []
    watched = target_parity.watched(VcoModel.merge_patch, outcomes)
    monkeypatch.setattr(VcoModel, "merge_patch", watched)
    yield
    if not request.node.stash.get(_CALL_PASSED, False):
        return
    nodeid: str = request.node.nodeid
    target_parity.record(nodeid, outcomes)


@pytest.fixture(autouse=True)
def _engine_save_parity(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> Iterator[None]:
    if request.node.get_closest_marker("integration") or _stem(request).startswith(
        _SLICE_TESTS
    ):
        yield
        return
    capture = Capture(request.node.nodeid)
    engine_save_parity.watch(capture, monkeypatch)
    yield
    if request.node.stash.get(_CALL_PASSED, False):
        engine_save_parity.finish(capture)
        unlisted = engine_save_parity.unlisted_of(capture.nodeid)
        if unlisted and not engine_save_parity.updating():
            pytest.fail("engine save parity: unlisted " + "; ".join(unlisted))


@pytest.fixture(autouse=True)
def _law_count(request: pytest.FixtureRequest) -> Iterator[None]:
    name = request.node.name
    if not (laws.LAW.match(name) and is_hypothesis_test(request.function)):
        yield
        return
    laws.start(request.node.nodeid)
    yield
    if laws.finish() == 0 and request.node.stash.get(_CALL_PASSED, False):
        pytest.fail(f"{name} judged no case")


def pytest_collection_finish(session: pytest.Session) -> None:
    target_parity.COLLECTED.update(item.nodeid for item in session.items)
    engine_save_parity.COLLECTED.update(item.nodeid for item in session.items)


def pytest_testnodedown(node: object, error: object) -> None:
    del error
    output = cast("dict[str, str]", getattr(node, "workeroutput", {}))
    text = output.get("target_parity")
    if text is not None:
        seen, ran, collected = target_parity.loads(text)
        target_parity.SEEN.extend(seen)
        target_parity.RAN.update(ran)
        target_parity.COLLECTED.update(collected)
    text = output.get("engine_save_parity")
    if text is not None:
        saves, collected = engine_save_parity.loads(text)
        engine_save_parity.SEEN.update(saves)
        engine_save_parity.COLLECTED.update(collected)
    text = output.get("sequence_agreement")
    if text is not None:
        sequence_agreement.SEEN.update(sequence_agreement.loads(text))
    text = output.get("law_counts")
    if text is not None:
        laws.COUNTS.update(laws.loads(text))


def _unfiltered(config: pytest.Config) -> bool:
    option = config.option
    return (
        config.args_source is pytest.Config.ArgsSource.TESTPATHS
        and not option.keyword
        and option.markexpr == "not integration and not slow"
        and not option.deselect
        and not getattr(option, "lf", False)
        and not getattr(option, "stepwise", False)
        and not getattr(option, "stepwise_skip", False)
    )


_STALE: list[str] = []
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
    output = cast(
        "dict[str, str] | None", getattr(session.config, "workeroutput", None)
    )
    if output is not None:
        output["target_parity"] = target_parity.dumps(
            target_parity.SEEN, target_parity.RAN, target_parity.COLLECTED
        )
        output["engine_save_parity"] = engine_save_parity.dumps(
            engine_save_parity.SEEN, engine_save_parity.COLLECTED
        )
        output["sequence_agreement"] = sequence_agreement.dumps(sequence_agreement.SEEN)
        output["law_counts"] = laws.dumps(laws.COUNTS)
        return
    unfiltered = _unfiltered(session.config)
    cache = session.config.rootpath / ".pytest_cache"
    if target_parity.updating() and target_parity.RAN:
        collected = target_parity.COLLECTED if unfiltered else None
        target_parity.write_golden(target_parity.RAN, collected)
    elif unfiltered:
        _STALE.extend(target_parity.stale(target_parity.COLLECTED))
    if target_parity.SEEN or target_parity.RAN or _STALE:
        ran = {} if target_parity.updating() else target_parity.RAN
        report = target_parity.report_of(
            target_parity.SEEN, ran, _STALE, unfiltered=unfiltered
        )
        target_parity.write_report(cache / "parity-report.json", report)
        line = target_parity.summary_line(
            "target parity",
            cast("dict[str, object]", report["counts"]),
            "parity-report.json",
        )
        if line is not None:
            _SUMMARY.append(line)
    if engine_save_parity.SEEN:
        if engine_save_parity.updating():
            collected = engine_save_parity.COLLECTED if unfiltered else None
            engine_save_parity.write_golden(engine_save_parity.SEEN, collected)
        stale_lines = (
            engine_save_parity.stale(engine_save_parity.COLLECTED) if unfiltered else []
        )
        saves = {} if engine_save_parity.updating() else engine_save_parity.SEEN
        report = engine_save_parity.report_of(saves, stale_lines, unfiltered=unfiltered)
        engine_save_parity.write_report(
            cache / "engine-save-parity-report.json", report
        )
        line = target_parity.summary_line(
            "engine save parity",
            cast("dict[str, object]", report["counts"]),
            "engine-save-parity-report.json",
        )
        if line is not None:
            _SUMMARY.append(line)
    _write_agreement(cache)
    _write_counts(cache)
    budget = _budget()
    if _OVER_BUDGET and budget is not None:
        _SUMMARY.append(f"over the {budget:g}s budget per test:")
        _SUMMARY.extend(f"  {line}" for line in sorted(_OVER_BUDGET, reverse=True))
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


def _write_counts(cache: FilePath) -> None:
    if laws.COUNTS:
        target_parity.write_report(cache / "law-counts.json", dict(laws.COUNTS))
        _SUMMARY.append(laws.summary_line(laws.COUNTS))


def _write_agreement(cache: FilePath) -> None:
    if sequence_agreement.SEEN:
        report = sequence_agreement.report_of(sequence_agreement.SEEN)
        target_parity.write_report(cache / "sequence-agreement-report.json", report)
        if report["pairs"]:
            _SUMMARY.append(sequence_agreement.summary_line(report))


def pytest_terminal_summary(terminalreporter: pytest.TerminalReporter) -> None:
    if target_parity.reporting():
        for line in target_parity.summary(target_parity.SEEN):
            terminalreporter.write_line(line)
    for line in _SUMMARY:
        terminalreporter.write_line(line)
