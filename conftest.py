"""Configure pytest before it creates a distributed session."""

from collections.abc import Generator
from typing import cast

import pytest
from _pytest.mark import MarkMatcher
from _pytest.mark.expression import Expression

# All live modules use the session loop. Individual cases may write or be parametrized.
_LIVE_MARKS = (
    pytest.mark.integration.mark,
    pytest.mark.asyncio(loop_scope="session").mark,
)
_LIVE_WRITE_MARKS = ((), (pytest.mark.live_write.mark,))
_LIVE_PARAMETRIZE_MARKS = ((), (pytest.mark.parametrize.mark,))


@pytest.hookimpl(wrapper=True)
def pytest_cmdline_main(
    config: pytest.Config,
) -> Generator[None, int | None, int | None]:
    """Set the worker count before xdist resolves it and creates gateways."""
    selection = cast("str", config.getoption("markexpr"))
    if not selection or _selects_live(selection):
        # Each worker would have its own rate limit and write to the same lab.
        config.option.numprocesses = 0
    return (yield)


def _selects_live(selection: str) -> bool:
    try:
        expression = Expression.compile(selection)
    except SyntaxError:
        # Pytest will report the invalid marker expression.
        return False
    return any(
        expression.evaluate(MarkMatcher.from_markers(_LIVE_MARKS + write + parametrize))
        for write in _LIVE_WRITE_MARKS
        for parametrize in _LIVE_PARAMETRIZE_MARKS
    )
