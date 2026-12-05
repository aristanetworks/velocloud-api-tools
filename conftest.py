"""Configure pytest before it creates a distributed session."""

from collections.abc import Generator
from typing import cast

import pytest
from _pytest.mark.expression import Expression

# A live test may write, run on an asyncio loop, or be parametrized.
_LIVE_MARKS = ({"integration"}, {"integration", "live_write"})
_LIVE_EXTRA_MARKS = (set[str](), {"asyncio"}, {"asyncio", "parametrize"})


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
        _selects(expression, marks | extra)
        for marks in _LIVE_MARKS
        for extra in _LIVE_EXTRA_MARKS
    )


def _selects(expression: Expression, marks: set[str]) -> bool:
    """Whether ``-m`` selects a test with these marks."""
    return expression.evaluate(lambda name, /, **_: name in marks)
