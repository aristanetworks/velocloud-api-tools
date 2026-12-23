from datetime import UTC, datetime

from pyvelo.core.base import aware_time
from pyvelo.core.narrowing import is_int, is_number


def test_is_int_refuses_bool_and_float() -> None:
    flag, whole = True, 3.0
    assert is_int(3)
    assert not is_int(flag)
    assert not is_int(whole)


def test_is_number_refuses_bool() -> None:
    flag = False
    assert is_number(3.5)
    assert is_number(3)
    assert not is_number(flag)


def test_aware_time_needs_an_offset() -> None:
    assert aware_time("2026-12-01T00:00:00Z") == datetime(2026, 12, 1, tzinfo=UTC)
    assert aware_time("2026-12-01T00:00:00") is None
    assert aware_time("not a time") is None
    assert aware_time(5) is None
