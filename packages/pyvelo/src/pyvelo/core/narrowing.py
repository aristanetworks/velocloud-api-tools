"""Checks that narrow an object to a list, a dict, an int or a number."""

from __future__ import annotations

from typing import (
    TypeIs,
)


def is_list(value: object) -> TypeIs[list[object]]:
    """Whether *value* is a list, narrowed to a list of ``object``."""
    return isinstance(value, list)


def is_dict(value: object) -> TypeIs[dict[object, object]]:
    """Whether *value* is a dict, narrowed to a dict of ``object`` keys and values."""
    return isinstance(value, dict)


def is_int(value: object) -> TypeIs[int]:
    """Whether *value* is an int and not a bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def is_number(value: object) -> TypeIs[int | float]:
    """Whether *value* is an int or float and not a bool."""
    return isinstance(value, int | float) and not isinstance(value, bool)
