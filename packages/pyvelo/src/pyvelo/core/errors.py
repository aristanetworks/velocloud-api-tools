"""``VcoError``, the root error class."""

from __future__ import annotations

from typing import Any, cast, override


def _rebuild_error(cls: type[VcoError], args: tuple[Any, ...]) -> VcoError:
    """Build an error of *cls* without calling its constructor.

    Its attributes arrive as state.
    """
    error = cls.__new__(cls)
    error.args = args
    return error


class VcoError(Exception):
    """Base exception for all pyvelo VCO client errors.

    An error is pickled and copied from its class, its ``args`` and its
    attributes (notes included), not by calling the constructor again: most
    constructors take more than the message, and ``args`` holds only the
    message. The attributes are the state of the rebuilt error, so one that
    refers back to the error is copied too. As with any exception,
    ``__cause__``, ``__context__`` and the traceback are not carried.
    """

    @override
    def __reduce__(self) -> tuple[Any, ...]:
        attributes = dict(self.__dict__)
        if "__notes__" in attributes:
            # A shallow copy must not add its notes to this error's list.
            attributes["__notes__"] = list(cast("list[str]", attributes["__notes__"]))
        return (_rebuild_error, (type(self), self.args), attributes)
