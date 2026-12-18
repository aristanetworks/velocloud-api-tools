"""The VCO versions each ``FrameReader`` read is available in."""

from collections.abc import Awaitable, Callable
from functools import reduce

from pyvelo.client.availability import method_availability
from pyvelo.core.versions import EVERY_VERSION, Availability
from pyvelo.frames.declarations import AnyReadDecl, declaration_of
from pyvelo.frames.frame import Frame


class ArgumentDependentReadError(LookupError):
    """A read whose VCO methods depend on its arguments has no one availability."""


def read_availability(decl: AnyReadDecl) -> Availability:
    """The VCO versions with every method the read *decl* calls.

    Raises ArgumentDependentReadError for a read that picks its methods by its
    arguments.
    """
    if decl.calls.by_arguments:
        raise ArgumentDependentReadError(
            f"the read calls some of {decl.calls.methods} by its arguments"
        )
    found = (method_availability(method) for method in decl.calls.methods)
    return reduce(Availability.overlap, found, EVERY_VERSION)


def reader_availability(read: Callable[..., Awaitable[Frame]]) -> Availability:
    """The VCO versions with *read*, a declared ``FrameReader`` method."""
    decl = declaration_of(read)
    if decl is None:
        raise LookupError(f"{read.__name__} is not a declared read")
    return read_availability(decl)
