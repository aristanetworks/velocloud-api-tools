"""The root error class, and the errors that the core modules raise."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, cast, override

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pyvelo.core.path import Path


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


class UnboundError(VcoError):
    """Raised when a layer is asked for something that only its profile can give.

    The layer has no profile.

    A segment a layer lacks is asked for with no profile to copy it from, or an
    edge-layer value is asked to ``localize`` (copy the profile's value in)
    with no profile to copy from. The layer data has not been bound to a
    profile (see ``bind_profile`` and ``bind_layers``), which happens when it
    is built outside ``ConfigState``.
    """


class GroupOwnershipError(VcoError):
    """Raised by an edit that would leave a coupled group half inherited.

    The edit is of one member of the group.

    The members of a group (the stateful firewall's settings, its IPv6
    settings and its enabled flag, say) change ownership together: the UI does
    not recognize a group with some members local and the others inherited.
    ``group`` is the group's name and ``field`` the python name of the member
    the edit was made through. The message says to edit the group as a whole,
    and gives the patch that does the same.
    """

    group: str
    field: str

    def __init__(self, message: str, *, group: str, field: str) -> None:
        """The error with *message*, the *group*'s name and the *field* edited."""
        self.group = group
        self.field = field
        super().__init__(message)


class DetachedObjectError(VcoError):
    """Raised by an edit through an object that a write replaced.

    ``update_module`` raises it too, for a module an earlier write replaced.

    After a save the state holds the module as the VCO stored it, and after
    ``ConfigPipeline.revert`` the module as the VCO last gave it; after
    ``update_module`` the module it returned (or ``error.module``, after a
    write error) is that module. The object raising belongs to the module
    that was there before, which a write or a revert replaced. Take the object
    again from the module the state holds now. ``paths`` are where in the
    module such edits were found, when they were found by comparison; they may
    come from several modules, which the message names by their python names,
    a line each. A path names a field by its attribute; an item is named by
    what names it where the raiser holds the data, else by the key or the
    position the comparison found it at. An
    assignment or ``merge_patch`` through a replaced object names the object
    and leaves them empty, and so does the refusal of ``update_module`` to
    write a module an earlier ``update_module`` replaced. A ``merge_patch``,
    ``apply`` or ``assign_segment`` refused because the model holds a replaced
    object inside, put back as it is, names that object and sets ``paths`` to
    where it sits. Only ``update_module`` marks the module it is given;
    ``write_module`` does not.
    """

    paths: list[Path]

    def __init__(self, message: str, paths: Sequence[Path] = ()) -> None:
        """The error with *message* and the *paths* of the edits found by comparison."""
        self.paths = list(paths)
        super().__init__(message)
