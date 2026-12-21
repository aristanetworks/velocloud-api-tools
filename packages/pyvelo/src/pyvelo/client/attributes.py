"""What an operation's request and response models cannot say about it."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Final, Literal, Protocol

type DataKind = Literal[
    "inventory",
    "configuration",
    "status",
    "metrics",
    "series",
    "events",
    "catalog",
    "access",
    "action",
]
type Effect = Literal["read", "create", "update", "delete", "action", "dynamic"]


@dataclass(frozen=True, slots=True, kw_only=True)
class OperationAttributes:
    """The kind of data an operation handles and its effect on the VCO."""

    kind: DataKind
    effect: Effect
    """Whether a read-only client may send it: only ``read`` may."""


def read(kind: DataKind) -> OperationAttributes:
    """Describe a read of *kind* data."""
    return OperationAttributes(kind=kind, effect="read")


HELPER_ATTRIBUTES: Final = "__pyvelo_helper__"
"""The function attribute that holds a helper's ``OperationAttributes``."""


class _Decorator(Protocol):
    def __call__[F: Callable[..., object]](self, fn: F, /) -> F: ...


def helper(attributes: OperationAttributes) -> _Decorator:
    """Describe a public method that is not itself a declared VCO operation."""

    def decorate[F: Callable[..., object]](fn: F) -> F:
        vars(fn)[HELPER_ATTRIBUTES] = attributes
        return fn

    return decorate
