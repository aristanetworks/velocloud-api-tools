"""``VcoModel`` and ``Layered``: the base classes every model derives from."""

from typing import Generic

from .base import VcoModelBase
from .field_kind import L
from .layers import LayeredBase


class VcoModel(VcoModelBase):
    """The base of every VCO model."""


class Layered(VcoModel, LayeredBase[L], Generic[L]):  # noqa: UP046 (one shared constrained L, as a TypeVar)
    """Base of the models whose fields depend on the layer, as a ``VcoModel``."""
