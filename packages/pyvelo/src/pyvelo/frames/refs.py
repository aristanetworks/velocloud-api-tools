"""Typed read inputs: which entity each ID argument of a ``FrameReader`` read names."""

from __future__ import annotations

import inspect
import types
import typing
import uuid
from dataclasses import dataclass
from typing import Annotated, get_args, get_origin

from pyvelo.client.schemas.metrics import LinkPair
from pyvelo.client.schemas.monitoring import NniIdentifier

if typing.TYPE_CHECKING:
    from collections.abc import Callable

    from pyvelo.frames.meta import FrameEntity


@dataclass(frozen=True)
class Identifies:
    """Annotated marker: the argument holds IDs of *entity*."""

    entity: FrameEntity


@dataclass(frozen=True)
class Identified:
    """The entity an argument names, and whether it takes a list of them."""

    entity: FrameEntity
    many: bool


type EdgeRef = Annotated[int, Identifies("edge")]
type GatewayRef = Annotated[int, Identifies("gateway")]
type LinkRef = Annotated[int, Identifies("link")]
type PeerRef = Annotated[uuid.UUID, Identifies("peer")]
type NsdRef = Annotated[uuid.UUID, Identifies("nsd")]
type EdgeLogicalIdRef = Annotated[str, Identifies("edge")]
type PathRef = Annotated[LinkPair, Identifies("path")]
type NniRef = Annotated[NniIdentifier, Identifies("nni")]


def _identified(annotation: object) -> Identified | None:
    if isinstance(annotation, typing.TypeAliasType):
        return _identified(annotation.__value__)
    origin = get_origin(annotation)
    if origin is Annotated:
        for marker in annotation.__metadata__:  # pyright: ignore[reportAttributeAccessIssue]  # Annotated alias
            if isinstance(marker, Identifies):
                return Identified(marker.entity, many=False)
        return None
    if origin is list:
        (item,) = get_args(annotation)
        inner = _identified(item)
        return None if inner is None else Identified(inner.entity, many=True)
    if origin is types.UnionType:
        found = [
            identified
            for member in get_args(annotation)
            if (identified := _identified(member)) is not None
        ]
        return found[0] if found else None
    return None


def read_inputs(method: Callable[..., object]) -> dict[str, Identified]:
    """The parameters of *method* that carry an ``Identifies`` marker, by name."""
    inputs: dict[str, Identified] = {}
    for name, parameter in inspect.signature(method).parameters.items():
        annotation = parameter.annotation
        if isinstance(annotation, str):
            try:
                annotation = eval(annotation, method.__globals__)  # noqa: S307  # postponed annotations
            except NameError:  # names imported only for type checking are never refs
                continue
        identified = _identified(annotation)
        if identified is not None:
            inputs[name] = identified
    return inputs
