from collections.abc import Iterator

from pydantic import BaseModel
from pyvelo.engine.schema import (
    List,
    Map,
    Node,
    Object,
    Tuple,
    Union,
    schema_of,
)


def _objects_in(node: Node) -> Iterator[Object]:
    match node:
        case Object():
            yield node
        case List(item=item):
            yield from _objects_in(item)
        case Map(value=value):
            yield from _objects_in(value)
        case Tuple(items=items):
            for item in items:
                yield from _objects_in(item)
        case Union(variants=variants):
            for variant in variants:
                yield from _objects_in(variant)
        case _:
            pass


def reachable_classes(roots: tuple[type[BaseModel], ...]) -> list[type[BaseModel]]:
    found: dict[type[BaseModel], None] = {}
    pending = [schema_of(root) for root in roots]
    while pending:
        current = pending.pop(0)
        if current.cls in found:
            continue
        found[current.cls] = None
        for field in current.fields:
            pending.extend(_objects_in(field.node))
    return list(found)
