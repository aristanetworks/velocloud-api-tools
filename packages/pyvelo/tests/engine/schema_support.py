from collections.abc import Callable, Iterator

from pydantic import BaseModel
from pydantic.fields import FieldInfo
from pyvelo.core.fields import (
    get_fixed_list,
    get_hub_role,
    get_name_of,
    get_normalizer,
    get_owns_ref,
    get_provides,
    get_ref_only,
    get_refers_to,
    get_resolvable,
    has_override_flag,
    is_edge_local,
    is_new_item_id,
    is_secret,
    is_server_owned,
)
from pyvelo.engine.annotations import (
    FixedList,
    HubRole,
    LegacyEdgeLocal,
    LegacyNormalizer,
    LegacyOverrideFlag,
    Names,
    NewItemId,
    Provides,
    RefersTo,
    RefRow,
    Secret,
    ServerOwned,
)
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


MARKER_READERS: tuple[tuple[Callable[[FieldInfo], object], type], ...] = (
    (is_server_owned, ServerOwned),
    (is_new_item_id, NewItemId),
    (is_secret, Secret),
    (get_fixed_list, FixedList),
    (get_refers_to, RefersTo),
    (get_provides, Provides),
    (get_owns_ref, RefRow),
    (get_ref_only, RefRow),
    (get_hub_role, HubRole),
    (get_resolvable, Names),
    (get_name_of, Names),
    (has_override_flag, LegacyOverrideFlag),
    (is_edge_local, LegacyEdgeLocal),
    (get_normalizer, LegacyNormalizer),
)
