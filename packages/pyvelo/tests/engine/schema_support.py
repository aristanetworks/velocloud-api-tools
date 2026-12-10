import dataclasses
from collections.abc import Callable, Iterator, Sequence

from pydantic import BaseModel
from pydantic.fields import FieldInfo
from pyvelo.core.fields import (
    get_fixed_list,
    get_hub_role,
    get_name_of,
    get_owns_ref,
    get_provides,
    get_ref_only,
    get_refers_to,
    get_resolvable,
    is_new_item_id,
    is_secret,
    is_server_owned,
)
from pyvelo.engine.annotations import (
    Annotation,
    FixedList,
    HubRole,
    Names,
    NewItemId,
    Provides,
    RefersTo,
    RefRow,
    Secret,
    ServerOwned,
)
from pyvelo.engine.json import Absent, Json
from pyvelo.engine.normalize import default_of
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.schema import (
    ROOTS,
    WRITTEN_ROOTS,
    ByValue,
    Field,
    Keyed,
    List,
    Map,
    Node,
    Object,
    Opaque,
    Positional,
    Scalar,
    Tag,
    Tuple,
    Union,
    Whole,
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


def stated_defaults(layer: Layer) -> list[tuple[Scope, Object, str, Json]]:
    scopes = [
        *((Scope(layer, module), (root,)) for module, root in WRITTEN_ROOTS.items()),
        (Scope(layer), ROOTS),
    ]
    found: list[tuple[Scope, Object, str, Json]] = []
    for scope, roots in scopes:
        for cls in reachable_classes(roots):
            obj = schema_of(cls)
            for field in obj.fields:
                default = default_of(field, scope)
                if not isinstance(default, Absent):
                    found.append((scope, obj, field.wire, default))
    return found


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
)


def _name(value: object) -> str:
    if isinstance(value, type):
        return f"{value.__module__}.{value.__qualname__}"
    return repr(value)


def _tag(tag: Tag | None) -> str:
    if tag is None:
        return "none"
    return "callable" if tag.field is None else f"field:{tag.field}"


def _identity(identity: object) -> str:
    match identity:
        case Keyed(
            key=key,
            alt=alt,
            label=label,
            fold_case=fold_case,
            renames=renames,
            lasting=lasting,
            alt_form=alt_form,
            optional=optional,
        ):
            form = "" if alt_form is None else f" alt_form={alt_form!r}"
            form += f" optional={list(optional)}" if optional else ""
            return (
                f"keyed{list(key)} alt={alt!r} label={label!r} fold_case={fold_case}"
                f" renames={renames} lasting={lasting}{form}"
            )
        case Positional(declared=declared):
            return f"positional declared={declared}"
        case ByValue():
            return "by_value"
        case Whole():
            return "whole"
        case _:
            return repr(identity)


def _node(node: Node) -> str:
    match node:
        case Scalar(types=types):
            text = f"Scalar({', '.join(_name(t) for t in types)})"
        case Opaque():
            text = "Opaque"
        case List(item=item, identity=identity, item_nullable=item_nullable):
            text = (
                f"List[{_node(item)}; {_identity(identity)}; "
                f"item_nullable={item_nullable}]"
            )
        case Tuple(items=items):
            text = f"Tuple[{', '.join(_node(i) for i in items)}]"
        case Map(key=key, value=value, value_nullable=value_nullable):
            text = (
                f"Map[{_node(key)} -> {_node(value)}; value_nullable={value_nullable}]"
            )
        case Union(variants=variants, tag=tag):
            names = ", ".join(_node(v) for v in variants)
            text = f"Union[{names}; tag={_tag(tag)}]"
        case Object(cls=cls):
            text = f"Object({cls.__module__}.{cls.__qualname__})"
    return text


def _value(value: object) -> str:
    if isinstance(value, type):
        return f"{value.__module__}.{value.__qualname__}"
    if callable(value):
        return value.__qualname__ if hasattr(value, "__qualname__") else repr(value)
    return repr(value)


def _annotation(annotation: Annotation) -> str:
    parts = ", ".join(
        f"{f.name}={_value(getattr(annotation, f.name))}"
        for f in dataclasses.fields(annotation)
        if f.compare
    )
    return f"{type(annotation).__name__}({parts})"


def _line(cls: type[BaseModel], field: Field) -> str:
    return " | ".join(
        (
            f"{cls.__module__}.{cls.__qualname__}.{field.attr}",
            f"wire={field.wire}",
            f"keys={list(field.keys)}",
            "required" if field.required else "optional",
            "nullable" if field.nullable else "non-null",
            _node(field.node),
            "[" + "; ".join(_annotation(a) for a in field.annotations) + "]",
        )
    )


def declaration_lines(roots: Sequence[type[BaseModel]]) -> list[str]:
    return sorted(
        _line(cls, field)
        for cls in reachable_classes(tuple(roots))
        for field in schema_of(cls).fields
    )


def fixed_list(f: Field | None) -> bool:
    return f is not None and f.annotation(FixedList) is not None


def editable_wires(f: Field | None) -> frozenset[str]:
    held = None if f is None else f.annotation(FixedList)
    if f is None or held is None or not isinstance(f.node, List):
        return frozenset()
    item = f.node.item
    if isinstance(item, Union):
        item = next((v for v in item.variants if isinstance(v, Object)), None)
    if not isinstance(item, Object):
        return frozenset()
    return frozenset(
        w for g in item.fields if g.attr in held.editable for w in (g.wire, *g.keys)
    )


def _children(node: Node) -> tuple[Node, ...]:
    match node:
        case List():
            return (node.item,)
        case Map():
            return (node.value,)
        case Tuple():
            return node.items
        case Union():
            return node.variants
        case _:
            return ()


def holds_fixed_list(node: Node, seen: frozenset[int] | None = None) -> bool:
    seen = seen or frozenset()
    if id(node) in seen:
        return False
    inner = seen | {id(node)}
    if isinstance(node, Object):
        return any(
            fixed_list(f) or holds_fixed_list(f.node, inner) for f in node.fields
        )
    return any(holds_fixed_list(child, inner) for child in _children(node))
