from collections.abc import Callable, Iterator
from typing import Any, cast

import pytest
from pyvelo.engine import layers
from pyvelo.engine.configuration import edge_profile
from pyvelo.engine.document import Context, DocumentError, read_document
from pyvelo.engine.json import ABSENT, Json, is_dict
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, Field, List, Object, schema_of
from segment_helpers import GLOBAL
from ui_bases import ui_module

_MODULES = ("deviceSettings", "firewall", "QOS")


_SEGMENT = GLOBAL[1]


def _sections(obj: Object, at: tuple[str, ...]) -> Iterator[tuple[str, ...]]:
    for named in obj.fields:
        here = (*at, named.wire)
        node = named.node
        if layers.kind(named) == "inheritable":
            yield here
        elif isinstance(node, Object):
            yield from _sections(node, here)
        elif named.wire == "segments" and isinstance(node, List):
            assert isinstance(node.item, Object)
            yield from _sections(node.item, (*here, _SEGMENT))


def _field(obj: Object, path: tuple[str, ...]) -> Field:
    found = next(f for f in obj.fields if f.wire == path[0])
    rest = path[1:]
    if not rest:
        return found
    node = found.node
    if isinstance(node, List):
        node, rest = node.item, rest[1:]
    assert isinstance(node, Object)
    return _field(node, rest)


def _at(value: Any, path: tuple[str, ...]) -> Any:
    for step in path:
        if isinstance(value, list):
            value = next(
                (i for i in value if _at(i, ("segment", "name")) == step), None
            )
        else:
            value = value.get(step) if is_dict(value) else None
    return value


def _nest(path: tuple[str, ...], value: Json) -> Json:
    for step in reversed(path):
        value = {step: value}
    return value


def _inheriting(named: Field, stored: dict[str, Any], path: tuple[str, ...]) -> Json:
    *above, last = path
    holder = _at(stored, tuple(above)) if above else stored
    section = ABSENT if holder is None else holder.get(last, ABSENT)
    key = layers.flag_key(named)
    if holder is not None and layers.runs_local(named, section):
        if key is None or layers.inherit_removes(named):
            del holder[last]
        else:
            holder[last] = {**cast("dict[str, Json]", section), key: False}
        section = holder.get(last, ABSENT)
    assert not layers.runs_local(named, section)
    return stored


def _refusal(read: Callable[[], object]) -> str | None:
    try:
        _ = read()
    except DocumentError as error:
        return error.rule
    return None


_CASES = [
    (module, path)
    for module in _MODULES
    for path in _sections(schema_of(MODULE_ROOTS[module]), ())
]


def test_every_module_has_an_inheritable_section_to_take_over() -> None:
    assert {module for module, _ in _CASES} >= {"deviceSettings", "firewall"}
    assert {
        ("deviceSettings", ("segments", _SEGMENT, "bfd")),
        ("deviceSettings", ("segments", _SEGMENT, "nat", "rules")),
        ("QOS", ("segments", _SEGMENT, "cosMapping")),
    } <= set(_CASES)


@pytest.mark.parametrize(("module", "path"), _CASES, ids=str)
def test_a_partial_take_over_of_an_inheriting_section_reads_with_a_profile(
    module: str, path: tuple[str, ...]
) -> None:
    root = schema_of(MODULE_ROOTS[module])
    named = _field(root, path)
    stored = _inheriting(named, ui_module(module, layer="edge"), path)
    key = layers.flag_key(named)
    partial: Json = {} if key is None else {key: True}
    profile = edge_profile(module, ui_module(module), None)
    ctx = Context(Scope("edge", module), profile=profile)
    document = _nest(path, partial)
    refused = _refusal(lambda: read_document(root, document, stored, ctx=ctx))
    assert refused != "profile_needed"
