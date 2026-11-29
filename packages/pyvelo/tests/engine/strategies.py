import os
from typing import get_args

from hypothesis import HealthCheck, event, settings
from hypothesis import strategies as st
from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path, Step
from pyvelo.engine.schema import (
    ByValue,
    Field,
    Keyed,
    List,
    Map,
    Node,
    Object,
    Opaque,
    Scalar,
    Tuple,
    Union,
    Whole,
)
from pyvelo.engine.text import KeyScalar

from .conform import conforms
from .generate import Chooser, generate, opaque
from .mutate import MUTATIONS, edit

__all__ = [
    "MUTATIONS",
    "PROPERTY_SETTINGS",
    "conforms",
    "documents",
    "documents_and_edits",
    "edit",
    "edited",
    "generate",
    "key_scalars",
    "opaque_json",
    "paths",
    "raw_and_edits",
    "strip_extras",
    "values",
]

PROPERTY_SETTINGS = settings(
    deadline=None,
    max_examples=int(os.environ.get("HYPOTHESIS_MAX_EXAMPLES", "100")),
    suppress_health_check=[
        HealthCheck.data_too_large,
        HealthCheck.too_slow,
        HealthCheck.large_base_example,
    ],
)

type Option = st.SearchStrategy[tuple[Step, Node]]

_POSITIONS = st.integers(min_value=0, max_value=6)


def key_scalars() -> st.SearchStrategy[KeyScalar]:
    return st.one_of(
        st.text(),
        st.integers(),
        st.floats(allow_nan=False, allow_infinity=False),
        st.booleans(),
    )


def _keys(parts: int) -> st.SearchStrategy[KeyScalar | tuple[KeyScalar, ...]]:
    if parts == 1:
        return key_scalars()
    return st.tuples(*[key_scalars() for _ in range(parts)])


def _entry_keys(node: Map) -> st.SearchStrategy[str | int]:
    literals = [arg for t in node.key.types for arg in get_args(t)]
    if literals:
        return st.sampled_from(literals)
    if all(t is int for t in node.key.types):
        return st.integers()
    return st.text()


def _leaf(node: Node) -> bool:
    return isinstance(node, Scalar | Opaque) or (
        isinstance(node, List) and isinstance(node.identity, Whole)
    )


def _fields(fields: list[Field]) -> list[Option]:
    pairs = [(FieldStep(f.wire), f.node) for f in fields]
    deep = [pair for pair in pairs if not _leaf(pair[1])]
    if not pairs:
        return []
    return [st.sampled_from(pairs), *([st.sampled_from(deep)] * 6 if deep else [])]


def _positions(node: List | Tuple) -> list[Option]:
    if isinstance(node, Tuple):
        return [
            st.sampled_from([(AtStep(i), item) for i, item in enumerate(node.items)])
        ]
    if isinstance(node.identity, Whole):
        return []
    return [st.builds(lambda i: (AtStep(i), node.item), _POSITIONS)]


def _keyed(node: List) -> list[Option]:
    match node.identity:
        case Keyed(key=parts):
            keys = _keys(len(parts))
        case ByValue():
            keys = _keys(1)
        case _:
            return []
    return [st.builds(lambda k: (ItemStep(k), node.item), keys)]


def _list_options(node: List) -> list[Option]:
    return [*_keyed(node), *_positions(node)]


def _union_options(node: Union) -> list[Option]:
    fields: list[Field] = []
    seen: set[str] = set()
    for variant in node.variants:
        if isinstance(variant, Object):
            for field in variant.fields:
                if field.wire not in seen:
                    seen.add(field.wire)
                    fields.append(field)
    first = next((v for v in node.variants if isinstance(v, List | Tuple)), None)
    keyed = next(
        (
            v
            for v in node.variants
            if isinstance(v, List) and isinstance(v.identity, Keyed | ByValue)
        ),
        None,
    )
    return [
        *_fields(fields),
        *([] if first is None else _positions(first)),
        *([] if keyed is None else _keyed(keyed)),
    ]


def _options(node: Node) -> list[Option]:
    match node:
        case Object():
            return _fields(list(node.fields))
        case Union():
            return _union_options(node)
        case List():
            return _list_options(node)
        case Tuple():
            return _positions(node)
        case Map():
            return [st.builds(lambda k: (EntryStep(k), node.value), _entry_keys(node))]
        case Scalar() | Opaque():
            return []


@st.composite
def paths(draw: st.DrawFn, root: Object, max_depth: int = 8) -> Path:
    node: Node = root
    path = Path()
    for _ in range(max_depth):
        options = _options(node)
        if not options or draw(st.integers(min_value=0, max_value=15)) == 0:
            break
        step, node = draw(st.one_of(options))
        path = path.child(step)
    event(f"path depth {len(path.steps)}")
    return path


def opaque_json() -> st.SearchStrategy[Json]:
    return st.randoms(use_true_random=False).map(lambda rng: opaque(rng, 3))


def values(node: Node, *, max_depth: int = 6) -> st.SearchStrategy[Json]:
    return st.randoms(use_true_random=False).map(
        lambda rng: generate(node, rng, max_depth=max_depth)
    )


def documents(root: Object) -> st.SearchStrategy[Json]:
    return st.randoms(use_true_random=False).map(
        lambda rng: generate(root, rng, extras=True)
    )


def edited(root: Object, doc: Json) -> st.SearchStrategy[Json]:
    return st.randoms(use_true_random=False).map(lambda rng: edit(root, doc, rng))


def _document_and_edit(root: Object, rng: Chooser, max_depth: int) -> tuple[Json, Json]:
    doc = generate(root, rng, max_depth=max_depth, extras=True)
    return doc, edit(root, doc, rng)


def documents_and_edits(
    root: Object, *, max_depth: int = 6
) -> st.SearchStrategy[tuple[Json, Json]]:
    return st.randoms(use_true_random=False).map(
        lambda rng: _document_and_edit(root, rng, max_depth)
    )


def strip_extras(value: Json) -> Json:
    if is_dict(value):
        return {
            key: strip_extras(item)
            for key, item in value.items()
            if not key.startswith("__extra_")
        }
    if is_list(value):
        return [strip_extras(item) for item in value]
    return value


def _raw_and_edit(root: Object, rng: Chooser, max_depth: int) -> tuple[Json, Json]:
    raw = generate(root, rng, max_depth=max_depth, extras=True)
    return raw, edit(root, strip_extras(raw), rng)


def raw_and_edits(
    root: Object, *, max_depth: int = 6
) -> st.SearchStrategy[tuple[Json, Json]]:
    return st.randoms(use_true_random=False).map(
        lambda rng: _raw_and_edit(root, rng, max_depth)
    )
