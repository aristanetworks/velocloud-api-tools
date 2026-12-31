"""JSON values, the absent marker, and how to walk, compare, change and merge them."""

from collections.abc import Callable, Iterator, Mapping
from itertools import zip_longest
from typing import Final, TypeIs, cast, final, override

type JsonScalar = None | bool | int | float | str
type Json = JsonScalar | list[Json] | dict[str, Json]
type JsonPath = tuple[str | int, ...]
"""Where a value lies in another: the object keys and list positions down to it."""


@final
class Absent:
    """The marker for a value that is not there, as distinct from null."""

    __slots__ = ()

    @override
    def __repr__(self) -> str:
        return "ABSENT"

    def __bool__(self) -> bool:
        """Absent is falsy."""
        return False


ABSENT: Final = Absent()

type Value = Json | Absent


def is_list(value: object) -> TypeIs[list[Json]]:
    """Whether *value* is a JSON array."""
    return isinstance(value, list)


def is_dict(value: object) -> TypeIs[dict[str, Json]]:
    """Whether *value* is a JSON object."""
    return isinstance(value, dict)


def dig(value: Json, *path: str) -> Json:
    """The value at *path* through nested objects; None where the path is absent."""
    for key in path:
        value = value.get(key) if is_dict(value) else None
    return value


def path_text(path: JsonPath, *, name: Callable[[str], str] = str) -> str:
    """*path* as text, such as ``rules[0].match``, each key as *name* writes it."""
    steps = [f"[{s}]" if isinstance(s, int) else f".{name(s)}" for s in path]
    return "".join(steps).removeprefix(".")


def whole(value: object) -> int | None:
    """*value* if it is an int and not a bool, else None."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def same_json(a: object, b: object) -> bool:
    """Whether *a* and *b* are the same JSON value.

    A boolean is the same only as an equal boolean: ``false`` is not ``0`` and
    ``true`` is not ``1``, as for the VCO, which converts neither into the
    other. Two numbers are the same when their values are (``1`` and ``1.0``):
    the VCO stores one number for both. Two lists are the same item by item,
    two objects key by key (any ``dict`` is an object, whatever its class);
    anything else is compared by ``==``. An object is the same as itself, as
    in Python's own equality of containers.
    """
    if a is b:
        return True
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if is_list(a) and is_list(b):
        return len(a) == len(b) and all(
            same_json(x, y) for x, y in zip(a, b, strict=True)
        )
    if is_dict(a) and is_dict(b):
        return a.keys() == b.keys() and all(same_json(a[k], b[k]) for k in a)
    return a == b


def json_nodes(value: Json, *, at: JsonPath = ()) -> Iterator[tuple[JsonPath, Json]]:
    """*value*, which lies at *at*, and all in it with its path, containers first."""
    yield at, value
    if is_dict(value):
        for key, item in value.items():
            yield from json_nodes(item, at=(*at, key))
    elif is_list(value):
        for position, item in enumerate(value):
            yield from json_nodes(item, at=(*at, position))


def json_leaves(value: Json, *, at: JsonPath = ()) -> Iterator[tuple[JsonPath, Json]]:
    """Each scalar and empty container in *value*, which lies at *at*, with its path."""
    return (
        (path, node)
        for path, node in json_nodes(value, at=at)
        if not (node and (is_dict(node) or is_list(node)))
    )


def json_strings(value: Json) -> Iterator[str]:
    """Every string value inside *value*; object keys are not values."""
    return (leaf for _, leaf in json_leaves(value) if isinstance(leaf, str))


def json_pairs(
    a: Value, b: Value, *, at: JsonPath = ()
) -> Iterator[tuple[JsonPath, Value, Value]]:
    """*a* and *b*, which lie at *at*, and all in them side by side, containers first.

    ABSENT stands for what one side lacks. What is in a container is paired only
    where the other side holds one of the same kind.
    """
    yield at, a, b
    if is_dict(a) and is_dict(b):
        for key in {**a, **b}:
            yield from json_pairs(a.get(key, ABSENT), b.get(key, ABSENT), at=(*at, key))
    elif is_list(a) and is_list(b):
        for position, (one, other) in enumerate(zip_longest(a, b, fillvalue=ABSENT)):
            yield from json_pairs(one, other, at=(*at, position))


def map_nodes(
    value: Json, change: Callable[[JsonPath, Json], Json], *, at: JsonPath = ()
) -> Json:
    """A copy of *value*, which lies at *at*, with each value as *change* gives it.

    *change* is given a container with what is in it already changed.
    """
    if is_dict(value):
        value = {
            key: map_nodes(item, change, at=(*at, key)) for key, item in value.items()
        }
    elif is_list(value):
        value = [
            map_nodes(item, change, at=(*at, position))
            for position, item in enumerate(value)
        ]
    return change(at, value)


def map_scalars(
    value: Json, change: Callable[[JsonPath, JsonScalar], Json], *, at: JsonPath = ()
) -> Json:
    """A copy of *value*, which lies at *at*, with each scalar as *change* gives it."""

    def changed(path: JsonPath, node: Json) -> Json:
        return node if is_dict(node) or is_list(node) else change(path, node)

    return map_nodes(value, changed, at=at)


def merged(
    top: Mapping[str, Json], base: Mapping[str, Json], *, only_base_keys: bool = False
) -> dict[str, Json]:
    """A copy of *top* with each key that only *base* has added from *base*.

    Two objects at one key are merged the same way. Of any other two values, lists
    too, *top*'s is taken whole. *only_base_keys* leaves out what *base* lacks.
    """
    result: dict[str, Json] = {}
    for key in base if only_base_keys else {**top, **base}:
        value = top[key] if key in top else base[key]
        below = base.get(key)
        result[key] = (
            merged(value, below, only_base_keys=only_base_keys)
            if is_dict(value) and is_dict(below)
            else copy_json(value)
        )
    return result


def copy_json[V: Value](value: V, copies: dict[int, Json] | None = None) -> V:
    """A deep copy; *copies*, if given, maps each copied container's id to its copy."""
    if copies is None:
        return cast("V", _copy(value)) if is_list(value) or is_dict(value) else value
    made: Json
    if is_list(value):
        made = [copy_json(item, copies) for item in value]
    elif is_dict(value):
        made = {key: copy_json(item, copies) for key, item in value.items()}
    else:
        return value
    copies[id(value)] = made
    return cast("V", made)


def _copy(value: Json) -> Json:
    if isinstance(value, dict):
        return {key: _copy(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_copy(item) for item in value]
    return value
