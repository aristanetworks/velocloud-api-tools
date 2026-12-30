"""JSON values, the absent marker, and the equality and copy helpers over them."""

from collections.abc import Callable, Iterator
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


def map_scalars(
    value: Json, change: Callable[[JsonPath, JsonScalar], Json], *, at: JsonPath = ()
) -> Json:
    """A copy of *value*, which lies at *at*, with each scalar as *change* gives it."""
    if is_dict(value):
        return {
            key: map_scalars(item, change, at=(*at, key)) for key, item in value.items()
        }
    if is_list(value):
        return [
            map_scalars(item, change, at=(*at, position))
            for position, item in enumerate(value)
        ]
    return change(at, value)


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
