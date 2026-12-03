from typing import Final, TypeIs, cast, final, override

type Json = None | bool | int | float | str | list[Json] | dict[str, Json]


@final
class Absent:
    __slots__ = ()

    @override
    def __repr__(self) -> str:
        return "ABSENT"

    def __bool__(self) -> bool:
        return False


ABSENT: Final = Absent()

type Value = Json | Absent


def is_list(value: object) -> TypeIs[list[Json]]:
    return isinstance(value, list)


def is_dict(value: object) -> TypeIs[dict[str, Json]]:
    return isinstance(value, dict)


def whole(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def same_json(a: object, b: object) -> bool:
    """Whether *a* and *b* are one JSON value, as a save compares them."""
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


def copy_json[V: Value](value: V) -> V:
    if is_list(value):
        return cast("V", [copy_json(item) for item in value])
    if is_dict(value):
        return cast("V", {key: copy_json(item) for key, item in value.items()})
    return value
