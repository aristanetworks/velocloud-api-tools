from typing import Final, get_args

from pyvelo.manage.ownership import (
    Atomic,
    CreateOnly,
    Granular,
    KeyedMap,
    Ordered,
    Set,
    Shape,
    Tagged,
    is_shape,
)

SHAPES: Final = (
    Granular(),
    Atomic(),
    Tagged("mode"),
    KeyedMap(),
    Set(),
    Ordered("name"),
    CreateOnly(),
)


def test_is_shape_knows_every_shape_marker() -> None:
    assert {type(s) for s in SHAPES} == set(get_args(Shape.__value__))
    assert all(is_shape(s) for s in SHAPES)
    assert not is_shape(object())
