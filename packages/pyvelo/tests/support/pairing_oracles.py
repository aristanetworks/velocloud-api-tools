from collections.abc import Iterable, Sequence

from pyvelo.engine.json import Json
from pyvelo.engine.pairing import (
    _CLOSE_DISTANCE,  # pyright: ignore[reportPrivateUsage] (the oracle mirrors pairing's internals)
    _CLOSE_LENGTH,  # pyright: ignore[reportPrivateUsage] (the oracle mirrors pairing's internals)
    _distance,  # pyright: ignore[reportPrivateUsage] (the oracle mirrors pairing's internals)
    _fold,  # pyright: ignore[reportPrivateUsage] (the oracle mirrors pairing's internals)
    _selector,  # pyright: ignore[reportPrivateUsage] (the oracle mirrors pairing's internals)
    selection,
)
from pyvelo.engine.places import Place, Scope


def close_names(name: str, names: Iterable[str]) -> tuple[str, ...]:
    wanted = _fold(name)
    return tuple(
        sorted(
            {
                other
                for other in names
                if other != name
                and (
                    (folded := _fold(other)) == wanted
                    or (
                        len(wanted) >= _CLOSE_LENGTH
                        and _distance(wanted, folded) <= _CLOSE_DISTANCE
                    )
                )
            }
        )
    )


def selector_of(place: Place, items: Sequence[Json], index: int, scope: Scope) -> str:
    return _selector(
        place, items, index, scope, lambda text: selection(place, items, text, scope)
    )
