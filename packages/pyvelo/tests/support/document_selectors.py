from collections.abc import Sequence

from pairing_oracles import selector_of
from pyvelo.engine.diff import place_at
from pyvelo.engine.json import Json, is_list
from pyvelo.engine.pairing import index_of, item_step, value_at
from pyvelo.engine.paths import AtStep, ItemStep, Path, Step
from pyvelo.engine.places import Place, Scope
from pyvelo.engine.schema import Object
from pyvelo.engine.text import key_text


def document_step(
    place: Place, items: Sequence[Json], index: int, scope: Scope
) -> ItemStep | AtStep:
    step = item_step(place, items, index, scope)
    if isinstance(step, ItemStep) and selector_of(
        place, items, index, scope
    ) == key_text(step.key):
        return step
    return AtStep(index)


def _index(place: Place, items: Sequence[Json], step: Step, scope: Scope) -> int | None:
    if isinstance(step, AtStep):
        return step.index
    if isinstance(step, ItemStep):
        return index_of(place, items, step.key, scope)
    return None


def document_path(root: Object, value: Json, path: Path, scope: Scope) -> Path:
    steps: list[Step] = []
    for depth, step in enumerate(path.steps):
        at = Path(path.steps[:depth])
        place = place_at(root, value, at, scope)
        items = value_at(root, value, at, scope=scope)
        index = (
            None
            if place is None or not is_list(items)
            else _index(place, items, step, scope)
        )
        if place is None or not is_list(items) or index is None:
            steps.append(step)
        else:
            steps.append(document_step(place, items, index, scope))
    return Path(tuple(steps))
