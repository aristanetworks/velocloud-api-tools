from pyvelo.engine.annotations import RefRow
from pyvelo.engine.owned import AnyItem, OwnedPattern, PatternStep
from pyvelo.engine.paths import FieldStep
from pyvelo.engine.schema import List, Map, Node, Object, Tuple, Union


def _owners(
    node: Node,
    here: tuple[PatternStep, ...],
    anchor: tuple[PatternStep, ...] | None,
    seen: frozenset[type],
) -> list[tuple[PatternStep, ...]]:
    match node:
        case Object(cls) as obj if cls not in seen:
            found: list[tuple[PatternStep, ...]] = []
            for field in obj.fields:
                below = (*here, FieldStep(field.wire))
                if field.annotation(RefRow) is not None:
                    found.append(below if anchor is None else anchor)
                found.extend(_owners(field.node, below, anchor, seen | {cls}))
            return found
        case List(item):
            return _owners(item, (*here, AnyItem()), here, seen)
        case Map(_, item):
            return [here] if _owners(item, (), None, seen) else []
        case Tuple(items):
            return [here] if any(_owners(i, (), None, seen) for i in items) else []
        case Union(variants):
            return [
                o for choice in variants for o in _owners(choice, here, anchor, seen)
            ]
        case _:
            return []


def ref_row_owners(root: Object) -> tuple[OwnedPattern, ...]:
    found = _owners(root, (), None, frozenset())
    return tuple(OwnedPattern(steps) for steps in dict.fromkeys(found))
