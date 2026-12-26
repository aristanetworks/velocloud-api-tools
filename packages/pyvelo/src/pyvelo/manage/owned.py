"""The one rule for fields owned when stated.

Left: a field owned when stated that the files do not state; it is not compared,
written or recorded. Released: a left field the last apply stated; the VCO keeps
its value and the state drops it. Owner: the model value holding such a field.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from typing import Literal

from pydantic import BaseModel
from pydantic.fields import FieldInfo

from pyvelo.core.json import ABSENT, Value
from pyvelo.manage.flatten import (
    FieldPath,
    Flat,
    is_model,
    item_type,
    marked,
    shape_of,
    starts_with,
    unwrap,
    within,
)
from pyvelo.manage.ownership import (
    Granular,
    KeyedMap,
    OwnedWhenStated,
    owned_when_stated,
)

type Verdict = Literal["compare", "nothing", "released"]
type _PathPattern = tuple[str | None, ...]


@dataclass(frozen=True)
class Owned:
    """One resource's three leaf sets as compared, and the fields the files leave."""

    left: frozenset[FieldPath]
    previous: Mapping[FieldPath, Value]
    desired: Mapping[FieldPath, Value]
    observed: Mapping[FieldPath, Value]

    @property
    def paths(self) -> tuple[FieldPath, ...]:
        """Every path any of the three sets holds, sorted."""
        return tuple(
            sorted(self.previous.keys() | self.desired.keys() | self.observed.keys())
        )

    def verdict(self, path: FieldPath) -> Verdict:
        """Whether compare weighs *path*, skips it, or releases it."""
        if self.desired.get(path, ABSENT) is not ABSENT or not within(path, self.left):
            return "compare"
        return "nothing" if self.previous.get(path, ABSENT) is ABSENT else "released"


def owned(
    model: type[BaseModel],
    previous: Flat | None,
    desired: Flat | None,
    observed: Flat | None,
    *,
    stand_in: bool,
) -> Owned:
    """The rule over one resource's flats.

    A *stand_in* previous is compared as the observed leaves, less left paths.
    """
    left = _left(model, desired, (previous, observed))
    seen = _observed(model, observed, left, desired)
    if stand_in:
        before = {p: v for p, v in seen.items() if not within(p, left)}
    else:
        before = _previous(previous, left, desired, seen)
    wanted = {} if desired is None else desired.leaves
    before |= _set_over_nothing(model, before, wanted, seen)
    return Owned(left, before, wanted, seen)


def kept(model: type[BaseModel], field: str, value: object) -> bool:
    """Whether a write leaves *model*'s binding *field* as the VCO holds it."""
    return value is None and _marked(model, field)


def _set_over_nothing(
    model: type[BaseModel],
    before: Mapping[FieldPath, Value],
    wanted: Mapping[FieldPath, Value],
    seen: Mapping[FieldPath, Value],
) -> dict[FieldPath, Value]:
    """The leaf of each field first stated where the VCO holds what nobody set."""
    return {
        path: value
        for path, value in _unset_leaves(model).items()
        if not any(p[:1] == path[:1] for p in before)
        and {p: v for p, v in seen.items() if p[:1] == path[:1]} == {path: value}
        and wanted.get(path, value) != value
    }


@cache
def _unset_leaves(model: type[BaseModel]) -> Mapping[FieldPath, Value]:
    return {
        (name, mark.unset[0]): mark.unset[1]
        for name, info in model.model_fields.items()
        for mark in marked(info.annotation, info.metadata)[1]
        if isinstance(mark, OwnedWhenStated) and mark.unset is not None
    }


def _marked(model: type[BaseModel], field: str) -> bool:
    return _is_marked(model.model_fields[field])


def _is_marked(info: FieldInfo) -> bool:
    return owned_when_stated(marked(info.annotation, info.metadata)[1])


@cache
def _owned_paths(model: type[BaseModel]) -> tuple[_PathPattern, ...]:
    """The paths of *model*'s fields owned when stated; None stands for any map key."""
    found: list[_PathPattern] = []
    for name, info in model.model_fields.items():
        if _is_marked(info):
            found.append((name,))
        core, shape = shape_of(info.annotation, info.metadata)
        match shape:
            case Granular() if is_model(core):
                found.extend((name, *p) for p in _owned_paths(core))
            case KeyedMap():
                item, _ = unwrap(item_type(core))
                if is_model(item):
                    found.extend((name, None, *p) for p in _owned_paths(item))
            case _:
                pass
    return tuple(found)


def _left(
    model: type[BaseModel], desired: Flat | None, others: tuple[Flat | None, ...]
) -> frozenset[FieldPath]:
    found = {
        path[: len(pattern)]
        for flat in (desired, *others)
        if flat is not None
        for path in flat.leaves
        for pattern in _owned_paths(model)
        if _matches(pattern, path)
    }
    if desired is not None:
        found |= desired.left
    stated = desired.leaves if desired is not None else {}
    return frozenset(u for u in found if not any(starts_with(p, u) for p in stated))


def _matches(pattern: _PathPattern, path: FieldPath) -> bool:
    head = path[: len(pattern)]
    return len(head) == len(pattern) and all(
        k in (None, p) for k, p in zip(pattern, head, strict=True)
    )


@cache
def _owner_patterns(model: type[BaseModel]) -> frozenset[_PathPattern]:
    return frozenset(p[:-1] for p in _owned_paths(model) if len(p) > 1)


def _stated_empty(desired: Flat | None, owner: FieldPath) -> bool:
    return desired is not None and desired.leaves.get(owner) == {}


def _only_left(flat: Flat, owner: FieldPath, left: frozenset[FieldPath]) -> bool:
    under = [p for p in flat.leaves if starts_with(p, owner)]
    return bool(under) and all(within(p, left) for p in under)


def _owners(left: frozenset[FieldPath]) -> set[FieldPath]:
    return {u[:-1] for u in left}


def _observed(
    model: type[BaseModel],
    observed: Flat | None,
    left: frozenset[FieldPath],
    desired: Flat | None,
) -> dict[FieldPath, Value]:
    """O's leaves: an owner read empty is absent unless the files state it empty."""
    if observed is None:
        return {}
    patterns = _owner_patterns(model)
    leaves: dict[FieldPath, Value] = {
        path: value
        for path, value in observed.leaves.items()
        if value != {}
        or _stated_empty(desired, path)
        or not any(len(o) == len(path) and _matches(o, path) for o in patterns)
    }
    for owner in _owners(left):
        if _stated_empty(desired, owner) and _only_left(observed, owner, left):
            leaves[owner] = {}
    return leaves


def _previous(
    previous: Flat | None,
    left: frozenset[FieldPath],
    desired: Flat | None,
    observed: Mapping[FieldPath, Value],
) -> dict[FieldPath, Value]:
    """P's leaves: an owner holding only left fields is empty where O's is too."""
    if previous is None:
        return {}
    leaves: dict[FieldPath, Value] = dict(previous.leaves)
    for owner in _owners(left):
        if (
            _stated_empty(desired, owner)
            and observed.get(owner) == {}
            and _only_left(previous, owner, left)
        ):
            leaves[owner] = {}
    return leaves
