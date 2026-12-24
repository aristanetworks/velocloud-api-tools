"""Renames the files state with `renamed_from`, matched against the applied state.

rename = a resource the files state under a new name with `renamed_from: <old>`;
re-key = file what is held under the old name under the new one, and rewrite each
reference to the old name; done = a rename the state already holds under the new name.
"""

from collections.abc import Mapping
from dataclasses import dataclass, replace

from pydantic import BaseModel

from pyvelo.core.json import ABSENT, Absent, Value
from pyvelo.manage.compare import RefusalKind, same_value
from pyvelo.manage.file_names import file_stem
from pyvelo.manage.flatten import FieldPath, Flat, flatten
from pyvelo.manage.identity import Located, Missing, Renamed, Replaced, locate_all
from pyvelo.manage.load import Documents
from pyvelo.manage.markers import with_refs
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.operations import Operation
from pyvelo.manage.operations.roles import is_hub_role
from pyvelo.manage.overlay import resource_of
from pyvelo.manage.ownership import Kind
from pyvelo.manage.plan import resource_order
from pyvelo.manage.read import Observation
from pyvelo.manage.snapshot import Snapshot
from pyvelo.manage.state import State

type Moved = Mapping[ResourceKey, ResourceKey]


@dataclass(frozen=True)
class Renames:
    """The renames a run makes, old key to new, and those already done."""

    moved: Moved
    """Each renamed resource's old key, to the new key the files state it under."""
    done: frozenset[ResourceKey]
    """The new keys whose `renamed_from` the state already holds."""
    shown: frozenset[ResourceKey] = frozenset()
    """The moved resources' new keys that the VCO already shows."""


def moved_key(key: ResourceKey, moved: Moved) -> ResourceKey:
    """*key*, or its new key when it is moved."""
    return moved.get(key, key)


def _state_problem(old: ResourceKey, new: ResourceKey, state: State) -> str | None:
    """Why what *state* holds for *old* and *new* refuses the rename."""
    if new in state.pending:
        return f"finish building {new.label} before renaming onto it"
    if new in state.ids.keys() - state.previous.keys() - state.unfinished:
        return f"{new.label}: {RefusalKind.UNRECORDED}"
    if old in state.pending or old in state.unfinished:
        return f"finish building {old.label} before renaming it"
    if old not in state.ids:
        return f"renamed_from names {old.label}, which these files never applied"
    if new in state.ids:
        return f"{new.label} is applied, so it cannot be renamed from {old.name}"
    return None


def _located_problem(
    old: ResourceKey, new: ResourceKey, found: Located, at_new: Located
) -> str | None:
    """Why the VCO objects under *old*'s ID and *new*'s name refuse the rename."""
    if isinstance(found, Missing):
        return (
            f"renamed_from names {old.label}, which is gone from the VCO;"
            f" restore it, or drop renamed_from to create {new.name}"
        )
    if isinstance(found, Replaced):
        return (
            f"{old.label}: replaced outside the run: its ID line holds"
            f" {found.recorded}, but the VCO object with its name has ID"
            f" {found.found}; restore the object before renaming it, or take"
            f" renamed_from out and list {old.name} under stop_managing"
        )
    if isinstance(found, Renamed) and found.new != new.name:
        return (
            f"{old.label}: renamed to {found.new!r} in the VCO and to {new.name!r}"
            f" in the files; to keep {found.new!r}, rename the file to"
            f" {file_stem(found.new)}.yaml with name: {found.new} (keep renamed_from);"
            f" to keep {new.name!r}, rename it back to {old.name!r} in the VCO"
        )
    if at_new is not None and found != Renamed(old.name, new.name):
        return f"{new.label} already exists in the VCO under another ID"
    return None


def _unrecorded_problem(old: ResourceKey, new: ResourceKey, found: Located) -> str:
    """Why *old*, an ID with no recorded values, cannot become *new*."""
    back = (
        f"rename it back to {old.name!r} in the VCO, then "
        if isinstance(found, Renamed)
        else ""
    )
    return (
        f"{old.label}: has an ID line but no recorded values, so it cannot be renamed;"
        f" {back}take renamed_from out and list {old.name} under stop_managing; the"
        f" next apply then creates {new.name} beside it"
    )


def resolve(
    documents: Documents, state: State, snapshot: Snapshot
) -> Renames | tuple[str, ...]:
    """Each rename *documents* state, or why the run refuses; *snapshot* as followed.

    The old name must be applied: recorded with an ID and a written state. An
    object under the new name must be the old one, renamed in the VCO already.
    """
    pairs = sorted(documents.renames(), key=lambda pair: resource_order(pair.new))
    if not pairs:
        return Renames({}, frozenset())
    located = locate_all({k for pair in pairs for k in pair}, snapshot, state.ids)
    moved: dict[ResourceKey, ResourceKey] = {}
    done: set[ResourceKey] = set()
    refused: list[str] = []
    for new, old in pairs:
        if new in state.previous and old not in state.ids:
            done.add(new)
        elif problem := _state_problem(old, new, state) or _located_problem(
            old, new, located[old], located[new]
        ):
            refused.append(problem)
        elif old not in state.previous:
            refused.append(_unrecorded_problem(old, new, located[old]))
        else:
            moved[old] = new
    shown = {
        new for old, new in moved.items() if located[old] == Renamed(old.name, new.name)
    }
    return (
        tuple(refused) if refused else Renames(moved, frozenset(done), frozenset(shown))
    )


def renamed_value[M: BaseModel](value: M, moved: Moved) -> M:
    """*value* with each `Ref` naming a moved resource naming its new key."""
    return with_refs(value, {old: new.name for old, new in moved.items()})


def _rekeyed_operation(operation: Operation, moved: Moved) -> Operation:
    operation = replace(operation, resource=moved_key(operation.resource, moved))
    if is_hub_role(operation):
        return replace(operation, hub=moved_key(operation.hub, moved))
    return operation


def renamed_observation(observation: Observation, moved: Moved) -> Observation:
    """*observation* with its references and the hub roles it shows re-keyed."""
    return replace(
        observation,
        value=renamed_value(observation.value, moved),
        shown=frozenset(_rekeyed_operation(op, moved) for op in observation.shown),
    )


def renamed_flat(flat: Flat, kind: Kind, moved: Moved) -> Flat:
    """*flat*, a stored state of *kind*, with references to moved resources re-keyed.

    Only the leaves the rewrite changes are replaced; the rest are kept as stored.
    """
    changed = renamed_leaves(resource_of(kind, flat.leaves), moved) if moved else {}
    if not changed:
        return flat
    leaves = {**flat.leaves, **changed}
    kept = {p: v for p, v in leaves.items() if not isinstance(v, Absent)}
    return replace(flat, leaves=kept)


def renamed_leaves(value: BaseModel, moved: Moved) -> dict[FieldPath, Value]:
    """The leaves of *value* that renaming its references changes; ABSENT if dropped."""
    renamed = renamed_value(value, moved)
    if renamed is value:
        return {}
    before, after = flatten(value).leaves, flatten(renamed).leaves
    return {
        path: after.get(path, ABSENT)
        for path in before.keys() | after.keys()
        if not same_value(before.get(path, ABSENT), after.get(path, ABSENT))
    }


def rekeyed[V](values: Mapping[ResourceKey, V], moved: Moved) -> dict[ResourceKey, V]:
    """*values* with each moved key's entry under its new key, replacing any there."""
    found = {key: value for key, value in values.items() if key not in moved}
    return found | {new: values[old] for old, new in moved.items() if old in values}
