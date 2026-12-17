"""Renames the files state with `renamed_from`, matched against the applied state.

rename = a resource the files state under a new name with `renamed_from: <old>`;
re-key = file what is held under the old name under the new one, and rewrite each
reference to the old name; done = a rename the state already holds under the new name.
"""

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace

from pydantic import BaseModel

from pyvelo.config.flatten import Flat, flatten
from pyvelo.config.identity import Located, Missing, Renamed, Replaced, locate_all
from pyvelo.config.load import Documents
from pyvelo.config.markers import with_refs
from pyvelo.config.model import ResourceKey
from pyvelo.config.operations import Operation
from pyvelo.config.operations.roles import is_hub_role
from pyvelo.config.overlay import resource_of
from pyvelo.config.ownership import Kind
from pyvelo.config.plan import resource_order
from pyvelo.config.read import Observation
from pyvelo.config.snapshot import Snapshot
from pyvelo.config.state import State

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


def _renaming(documents: Documents) -> Iterator[tuple[ResourceKey, ResourceKey]]:
    for key, resource in documents.resources():
        if resource.renamed_from is not None:
            yield key, ResourceKey(key.kind, resource.renamed_from)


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
            f" {found.found}; restore the object before renaming it"
        )
    if at_new is not None and found != Renamed(old.name, new.name):
        return f"{new.label} already exists in the VCO under another ID"
    return None


def resolve(
    documents: Documents, state: State, snapshot: Snapshot
) -> Renames | tuple[str, ...]:
    """Each rename *documents* state, or why the run refuses; *snapshot* as followed.

    The old name must be applied: recorded with an ID and a written state. An
    object under the new name must be the old one, renamed in the VCO already.
    """
    pairs = sorted(_renaming(documents), key=lambda pair: resource_order(pair[0]))
    if not pairs:
        return Renames({}, frozenset())
    located = locate_all({k for pair in pairs for k in pair}, snapshot, state.ids)
    moved: dict[ResourceKey, ResourceKey] = {}
    done: set[ResourceKey] = set()
    refused: list[str] = []
    for new, old in pairs:
        if new in state.pending:
            refused.append(f"finish building {new.label} before renaming onto it")
        elif new in state.previous and old not in state.ids:
            done.add(new)
        elif old in state.pending or old in state.created_not_applied:
            refused.append(f"finish building {old.label} before renaming it")
        elif old not in state.ids:
            refused.append(
                f"renamed_from names {old.label}, which these files never applied"
            )
        elif new in state.ids:
            refused.append(
                f"{new.label} is applied, so it cannot be renamed from {old.name}"
            )
        elif (
            problem := _located_problem(old, new, located[old], located[new])
        ) is not None:
            refused.append(problem)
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
    if not moved:
        return flat
    value = resource_of(kind, flat.leaves)
    renamed = renamed_value(value, moved)
    if renamed is value:
        return flat
    before, after = flatten(value).leaves, flatten(renamed).leaves
    changed = {p: v for p, v in after.items() if p not in before or before[p] != v}
    kept = {p: v for p, v in flat.leaves.items() if p in after or p not in before}
    return replace(flat, leaves=kept | changed)


def rekeyed[V](values: Mapping[ResourceKey, V], moved: Moved) -> dict[ResourceKey, V]:
    """*values* with each moved key's entry under its new key, replacing any there."""
    found = {key: value for key, value in values.items() if key not in moved}
    return found | {new: values[old] for old, new in moved.items() if old in values}
