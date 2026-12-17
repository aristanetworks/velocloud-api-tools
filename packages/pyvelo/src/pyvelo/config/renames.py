"""Renames the files state with `renamed_from`, matched against the applied state.

rename = a resource the files state under a new name with `renamed_from: <old>`;
re-key = file what is held under the old name under the new one, and rewrite each
reference to the old name; done = a rename the state already holds under the new name.
"""

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace
from typing import cast, get_origin

from pydantic import BaseModel

from pyvelo.config.flatten import Flat, flatten, item_type, marked
from pyvelo.config.identity import Renamed, locate_all
from pyvelo.config.load import Documents
from pyvelo.config.model import ResourceKey
from pyvelo.config.operations import Operation
from pyvelo.config.operations.roles import DisableBackhaul, EnableBackhaul, EnableHub
from pyvelo.config.overlay import resource_of
from pyvelo.config.ownership import Kind, Ref
from pyvelo.config.plan import resource_order
from pyvelo.config.read import Observation
from pyvelo.config.snapshot import Snapshot
from pyvelo.config.state import State

type Moved = Mapping[ResourceKey, ResourceKey]


@dataclass(frozen=True)
class Renames:
    """The renames a run makes, old key to new, and those already done."""

    moved: Moved
    done: frozenset[ResourceKey]
    """The new keys whose `renamed_from` the state already holds."""


def _renaming(documents: Documents) -> Iterator[tuple[ResourceKey, ResourceKey]]:
    for key, resource in documents.resources():
        if resource.renamed_from is not None:
            yield key, ResourceKey(key.kind, resource.renamed_from)


def resolve(
    documents: Documents, state: State, snapshot: Snapshot
) -> Renames | tuple[str, ...]:
    """Each rename *documents* state, or why the run refuses; *snapshot* as followed.

    The old name must be applied: recorded with an ID and a written state. An
    object under the new name must be the old one, renamed in the VCO already.
    """
    pairs = sorted(_renaming(documents), key=lambda pair: resource_order(pair[0]))
    located = locate_all({k for pair in pairs for k in pair}, snapshot, state.ids)
    moved: dict[ResourceKey, ResourceKey] = {}
    done: set[ResourceKey] = set()
    refused: list[str] = []
    for new, old in pairs:
        if new in state.ids and old not in state.ids:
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
        elif located[new] is not None and located[old] != Renamed(old.name, new.name):
            refused.append(f"{new.label} already exists in the VCO under another ID")
        else:
            moved[old] = new
    return tuple(refused) if refused else Renames(moved, frozenset(done))


def renamed_value[M: BaseModel](value: M, moved: Moved) -> M:
    """*value* with each `Ref` naming a moved resource naming its new key."""
    names = {old: new.name for old, new in moved.items()}
    return _model(value, names)


def _model[M: BaseModel](value: M, names: Mapping[ResourceKey, str]) -> M:
    fields = type(value).model_fields
    update: dict[str, object] = {}
    for field, was in value:
        if (info := fields.get(field)) is None:
            continue
        now = _value(info.annotation, tuple(info.metadata), was, names)
        if now is not was:
            update[field] = now
    return value.model_copy(update=update) if update else value


def _value(
    annotation: object,
    metadata: tuple[object, ...],
    value: object,
    names: Mapping[ResourceKey, str],
) -> object:
    core, marks = marked(annotation, metadata)
    ref = next((m for m in marks if isinstance(m, Ref)), None)
    if ref is not None and isinstance(value, str):
        return names.get(ResourceKey(ref.kind, value), value)
    if isinstance(value, BaseModel):
        return _model(value, names)
    if isinstance(value, dict):
        entries = cast("dict[object, object]", value)
        now = {k: _value(item_type(core), (), v, names) for k, v in entries.items()}
        return value if all(now[k] is v for k, v in entries.items()) else now
    if isinstance(value, tuple) and get_origin(core) is tuple:
        items = cast("tuple[object, ...]", value)
        found = tuple(_value(item_type(core), (), item, names) for item in items)
        return (
            value if all(a is b for a, b in zip(found, items, strict=True)) else found
        )
    return value


def _rekeyed_operation(operation: Operation, moved: Moved) -> Operation:
    operation = replace(
        operation, resource=moved.get(operation.resource, operation.resource)
    )
    if isinstance(operation, EnableHub | EnableBackhaul | DisableBackhaul):
        return replace(operation, hub=moved.get(operation.hub, operation.hub))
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
