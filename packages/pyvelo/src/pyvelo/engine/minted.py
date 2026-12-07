"""Stand-in IDs for the objects a save inserts, bound to the answers of their steps."""

import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import Final

from pyvelo.engine.contracts import placeholder
from pyvelo.engine.creates import CreatePlan
from pyvelo.engine.facts import Answer, EdgeFact, Facts, ServiceFact
from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.names import NameLookup, NameOverlay, logical_text
from pyvelo.engine.objects import OBJECT_KINDS, ObjectPlan
from pyvelo.engine.schema import (
    AddressGroupIdentity,
    HubIdentity,
    NetworkServiceIdentity,
    ServiceGroupIdentity,
)

MINTED_PREFIX: Final = "00000000-0000-8000-8000-"
REFERENT_KEYS: Final = frozenset({"enterpriseObjectId", "edgeId"})
_EDGES: Final = "edges"
_ANSWER_PARTS: Final = 3


def is_minted(value: Json) -> bool:
    """A minted logical ID, or a minted object ID (negative, at a referent place)."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value < 0
    return isinstance(value, str) and value.lower().startswith(MINTED_PREFIX)


def unbound_answer(value: Json) -> Answer | None:
    """The answer a placeholder names by its unit, before a step number is bound."""
    held = value.get("_placeholder") if is_dict(value) else None
    if not is_list(held) or len(held) != _ANSWER_PARTS or held[0] != "answer":
        return None
    unit, name = held[1], held[2]
    if not isinstance(unit, str) or not isinstance(name, str):
        return None
    return Answer(unit, name)


def _identity(kind: str, name: str, logical: str, object_id: int) -> object | None:
    logical_id = uuid.UUID(logical)
    if kind == _EDGES:
        return HubIdentity(
            name, "edge", "edgeHub", logical_id, object_id, logical_id, None, None
        )
    found = OBJECT_KINDS.get(kind)
    if found is None:
        return None
    if found.family == "service" and found.type_text is not None:
        return NetworkServiceIdentity(name, logical_id, object_id, found.type_text)
    if kind == "object_groups.address":
        return AddressGroupIdentity(name, object_id, logical_id)
    if kind == "object_groups.port":
        return ServiceGroupIdentity(name, object_id, logical_id)
    return None


def _renamed(kind: str, held: dict[str, Json], end: dict[str, Json]) -> list[object]:
    name, logical, object_id = end.get("name"), held.get("logicalId"), held.get("id")
    if name == held.get("name") or not isinstance(name, str):
        return []
    if not isinstance(logical, str) or not isinstance(object_id, int):
        return []
    identity = _identity(kind, name, logical, object_id)
    return [] if identity is None else [identity]


@dataclass(frozen=True)
class Minted:
    logical: Mapping[str, str]
    object_ids: Mapping[int, str]
    named: Mapping[str, tuple[str, str]] = field(default_factory=dict)
    renamed: tuple[object, ...] = ()
    edge_profiles: Mapping[str, int] = field(default_factory=dict)

    def logical_of(self) -> dict[str, str]:
        return {unit: value for value, unit in self.logical.items()}

    def _added(self) -> dict[type, tuple[object, ...]]:
        ids = {unit: value for value, unit in self.object_ids.items()}
        found: dict[type, list[object]] = {}
        for logical, unit in self.logical.items():
            kind, name = self.named[unit]
            identity = _identity(kind, name, logical, ids[unit])
            if identity is not None:
                found.setdefault(type(identity), []).append(identity)
        for identity in self.renamed:
            found.setdefault(type(identity), []).append(identity)
        return {tp: tuple(held) for tp, held in found.items()}

    def names(self, base: NameLookup) -> NameLookup:
        """``base`` with each new or renamed object's name, found within its kind."""
        added = self._added()
        moved = frozenset(logical_text(i) for i in self.renamed)
        return NameOverlay(base, MappingProxyType(added), moved) if added else base

    def facts(self, base: Facts) -> Facts:
        """``base`` with a fact for each new service and edge, IDs the answers'."""
        services: dict[str, ServiceFact] = {}
        edges: dict[str, EdgeFact] = {}
        ids = {unit: value for value, unit in self.object_ids.items()}
        for logical, unit in self.logical.items():
            name, held = self.named[unit][1], self.named[unit][0]
            if held == _EDGES:
                profile = self.edge_profiles.get(unit)
                edges[logical] = EdgeFact(ids[unit], name, profile=profile)
                continue
            kind = OBJECT_KINDS.get(held)
            if kind and kind.family == "service" and kind.type_text is not None:
                services[logical] = ServiceFact(Answer(unit, "id"), kind.type_text)
        if not services and not edges:
            return base
        return replace(
            base,
            services={**base.services, **services},
            edges={**base.edges, **edges},
        )

    def bound_call(self, params: Json, made: Mapping[str, int]) -> Json:
        """A role call's params bound, its ``id`` too when a new edge is the hub."""
        sent = self.bound(params, made)
        held = sent.get("id") if is_dict(sent) else None
        if not is_dict(sent) or type(held) is not int or held not in self.object_ids:
            return sent
        unit = self.object_ids[held]
        return {**sent, "id": placeholder("answer", self._step(unit, made), "id")}

    def bound(
        self, value: Json, made: Mapping[str, int], key: str | None = None
    ) -> Json:
        """``value`` with each minted value bound to the step that made its unit."""
        answer = unbound_answer(value)
        if answer is not None:
            return placeholder("answer", self._step(answer.unit, made), answer.field)
        if isinstance(value, str) and value.lower() in self.logical:
            unit = self.logical[value.lower()]
            return placeholder("answer", self._step(unit, made), "logicalId")
        if (
            key in REFERENT_KEYS
            and isinstance(value, int)
            and not isinstance(value, bool)
            and value in self.object_ids
        ):
            unit = self.object_ids[value]
            return placeholder("answer", self._step(unit, made), "id")
        if is_dict(value):
            return {k: self.bound(v, made, k) for k, v in value.items()}
        if is_list(value):
            return [self.bound(v, made, key) for v in value]
        return value

    @staticmethod
    def _step(unit: str, made: Mapping[str, int]) -> int:
        if unit not in made:
            raise ValueError(f"{unit} is named before the step that makes it")
        return made[unit]


NO_MINTED: Final = Minted(MappingProxyType({}), MappingProxyType({}))


def _profile_of(end: Json, object_ids: Mapping[int, str]) -> int | None:
    held = end.get("configurationId") if is_dict(end) else None
    if type(held) is int:
        return held
    answer = unbound_answer(held)
    if answer is None:
        return None
    ids = {unit: value for value, unit in object_ids.items()}
    return ids.get(answer.unit)


def mint(plan: ObjectPlan, creates: CreatePlan | None = None) -> Minted:
    """A minted logical ID and object ID for each object or record the save makes."""
    logical: dict[str, str] = {}
    object_ids: dict[int, str] = {}
    named: dict[str, tuple[str, str]] = {}
    renamed: list[object] = []
    number = 0
    for unit in plan.units.values():
        end = unit.end
        if is_dict(unit.stored) and is_dict(end):
            renamed.extend(_renamed(unit.kind, unit.stored, end))
            continue
        if unit.stored is not None or not is_dict(end):
            continue
        number += 1
        name = end.get("name")
        logical[f"{MINTED_PREFIX}{number:012x}"] = unit.address
        object_ids[-number] = unit.address
        named[unit.address] = (unit.kind, name if isinstance(name, str) else "")
    edge_profiles: dict[str, int] = {}
    made = () if creates is None else creates.units.values()
    for record in sorted(made, key=lambda u: u.kind != "profile"):
        if record.stored is not None or not is_dict(record.end):
            continue
        number += 1
        name = record.end.get("name")
        logical[f"{MINTED_PREFIX}{number:012x}"] = record.address
        object_ids[-number] = record.address
        kind = record.address.partition("[")[0]
        named[record.address] = (kind, name if isinstance(name, str) else "")
        if kind == _EDGES:
            profile = _profile_of(record.end, object_ids)
            if profile is not None:
                edge_profiles[record.address] = profile
    if not logical and not renamed:
        return NO_MINTED
    return Minted(
        MappingProxyType(logical),
        MappingProxyType(object_ids),
        MappingProxyType(named),
        tuple(renamed),
        MappingProxyType(edge_profiles),
    )
