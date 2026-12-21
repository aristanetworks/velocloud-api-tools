from enum import auto
from typing import Final

from compiler_readings import TENANT
from pyvelo.config.compiler.actions import (
    AuxiliaryOperation,
    Candidate,
    Condition,
    Operation,
    Problem,
    Set,
    World,
)
from pyvelo.config.compiler.claims import Equals
from pyvelo.config.compiler.coverage import Membership
from pyvelo.config.compiler.keys import Entity, Facet, Field, Key, Layer, Slot, Symbol
from pyvelo.config.compiler.values import Known, Value

OWNER: Final = Entity(TENANT, Key("Profile", "main"), 1)


class Step(AuxiliaryOperation):
    PUBLISH = auto()
    PREPARE = auto()
    SWITCH = auto()
    RETIRE = auto()
    PROVISION = auto()
    RESTORE = auto()
    DETACH = auto()


def setting(symbol: Symbol, owner: Entity = OWNER) -> Slot:
    return Slot(
        owner,
        Layer.LOCAL if owner.key.kind == "Edge" else Layer.PROFILE,
        (Field(symbol),),
        Facet.VALUE,
    )


def expects(slot: Slot, value: Value) -> Condition:
    return Condition(slot, Equals(value))


def put(slot: Slot, value: Value) -> Set:
    return Set(slot, Known(value))


def rollout(size: int) -> Problem:
    edges = tuple(Entity(TENANT, Key("Edge", f"child-{i:04}"), 1) for i in range(size))
    population = Membership(TENANT, "edges")
    assigned = Condition(population, Equals(frozenset(edges)))
    ready, active = setting("vlans"), setting("ports")
    prepare = Candidate(Operation(Step.PREPARE, OWNER), (), (put(ready, 1),))
    edits = tuple(
        Candidate(
            Operation(Step.PUBLISH, edge),
            (expects(ready, 1),),
            (put(setting("address", edge), 1),),
        )
        for edge in edges
    )
    verified = tuple(expects(setting("address", edge), 1) for edge in edges)
    finish = Candidate(
        Operation(Step.PUBLISH, OWNER), (assigned, *verified), (put(active, 1),)
    )
    return Problem(
        World({population: Known(frozenset(edges))}),
        (expects(active, 1),),
        frozenset(),
        (finish, *reversed(edits), prepare),
    )
