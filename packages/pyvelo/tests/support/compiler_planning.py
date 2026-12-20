from typing import Final

from compiler_readings import TENANT
from pyvelo.config.compiler.actions import Condition, Set
from pyvelo.config.compiler.claims import Equals
from pyvelo.config.compiler.keys import Entity, Facet, Field, Key, Layer, Slot, Symbol
from pyvelo.config.compiler.values import Known, Value

OWNER: Final = Entity(TENANT, Key("Profile", "main"), 1)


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
