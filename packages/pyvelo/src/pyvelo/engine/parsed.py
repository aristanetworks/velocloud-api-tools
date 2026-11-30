from dataclasses import dataclass
from typing import Final, Literal

from pyvelo.engine.json import Json
from pyvelo.engine.layers import NullReading
from pyvelo.engine.paths import Path
from pyvelo.engine.places import Scope
from pyvelo.engine.records import DocumentRule
from pyvelo.engine.schema import Field, List, Map, Node, Object

NEW: Final = "+"

type ItemOp = Literal["merge", "add", "delete"]
type Edge = Literal["first", "last", "before", "after"]


def is_new(selector: str) -> bool:
    return selector.startswith(NEW)


@dataclass(frozen=True, slots=True)
class Refused:
    rule: DocumentRule
    source: Json
    key: str | None = None
    data: tuple[tuple[str, Json], ...] = ()


@dataclass(frozen=True, slots=True)
class Given:
    path: Path
    value: Json


@dataclass(frozen=True, slots=True)
class Null:
    path: Path
    reading: NullReading | None


@dataclass(frozen=True, slots=True)
class Mask:
    path: Path


@dataclass(frozen=True, slots=True)
class Pin:
    path: Path
    value: "Statement"


@dataclass(frozen=True, slots=True)
class Stated:
    key: str
    field: Field
    value: "Statement"


@dataclass(frozen=True, slots=True)
class Fields:
    path: Path
    stated: tuple[Stated | Refused, ...]


@dataclass(frozen=True, slots=True)
class Choice:
    path: Path
    readings: tuple[tuple[Node, "Statement"], ...]


@dataclass(frozen=True, slots=True)
class Exact:
    path: Path
    node: List
    items: tuple["Statement", ...]


@dataclass(frozen=True, slots=True)
class Position:
    edge: Edge
    anchor: str | None


@dataclass(frozen=True, slots=True)
class ItemStatement:
    path: Path
    selector: str
    op: ItemOp
    body: "Statement | None"
    position: Position | Refused | None

    @property
    def new(self) -> bool:
        return is_new(self.selector)

    @property
    def places(self) -> bool:
        return self.op == "add" or self.new or self.position is not None

    @property
    def anchor(self) -> str | None:
        return self.position.anchor if isinstance(self.position, Position) else None


@dataclass(frozen=True, slots=True)
class Items:
    path: Path
    node: List
    entries: tuple[ItemStatement | Refused, ...]


@dataclass(frozen=True, slots=True)
class EntryStatement:
    path: Path
    key: str
    op: ItemOp
    body: "Statement | None"


@dataclass(frozen=True, slots=True)
class Entries:
    path: Path
    node: Map
    entries: tuple[EntryStatement | Refused, ...]


type Statement = (
    Given | Null | Mask | Pin | Fields | Choice | Exact | Items | Entries | Refused
)


@dataclass(frozen=True, slots=True)
class Parsed:
    root: Object
    scope: Scope | None
    body: Fields
