from dataclasses import dataclass, field
from typing import Final, Literal

from pyvelo.engine.json import Json
from pyvelo.engine.layers import NullReading
from pyvelo.engine.paths import Path
from pyvelo.engine.places import Scope
from pyvelo.engine.records import DocumentRule
from pyvelo.engine.schema import Field, List, Map, Node, Object
from pyvelo.engine.text import KeyValue, key_text

NEW: Final = "+"

type ItemOp = Literal["merge", "add", "delete", "replace"]
type Edge = Literal["first", "last", "before", "after"]
type SelectorForm = Literal["new", "position", "key", "text"]


def is_new(selector: str) -> bool:
    return selector.startswith(NEW)


@dataclass(frozen=True, slots=True)
class Selector:
    """A selector as its list reads it; `key` is what its text writes in any form."""

    text: str
    form: SelectorForm
    index: int | None
    key: KeyValue | None

    @property
    def token(self) -> str:
        return (
            key_text(self.key)
            if self.form == "key" and self.key is not None
            else self.text
        )

    def same_item(self, other: "Selector") -> bool:
        return "new" not in (self.form, other.form) and self.token == other.token


@dataclass(frozen=True, slots=True)
class Refused:
    rule: DocumentRule
    source: Json = field(repr=False)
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
class Chosen:
    path: Path
    name: str
    value: Json


@dataclass(frozen=True, slots=True)
class Fields:
    path: Path
    stated: tuple[Stated | Chosen | Refused, ...]
    exact: bool = False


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
    anchor: Selector | None


@dataclass(frozen=True, slots=True)
class ItemStatement:
    path: Path
    selector: Selector
    op: ItemOp
    body: "Statement | None"
    position: Position | Refused | None
    was: tuple[str, ...] = ()

    @property
    def new(self) -> bool:
        return self.selector.form == "new"

    @property
    def places(self) -> bool:
        return self.op == "add" or self.new or self.position is not None

    @property
    def anchor(self) -> Selector | None:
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


type Form = Literal["patch", "complete"]

FORM: Final = "_form"


@dataclass(frozen=True, slots=True)
class Parsed:
    root: Object
    scope: Scope | None
    body: Fields
    form: Form = "patch"
