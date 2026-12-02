import functools
import re
from dataclasses import dataclass
from typing import Literal, Self, override

from pyvelo.engine.schema import (
    ByValue,
    Field,
    Keyed,
    List,
    Map,
    Node,
    Object,
    Opaque,
    Positional,
    Scalar,
    Tuple,
    Union,
    Whole,
)
from pyvelo.engine.text import (
    Bracket,
    KeyValue,
    Name,
    Position,
    Token,
    key_text,
    parse_tokens,
    render_tokens,
)

type Form = Literal["wire", "shown"]

_INTEGER = re.compile(r"-?[0-9]+")


@dataclass(frozen=True, slots=True)
class FieldStep:
    wire: str


def _typed(key: KeyValue) -> object:
    if isinstance(key, tuple):
        return (tuple, tuple((type(part), part) for part in key))
    return (type(key), key)


@dataclass(frozen=True, slots=True, eq=False)
class ItemStep:
    key: KeyValue

    @override
    def __eq__(self, other: object) -> bool:
        return isinstance(other, ItemStep) and _typed(self.key) == _typed(other.key)

    @override
    def __hash__(self) -> int:
        return hash(_typed(self.key))


@dataclass(frozen=True, slots=True)
class AtStep:
    index: int


@dataclass(frozen=True, slots=True)
class EntryStep:
    key: str | int


type Step = FieldStep | ItemStep | AtStep | EntryStep


@dataclass(frozen=True, slots=True)
class Path:
    steps: tuple[Step, ...] = ()

    def child(self, step: Step) -> Self:
        return type(self)((*self.steps, step))


class PathError(ValueError):
    text: str
    index: int | None
    reason: str

    def __init__(self, text: str, index: int | None, reason: str) -> None:
        super().__init__(f"bad path {text!r}: {reason}")
        self.text = text
        self.index = index
        self.reason = reason


@dataclass(frozen=True, slots=True)
class _Hit:
    node: Node
    step: Step
    token: Token


@functools.cache
def _fields_by(obj: Object, form: Form) -> dict[str, Field]:
    found: dict[str, Field] = {}
    for field in obj.fields:
        _ = found.setdefault(field.wire if form == "wire" else field.attr, field)
    return found


def _field_hit(field: Field, emit: Form) -> _Hit:
    shown = field.attr if emit == "shown" else field.wire
    return _Hit(field.node, FieldStep(field.wire), Name(shown))


def _position_hit(node: Node, index: int) -> _Hit | None:
    if index < 0:
        return None
    return _Hit(node, AtStep(index), Position(index))


def _key_fits(key: KeyValue, parts: int) -> bool:
    if isinstance(key, tuple):
        return parts > 1 and len(key) == parts
    return parts == 1


def _in_object(obj: Object, token: Token, lookup: Form, emit: Form) -> _Hit | None:
    if isinstance(token, Name):
        field = _fields_by(obj, lookup).get(token.value)
        return None if field is None else _field_hit(field, emit)
    return None


def _list_variant(node: Union, token: Token) -> Node | None:
    for variant in node.variants:
        if isinstance(token, Position) and isinstance(variant, List | Tuple):
            return variant
        if (
            isinstance(token, Bracket)
            and isinstance(variant, List)
            and isinstance(variant.identity, Keyed | ByValue)
        ):
            return variant
    return None


def _in_union(node: Union, token: Token, lookup: Form, emit: Form) -> _Hit | None:
    if isinstance(token, Name):
        for variant in node.variants:
            if isinstance(variant, Object):
                field = _fields_by(variant, lookup).get(token.value)
                if field is not None:
                    return _field_hit(field, emit)
        return None
    variant = _list_variant(node, token)
    return None if variant is None else _advance(variant, token, lookup, emit)


def _in_list(node: List, token: Token) -> _Hit | None:
    match node.identity, token:
        case Keyed(key=parts), Bracket(key) if _key_fits(key, len(parts)):
            return _Hit(node.item, ItemStep(key), token)
        case Positional() | Keyed(), Position(index):
            return _position_hit(node.item, index)
        case ByValue(), Bracket(key) if _key_fits(key, 1):
            return _Hit(node.item, ItemStep(key), token)
        case ByValue(), Position(index):
            return _position_hit(node.item, index)
        case _:
            return None


def _in_tuple(node: Tuple, token: Token) -> _Hit | None:
    if isinstance(token, Position) and token.index < len(node.items):
        return _position_hit(node.items[token.index], token.index)
    return None


def _in_map(node: Map, token: Token) -> _Hit | None:
    if not isinstance(token, Name):
        return None
    key: str | int = token.value
    if _int_keyed(node):
        if _INTEGER.fullmatch(token.value) is None:
            return None
        key = int(token.value)
    return _Hit(node.value, EntryStep(key), token)


def _int_keyed(node: Map) -> bool:
    return bool(node.key.types) and all(t is int for t in node.key.types)


def _advance(node: Node, token: Token, lookup: Form, emit: Form) -> _Hit | None:
    match node:
        case Object():
            return _in_object(node, token, lookup, emit)
        case Union():
            return _in_union(node, token, lookup, emit)
        case List():
            return _in_list(node, token)
        case Tuple():
            return _in_tuple(node, token)
        case Map():
            return _in_map(node, token)
        case Scalar() | Opaque():
            return None


def _expected_in_union(node: Union) -> str:
    names = [v.cls.__name__ for v in node.variants if isinstance(v, Object)]
    takes = [f"a field of {' or '.join(names)}"] if names else []
    if any(isinstance(v, List | Tuple) for v in node.variants):
        takes.append("a list key or position")
    return " or ".join(takes) or "no step"


def _expected_in_list(node: List) -> str:
    match node.identity:
        case Keyed(key=parts):
            noun = "part" if len(parts) == 1 else "parts"
            return f"a key of {len(parts)} {noun} or a list position"
        case Positional():
            return "a list position"
        case ByValue():
            return "a one-part key or a list position"
        case Whole():
            return "no step, the list is taken whole"


def _expected_step(node: Node) -> str:
    match node:
        case Object():
            return f"a field of {node.cls.__name__}"
        case Union():
            return _expected_in_union(node)
        case List():
            return _expected_in_list(node)
        case Tuple():
            return f"a position below {len(node.items)}"
        case Map():
            return "an integer entry name" if _int_keyed(node) else "an entry name"
        case Scalar() | Opaque():
            return "no step, it holds a value"


def _describe(token: Token) -> str:
    match token:
        case Name(value):
            return f"the name {value!r}"
        case Bracket(key):
            return f"the key [{key_text(key)}]"
        case Position(index):
            return f"the position [#{index}]"


def _refusal(node: Node, token: Token, before: str) -> str:
    place = before or "the root"
    return f"at {place}: expected {_expected_step(node)}, got {_describe(token)}"


def _step_to_token(step: Step) -> Token:
    match step:
        case FieldStep(wire):
            return Name(wire)
        case ItemStep(key):
            return Bracket(key)
        case AtStep(index):
            return Position(index)
        case EntryStep(key):
            return Name(str(key))


def render(path: Path, root: Object, form: Form = "shown") -> str:
    node: Node = root
    tokens: list[Token] = []
    for index, step in enumerate(path.steps):
        token = _step_to_token(step)
        hit = _advance(node, token, "wire", form)
        if hit is None or hit.step != step:
            before = render_tokens(tokens)
            raise PathError(before, index, _refusal(node, token, before))
        tokens.append(hit.token)
        node = hit.node
    return render_tokens(tokens)


def parse(text: str, root: Object, form: Form = "shown") -> Path:
    try:
        tokens = parse_tokens(text)
    except ValueError as error:
        raise PathError(text, None, str(error)) from None
    node: Node = root
    steps: list[Step] = []
    for index, token in enumerate(tokens):
        hit = _advance(node, token, form, form)
        if hit is None:
            before = render_tokens(tokens[:index])
            raise PathError(text, index, _refusal(node, token, before))
        steps.append(hit.step)
        node = hit.node
    return Path(tuple(steps))
