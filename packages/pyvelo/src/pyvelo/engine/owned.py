from dataclasses import dataclass

from pyvelo.engine import layers
from pyvelo.engine.grammar import FORM
from pyvelo.engine.json import (
    Json,
    is_dict,
)
from pyvelo.engine.paths import (
    AtStep,
    EntryStep,
    FieldStep,
    ItemStep,
    Path,
    PathError,
    Step,
    parse,
)
from pyvelo.engine.places import (
    Layer,
)
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import (
    MODULE_NAMES,
    Field,
    List,
    Map,
    Node,
    Object,
    Tuple,
    node_variants,
)
from pyvelo.engine.text import key_text


@dataclass(frozen=True, slots=True)
class AnyItem:
    pass


type PatternStep = Step | AnyItem


@dataclass(frozen=True, slots=True)
class OwnedPattern:
    steps: tuple[PatternStep, ...]


@dataclass(frozen=True, slots=True)
class OwnedPlace:
    path: Path


type Owned = OwnedPattern | OwnedPlace
type Owns = tuple[Owned, ...]


@dataclass(frozen=True, slots=True)
class OwnedIndex:
    patterns: tuple[OwnedPattern, ...]
    places: frozenset[Path]
    leading: frozenset[Path]

    def pattern(self, path: Path) -> bool:
        return any(matches(p, path) for p in self.patterns)

    def place(self, path: Path) -> bool:
        return path in self.places

    def leads(self, path: Path) -> bool:
        return path in self.leading or any(under(path, p) for p in self.patterns)


def owned_index(owns: Owns) -> OwnedIndex:
    """The owned patterns and places, with every path that leads to a place."""
    places = frozenset(o.path for o in owns if isinstance(o, OwnedPlace))
    leading = frozenset(
        Path(path.steps[:end]) for path in places for end in range(len(path.steps) + 1)
    )
    patterns = tuple(o for o in owns if isinstance(o, OwnedPattern))
    return OwnedIndex(patterns, places, leading)


def step_name(step: Step) -> str:
    match step:
        case FieldStep(wire):
            return wire
        case ItemStep(key):
            return key_text(key)
        case AtStep(index):
            return f"#{index}"
        case EntryStep(key):
            return str(key)


def nest(path: Path, document: Json) -> Json:
    form: dict[str, Json] = {}
    if path.steps and is_dict(document) and FORM in document:
        form = {FORM: document[FORM]}
        document = {k: v for k, v in document.items() if k != FORM}
    nested: Json = document
    for step in reversed(path.steps):
        nested = {step_name(step): nested}
    return {**form, **nested} if form and is_dict(nested) else nested


def address(root: Object, at: str | Path | None) -> Path:
    if at is None:
        return Path()
    if isinstance(at, Path):
        return at
    try:
        return parse(at, root, "shown")
    except PathError:
        pass
    try:
        return parse(at, root, "wire")
    except PathError:
        raise DocumentError(Path(), "address", {"at": at}) from None


def configuration_documents(document: Json) -> dict[str, Json]:
    if not is_dict(document):
        raise DocumentError(Path(), "not_json")
    vco_names = set(MODULE_NAMES.values())
    split: dict[str, Json] = {}
    form = {FORM: document[FORM]} if FORM in document else {}
    for key, value in document.items():
        if key == FORM:
            continue
        here = Path((FieldStep(key),))
        module = MODULE_NAMES.get(key, key)
        if module not in vco_names:
            raise DocumentError(here, "unknown_key")
        if module in split:
            raise DocumentError(here, "duplicate")
        if not is_dict(value):
            raise DocumentError(here, "not_json")
        if FORM in value:
            raise DocumentError(here.child(FieldStep(FORM)), "directive")
        split[module] = {**form, **value}
    return split


def _brackets(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    index = 0
    quoted = False
    start = -1
    while index < len(text):
        char = text[index]
        if quoted:
            if char == "\\":
                index += 1
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char == "[" and start < 0:
            start = index
        elif char == "]" and start >= 0:
            spans.append((start, index + 1))
            start = -1
        index += 1
    return spans


def _star_positions(text: str) -> tuple[list[int], str]:
    stars: list[int] = []
    pieces: list[str] = []
    last = 0
    for number, (start, end) in enumerate(_brackets(text)):
        if text[start:end] == "[*]":
            stars.append(number)
            pieces.extend((text[last:start], "[#0]"))
            last = end
    pieces.append(text[last:])
    return stars, "".join(pieces)


def _below(node: Node, step: Step) -> list[Node]:
    found: list[Node] = []
    for variant in node_variants(node):
        if isinstance(step, FieldStep) and isinstance(variant, Object):
            member = variant.by_key(step.wire)
            if member is not None:
                found.append(member.node)
        elif isinstance(step, ItemStep | AtStep) and isinstance(variant, List):
            found.append(variant.item)
        elif (
            isinstance(step, AtStep)
            and isinstance(variant, Tuple)
            and step.index < len(variant.items)
        ):
            found.append(variant.items[step.index])
        elif isinstance(step, EntryStep) and isinstance(variant, Map):
            found.append(variant.value)
    return found


def _ends(root: Object, path: Path) -> list[Node]:
    nodes: list[Node] = [root]
    for step in path.steps:
        nodes = [below for node in nodes for below in _below(node, step)]
    return [variant for node in nodes for variant in node_variants(node)]


def _end_fields(root: Object, path: Path) -> list[tuple[Object, Field]]:
    if not path.steps or not isinstance(path.steps[-1], FieldStep):
        return []
    wire = path.steps[-1].wire
    parents = [p for p in _ends(root, Path(path.steps[:-1])) if isinstance(p, Object)]
    return [(p, f) for p in parents if (f := p.by_key(wire)) is not None]


def _ownable_end(root: Object, path: Path) -> bool:
    if any(isinstance(end, List) for end in _ends(root, path)):
        return True
    return any(
        layers.kind(field) == "inheritable" or layers.group_of(obj, field) is not None
        for obj, field in _end_fields(root, path)
    )


def _below_inheritable(root: Object, path: Path) -> bool:
    return any(
        layers.kind(field) == "inheritable"
        for end in range(1, len(path.steps))
        for _, field in _end_fields(root, Path(path.steps[:end]))
    )


def _pattern(text: str, root: Object) -> tuple[Path, OwnedPattern]:
    stars, replaced = _star_positions(text)
    path = address(root, replaced)
    steps: list[PatternStep] = []
    number = 0
    for step in path.steps:
        if isinstance(step, ItemStep | AtStep):
            steps.append(AnyItem() if number in stars else step)
            number += 1
        else:
            steps.append(step)
    return path, OwnedPattern(tuple(steps))


def parse_owned(text: str, root: Object, layer: Layer | None = None) -> OwnedPattern:
    path, pattern = _pattern(text, root)
    if not _ownable_end(root, path) or (
        layer == "edge" and _below_inheritable(root, path)
    ):
        raise DocumentError(path, "owns_place", {"at": text})
    return pattern


def _pattern_path(pattern: OwnedPattern) -> Path:
    return Path(
        tuple(AtStep(0) if isinstance(s, AnyItem) else s for s in pattern.steps)
    )


def check_owns(root: Object, owns: Owns, layer: Layer | None) -> None:
    if layer != "edge":
        return
    for pattern in owns:
        if isinstance(pattern, OwnedPlace):
            continue
        path = _pattern_path(pattern)
        if _below_inheritable(root, path):
            raise DocumentError(path, "owns_place")


def _step_matches(pattern_step: PatternStep, step: Step) -> bool:
    if isinstance(pattern_step, AnyItem):
        return isinstance(step, ItemStep | AtStep)
    return pattern_step == step


def _agree(pattern: OwnedPattern, path: Path) -> bool:
    return all(
        _step_matches(p, s) for p, s in zip(pattern.steps, path.steps, strict=False)
    )


def _prefix(above: Path, path: Path) -> bool:
    return path.steps[: len(above.steps)] == above.steps


def matches(pattern: Owned, path: Path) -> bool:
    if isinstance(pattern, OwnedPlace):
        return pattern.path == path
    return len(pattern.steps) == len(path.steps) and _agree(pattern, path)


def covers(pattern: Owned, path: Path) -> bool:
    if isinstance(pattern, OwnedPlace):
        return _prefix(pattern.path, path)
    return len(pattern.steps) <= len(path.steps) and _agree(pattern, path)


def under(path: Path, pattern: Owned) -> bool:
    if isinstance(pattern, OwnedPlace):
        return _prefix(path, pattern.path)
    return len(path.steps) <= len(pattern.steps) and _agree(pattern, path)
