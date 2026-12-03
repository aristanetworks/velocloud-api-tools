import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, Protocol

from pyvelo.engine.facts import Facts
from pyvelo.engine.json import Json, is_dict, is_list, whole
from pyvelo.engine.roles import ROLES, RoleKey
from pyvelo.engine.segments import segment_id
from pyvelo.engine.text import KeyValue

type Target = tuple[str | int, ...]

BINDINGS: Final = frozenset({"$item", "$value", "$segment", "$config"})
DEVICE_SETTINGS: Final = "deviceSettings"
NOTHING: Final[Target] = ()
_STEP: Final = re.compile(r"([a-z_]+)(?:\[([^\[\]]*)\])?")
_ARGS: Final = {"edges": 1, "hub_roles": 4, "segments": 1}


class Simulated(Protocol):
    @property
    def units(self) -> Mapping[str, Json]: ...
    @property
    def roles(self) -> Mapping[RoleKey, Json]: ...
    @property
    def facts(self) -> Facts: ...


class TemplateError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Selector:
    name: str
    args: tuple[str, ...] | None = None


@dataclass(frozen=True, slots=True)
class Template:
    text: str
    parts: tuple[tuple[Selector, ...], ...]


@dataclass(frozen=True, slots=True)
class Bindings:
    item: KeyValue | None
    value: Json
    segment: int | None
    config: int | None


def _selector(text: str, step: str) -> Selector:
    found = _STEP.fullmatch(step.strip())
    if found is None:
        raise TemplateError(f"{text!r}: {step!r} is not a step")
    name, args = found.groups()
    if args is None:
        return Selector(name)
    held = tuple(arg.strip() for arg in args.split(","))
    if any(not arg for arg in held):
        raise TemplateError(f"{text!r}: an empty argument in {step!r}")
    return Selector(name, held)


def _shape(text: str, part: tuple[Selector, ...], *, first: bool, last: bool) -> None:
    names = tuple(s.name for s in part)
    follows = names[-1:] == ("profile",)
    allowed = (
        {("edges", "profile"), ("hub_roles",)}
        if first
        else {("device_settings", "segments")}
    )
    if names not in allowed or follows == last:
        raise TemplateError(f"{text!r}: no form {'.'.join(names)!r} is read")
    for selector in part:
        wanted = _ARGS.get(selector.name)
        given = None if selector.args is None else len(selector.args)
        if given != wanted:
            raise TemplateError(f"{text!r}: {selector.name} takes {wanted} arguments")
    role = part[0].args[-1] if names == ("hub_roles",) and part[0].args else None
    if role is not None and not role.startswith("$") and role not in ROLES:
        raise TemplateError(f"{text!r}: {role!r} is not a role")


def parse_template(text: str) -> Template:
    parts: list[tuple[Selector, ...]] = []
    pieces = text.split("->")
    for index, piece in enumerate(pieces):
        if not piece.strip():
            raise TemplateError(f"{text!r}: an empty part")
        part = tuple(_selector(text, step) for step in piece.strip().split("."))
        _shape(text, part, first=index == 0, last=index == len(pieces) - 1)
        for selector in part:
            for arg in selector.args or ():
                if arg.startswith("$") and arg not in BINDINGS:
                    raise TemplateError(f"{text!r}: no binding {arg!r}")
                if arg == "$config" and index > 0:
                    raise TemplateError(f"{text!r}: $config only before a '->'")
        parts.append(part)
    return Template(text, tuple(parts))


def _bound(arg: str, bindings: Bindings) -> Json:
    match arg:
        case "$item":
            item = bindings.item
            return item if isinstance(item, str | int) else None
        case "$value":
            return bindings.value
        case "$segment":
            return bindings.segment
        case "$config":
            return bindings.config
        case _:
            return int(arg) if arg.isdigit() else arg


@dataclass(frozen=True, slots=True)
class Unbound:
    """A requirement whose target cannot be named: *binding* has no usable value."""

    binding: str


def _part_text(part: tuple[Selector, ...]) -> str:
    return ".".join(
        s.name if s.args is None else f"{s.name}[{', '.join(s.args)}]" for s in part
    )


def _role_target(args: list[Json], names: tuple[str, ...]) -> Target | Unbound:
    hub, cfg, segment, role = args
    number, inside = whole(cfg), whole(segment)
    if not isinstance(hub, str):
        return Unbound(names[0])
    if number is None:
        return Unbound(names[1])
    if inside is None:
        return Unbound(names[2])
    if not isinstance(role, str):
        return Unbound(names[3])
    return ("hub_roles", hub.lower(), number, inside, role)


def _edge_profile(
    edge: Json, part: tuple[Selector, ...], facts: Facts
) -> Target | int | Unbound:
    if not isinstance(edge, str):
        return Unbound((part[0].args or ("",))[0])
    if edge.lower() in facts.clusters:
        return NOTHING
    fact = facts.edges.get(edge.lower())
    if fact is None:
        return ("edges", edge.lower())
    if fact.profile is None:
        return Unbound(_part_text(part))
    return fact.profile


def _part(
    part: tuple[Selector, ...], bindings: Bindings, config: int | None, facts: Facts
) -> Target | int | Unbound:
    head = part[0]
    args = [_bound(arg, bindings) for arg in head.args or ()]
    if head.name == "hub_roles":
        return _role_target(args, head.args or ())
    if head.name == "edges":
        return _edge_profile(args[0], part, facts)
    arg = (part[1].args or ("",))[0]
    segment = whole(_bound(arg, bindings))
    if config is None:
        return Unbound("$config")
    if segment is None:
        return Unbound(arg)
    return ("segments", config, segment)


def named(template: Template, bindings: Bindings, facts: Facts) -> Target | Unbound:
    """What the template names once bound, ``NOTHING`` when it needs nothing."""
    config = bindings.config
    for part in template.parts:
        found = _part(part, bindings, config, facts)
        if not isinstance(found, int):
            return found
        config = found
    return Unbound(_part_text(template.parts[-1]))


def _segments_of(data: Json) -> frozenset[int]:
    held = data.get("segments") if is_dict(data) else None
    if not is_list(held):
        return frozenset()
    return frozenset(
        number for entry in held if (number := whole(segment_id(entry))) is not None
    )


class Presence:
    """Whether targets are present in one state; its own segments are read once."""

    def __init__(self, state: Simulated, config: int | None) -> None:
        self.state: Simulated = state
        self.config: int | None = config
        self.segments: frozenset[int] | None = None

    def own_segments(self) -> frozenset[int] | None:
        unit = self.state.units.get(DEVICE_SETTINGS)
        if not is_dict(unit):
            return None
        if self.segments is None:
            self.segments = _segments_of(unit.get("data"))
        return self.segments

    def __call__(self, target: Target) -> bool:
        match target:
            case ():
                return True
            case ("hub_roles", str(hub), int(cfg), int(segment), str(role)) if (
                role in ROLES
            ):
                return RoleKey(hub, cfg, segment, role) in self.state.roles  # pyright: ignore[reportArgumentType] (a role, checked above)
            case ("segments", int(cfg), int(segment)):
                own = self.own_segments() if cfg == self.config else None
                if own is not None:
                    return segment in own
                return segment in self.state.facts.profile_segments.get(
                    cfg, frozenset()
                )
            case ("edges", str(edge)):
                fact = self.state.facts.edges.get(edge)
                return fact is not None and fact.profile is not None
            case _:
                return False


def present(state: Simulated, target: Target, config: int | None) -> bool:
    return Presence(state, config)(target)


def holds(state: Simulated, template: Template, bindings: Bindings) -> bool:
    target = named(template, bindings, state.facts)
    return not isinstance(target, Unbound) and present(state, target, bindings.config)
