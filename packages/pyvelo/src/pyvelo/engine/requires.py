import functools
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Final, Protocol, cast

from pyvelo.engine.annotations import Requires, SegmentBinding
from pyvelo.engine.contracts import role_call
from pyvelo.engine.derive import ROW_ANNOTATIONS, row_kind
from pyvelo.engine.diff import Edit, Set
from pyvelo.engine.effective import VIEWED, running_providers
from pyvelo.engine.facts import Facts
from pyvelo.engine.jobs import (
    EditJob,
    Ends,
    Folded,
    Footprint,
    Pointer,
    Unplaced,
    added,
    data_of,
    ends_of,
    fold,
    module_jobs,
    pointers_of,
    record_of,
    root_of,
    scope_of,
)
from pyvelo.engine.json import Absent, Json, is_dict, is_list, whole
from pyvelo.engine.names import NAME_ANNOTATIONS, named_kind
from pyvelo.engine.order import Job, Start
from pyvelo.engine.pairing import ListKeys, key_of
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import (
    Layer,
    Place,
    Scope,
    entry_place,
    field_place,
    item_place,
    root_place,
    tuple_place,
    variant,
)
from pyvelo.engine.roles import (
    ROLE_UNIT,
    ROLES,
    Role,
    RoleEdit,
    RoleKey,
    declares_roles,
    enable_needs,
    removed_with,
    role_places,
)
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    List,
    Map,
    Object,
    Tuple,
    also_changed_by,
    fields_reaching,
    reaches,
)
from pyvelo.engine.segments import SEGMENTS, segment_id, segment_numbers
from pyvelo.engine.text import KeyValue
from pyvelo.engine.validate import Located, located
from pyvelo.engine.writing import within

BINDINGS: Final = frozenset({"$item", "$value", "$segment", "$config"})
DEVICE_SETTINGS: Final = "deviceSettings"
_STEP: Final = re.compile(r"([a-z_]+)(?:\[([^\[\]]*)\])?")
_ARGS: Final = {"edges": 1, "hub_roles": 4, "hub_lists": 4, "segments": 1}
_REQUIRES: Final = (Requires,)
_REFERENCES: Final = (Requires, *ROW_ANNOTATIONS, *NAME_ANNOTATIONS)
_SEGMENTS_KIND: Final = "segments"
_USED_BY_RULES: Final[tuple[Role, ...]] = ("hub", "backhaul")
_ORDER: Final = tuple(MODULE_ROOTS)


class Simulated(Protocol):
    @property
    def units(self) -> Mapping[str, Json]: ...
    @property
    def roles(self) -> Mapping[RoleKey, Json]: ...
    @property
    def facts(self) -> Facts: ...
    @property
    def layer(self) -> Layer: ...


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
        {("edges", "profile"), ("hub_roles",), ("hub_lists",)}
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
    on_role = names in {("hub_roles",), ("hub_lists",)}
    role = part[0].args[-1] if on_role and part[0].args else None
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
class SetMember:
    set: str
    segment: int | None
    member: str | int
    configuration: int | None = None


@dataclass(frozen=True, slots=True)
class SegmentOn:
    configuration: int
    segment: int


@dataclass(frozen=True, slots=True)
class RoleEnabled:
    key: RoleKey


@dataclass(frozen=True, slots=True)
class HubListed:
    key: RoleKey


@dataclass(frozen=True, slots=True)
class EdgeKnown:
    name: str


@dataclass(frozen=True, slots=True)
class Unbound:
    """A requirement whose target cannot be named: *binding* has no usable value."""

    template: str
    binding: str
    path: Path


@dataclass(frozen=True, slots=True)
class Unassigned:
    """A hub listed in a segment its own profile does not assign."""

    hub: str
    profile: int
    segment: int
    path: Path


@dataclass(frozen=True, slots=True)
class ObjectKnown:
    kind: str
    logical_id: str


@dataclass(frozen=True, slots=True)
class NameFree:
    """No stored object of *kind* holds *name*, compared without regard to case."""

    kind: str
    name: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", self.name.casefold())


@dataclass(frozen=True, slots=True)
class ProfileKnown:
    handle: str


@dataclass(frozen=True, slots=True)
class SegmentNamed:
    """Segment *segment* still holds the name its configurations were read with."""

    segment: int


@dataclass(frozen=True, slots=True)
class HaOff:
    configuration: int | None


type Fact = (
    SetMember
    | SegmentOn
    | RoleEnabled
    | HubListed
    | EdgeKnown
    | Unbound
    | ObjectKnown
    | NameFree
    | ProfileKnown
    | SegmentNamed
    | HaOff
)


def _role_text(key: RoleKey) -> str:
    return f"{key.hub}, {key.configuration_id}, {key.segment_id}, {key.role}"


type _EnterpriseFact = ObjectKnown | NameFree | ProfileKnown | SegmentNamed


def _enterprise_shown(fact: _EnterpriseFact) -> str:
    match fact:
        case ObjectKnown():
            return f"{fact.kind}[{fact.logical_id}]"
        case NameFree():
            return f"{fact.kind}.names[{fact.name}]"
        case ProfileKnown():
            return f"profiles[{fact.handle}]"
        case SegmentNamed():
            return f"segments.numbers[{fact.segment}].name"


def _enterprise_order(fact: _EnterpriseFact) -> tuple[int, str]:
    match fact:
        case ProfileKnown():
            return (6, repr((fact.handle,)))
        case ObjectKnown():
            return (7, repr((fact.kind, fact.logical_id)))
        case NameFree():
            return (8, repr((fact.kind, fact.name)))
        case SegmentNamed():
            return (9, repr((fact.segment,)))


def shown(fact: Fact) -> str:  # noqa: PLR0911 (one case per fact kind)
    match fact:
        case SetMember():
            text = f"{fact.set}[{fact.segment}, {fact.member}]"
            if fact.configuration is None:
                return text
            return f"configurations[{fact.configuration}].{text}"
        case SegmentOn():
            return (
                f"configurations[{fact.configuration}]"
                f".device_settings.segments[{fact.segment}]"
            )
        case HubListed():
            return f"hub_lists[{_role_text(fact.key)}]"
        case RoleEnabled():
            return f"hub_roles[{_role_text(fact.key)}]"
        case EdgeKnown():
            return f"edges[{fact.name}]"
        case Unbound():
            return fact.template
        case HaOff(configuration=config):
            return f"configurations[{config}].deviceSettings.ha disabled"
        case ObjectKnown() | NameFree() | ProfileKnown() | SegmentNamed():
            return _enterprise_shown(fact)


def _role_fields(key: RoleKey) -> tuple[object, ...]:
    return (key.hub, key.configuration_id, key.segment_id, key.role)


def fact_order(fact: Fact) -> tuple[int, str]:  # noqa: PLR0911 (one case per fact kind)
    match fact:
        case EdgeKnown():
            return (0, repr((fact.name,)))
        case RoleEnabled():
            return (1, repr(_role_fields(fact.key)))
        case HubListed():
            return (2, repr(_role_fields(fact.key)))
        case SegmentOn():
            return (3, repr((fact.configuration, fact.segment)))
        case SetMember():
            held = (fact.set, fact.segment, fact.member)
            if fact.configuration is not None:
                held = (*held, fact.configuration)
            return (4, repr(held))
        case Unbound():
            return (5, repr((fact.template, fact.binding, fact.path)))
        case HaOff(configuration=config):
            return (10, repr((config,)))
        case ObjectKnown() | NameFree() | ProfileKnown() | SegmentNamed():
            return _enterprise_order(fact)


@dataclass(frozen=True, slots=True)
class _Failed:
    binding: str


def _part_text(part: tuple[Selector, ...]) -> str:
    return ".".join(
        s.name if s.args is None else f"{s.name}[{', '.join(s.args)}]" for s in part
    )


def _role_target(
    args: list[Json], names: tuple[str, ...], facts: Facts, *, listed: bool
) -> RoleEnabled | HubListed | _Failed:
    hub, cfg, segment, role = args
    number, inside = whole(cfg), whole(segment)
    if not isinstance(hub, str):
        return _Failed(names[0])
    if number is None:
        return _Failed(names[1])
    if inside is None:
        return _Failed(names[2])
    if not isinstance(role, str):
        return _Failed(names[3])
    if listed:
        return HubListed(RoleKey(hub.lower(), number, inside, cast("Role", role)))
    key = RoleKey(hub.lower(), facts.roles_of(number), inside, cast("Role", role))
    return RoleEnabled(key)


def _edge_profile(
    edge: Json, part: tuple[Selector, ...], facts: Facts
) -> EdgeKnown | int | _Failed | None:
    if not isinstance(edge, str):
        return _Failed((part[0].args or ("",))[0])
    if edge.lower() in facts.clusters:
        return None
    fact = facts.edges.get(edge.lower())
    if fact is None:
        return EdgeKnown(edge.lower())
    if fact.profile is None:
        return _Failed(_part_text(part))
    return fact.profile


def _part(
    part: tuple[Selector, ...], bindings: Bindings, config: int | None, facts: Facts
) -> Fact | int | _Failed | None:
    head = part[0]
    args = [_bound(arg, bindings) for arg in head.args or ()]
    if head.name in {"hub_roles", "hub_lists"}:
        listed = head.name == "hub_lists"
        return _role_target(args, head.args or (), facts, listed=listed)
    if head.name == "edges":
        return _edge_profile(args[0], part, facts)
    arg = (part[1].args or ("",))[0]
    segment = whole(_bound(arg, bindings))
    if config is None:
        return _Failed("$config")
    if segment is None:
        return _Failed(arg)
    return SegmentOn(config, segment)


def named(template: Template, bindings: Bindings, facts: Facts) -> Fact | str | None:
    """What the template names once bound, the binding that fails, or ``None``."""
    config = bindings.config
    for part in template.parts:
        found = _part(part, bindings, config, facts)
        if isinstance(found, _Failed):
            return found.binding
        if not isinstance(found, int):
            return found
        config = found
    return _part_text(template.parts[-1])


type StoredRows = Mapping[str, Sequence[Json]]


def _row_text(row: Json, key: str) -> str | None:
    found = row.get(key) if is_dict(row) else None
    return found if isinstance(found, str) else None


class Exists:
    """Whether facts exist in one state; what its modules create is read once."""

    def __init__(
        self, state: Simulated, config: int | None, *, objects: StoredRows | None = None
    ) -> None:
        self.state: Simulated = state
        self.config: int | None = config
        self.objects: StoredRows | None = objects
        self.segments: frozenset[int] | None = None
        self.members: frozenset[SetMember] | None = None
        self.viewed: frozenset[str] = frozenset()
        self.listed: frozenset[RoleKey] | None = None
        self.held: dict[str, tuple[frozenset[str], frozenset[str]]] = {}

    def stored(self, kind: str) -> tuple[frozenset[str], frozenset[str]] | None:
        """The logical IDs and names of the stored objects of *kind*, if given."""
        if self.objects is None:
            return None
        if kind not in self.held:
            rows = self.objects.get(kind, ())
            ids = (_row_text(row, "logicalId") for row in rows)
            names = (_row_text(row, "name") for row in rows)
            self.held[kind] = (
                frozenset(i.lower() for i in ids if i),
                frozenset(n.casefold() for n in names if n is not None),
            )
        return self.held[kind]

    def own_segments(self) -> frozenset[int] | None:
        unit = self.state.units.get(DEVICE_SETTINGS)
        if not is_dict(unit):
            return None
        if self.segments is None:
            self.segments = segment_numbers(unit.get("data"))
        return self.segments

    def own_listed(self) -> frozenset[RoleKey]:
        unit = self.state.units.get(DEVICE_SETTINGS)
        if self.config is None or not is_dict(unit):
            return frozenset()
        if self.listed is None:
            root = root_of(DEVICE_SETTINGS)
            self.listed = frozenset(role_places(root, unit.get("data"), self.config))
        return self.listed

    def created_members(self) -> frozenset[SetMember]:
        if self.members is None:
            found: set[SetMember] = set()
            for module, unit in self.state.units.items():
                if module not in MODULE_ROOTS:
                    continue
                facts, layer = self.state.facts, self.state.layer
                held, viewed = providers(
                    module, data_of(unit), self.config, facts, layer
                )
                self.viewed |= viewed
                found.update(SetMember(*at.set, at.member) for at in held)
            self.members = frozenset(found)
        return self.members

    def __call__(self, fact: Fact) -> bool:
        if isinstance(fact, HubListed):
            return fact.key in self.own_listed()
        return self.holds(fact)

    def holds(self, fact: Fact) -> bool:  # noqa: PLR0911 (one case per fact kind)
        match fact:
            case RoleEnabled(key=key):
                return key.role in ROLES and key in self.state.roles
            case SegmentOn(configuration=cfg, segment=segment):
                own = self.own_segments() if cfg == self.config else None
                if own is not None:
                    return segment in own
                return segment in self.state.facts.profile_segments.get(
                    cfg, frozenset()
                )
            case EdgeKnown(name=edge):
                found = self.state.facts.edges.get(edge)
                return found is not None and found.profile is not None and found.id >= 0
            case SetMember():
                return self.member_holds(fact)
            case ObjectKnown() | NameFree():
                return self.object_holds(fact)
            case SegmentNamed():
                return True
            case _:
                return False

    def member_holds(self, fact: SetMember) -> bool:
        if fact.configuration not in {None, self.config}:
            return False
        own = replace(fact, configuration=None)
        if own in self.created_members():
            return True
        if fact.set in self.viewed:
            return False
        return fact.member in self.state.facts.inherited.get(
            (fact.set, fact.segment), ()
        )

    def object_holds(self, fact: ObjectKnown | NameFree) -> bool:
        held = self.stored(fact.kind)
        if held is None:
            return True
        if isinstance(fact, ObjectKnown):
            return fact.logical_id.lower() in held[0]
        return fact.name not in held[1]


def holds(state: Simulated, template: Template, bindings: Bindings) -> bool:
    target = named(template, bindings, state.facts)
    if target is None:
        return True
    return not isinstance(target, str) and Exists(state, bindings.config)(target)


@dataclass(frozen=True, slots=True)
class Requirement:
    path: Path
    template: Template
    bindings: Bindings
    blocks_delete: bool = True
    at_write: bool = False


@functools.cache
def _template(text: str) -> Template:
    return parse_template(text)


@dataclass(slots=True)
class _Walk:
    scope: Scope
    config: int | None
    found: list[Requirement] = field(default_factory=list[Requirement])
    reach: tuple[type, ...] = _REQUIRES
    objects: list[tuple[ObjectKnown, Path]] = field(
        default_factory=list[tuple[ObjectKnown, Path]]
    )

    def value(self, place: Place, value: Json, path: Path, segment: int | None) -> None:
        if not reaches(place.node, self.reach):
            return
        chosen = variant(place, value)
        if chosen is None:
            return
        node = chosen.node
        if isinstance(node, Object) and is_dict(value):
            self.fields(chosen, node, value, (path, segment))
        elif isinstance(node, List) and is_list(value):
            self.items(chosen, value, path, segment)
        elif isinstance(node, Map) and is_dict(value):
            for key, item in value.items():
                at = path.child(EntryStep(key))
                self.value(entry_place(chosen, key), item, at, segment)
        elif isinstance(node, Tuple) and is_list(value):
            for index, item in enumerate(value[: len(node.items)]):
                at = path.child(AtStep(index))
                self.value(tuple_place(chosen, index), item, at, segment)

    def fields(
        self,
        place: Place,
        node: Object,
        value: dict[str, Json],
        at: tuple[Path, int | None],
    ) -> None:
        path, segment = at
        for found in fields_reaching(node, self.reach):
            held = found.held_value(value)
            if isinstance(held, Absent):
                continue
            here = field_place(place, found)
            below = path.child(FieldStep(found.wire))
            kind = row_kind(found) or named_kind(found)
            if kind is not None and isinstance(held, str) and held:
                self.objects.append((ObjectKnown(kind, held.lower()), below))
            for marked in found.annotations:
                if isinstance(marked, Requires):
                    self.mark(marked, here, held, (below, segment))
            self.value(here, held, below, segment)

    def items(
        self, place: Place, value: list[Json], path: Path, segment: int | None
    ) -> None:
        keys = ListKeys(place, value, self.scope)
        found = None if place.field is None else place.field.annotation(SegmentBinding)
        binds = found is not None and found.reader == "enclosing_item"
        for index, item in enumerate(value):
            at = path.child(keys.step(value, index))
            held = whole(segment_id(item)) if binds else segment
            self.value(item_place(place, AtStep(index)), item, at, held)

    def mark(
        self, marked: Requires, place: Place, held: Json, at: tuple[Path, int | None]
    ) -> None:
        path, segment = at
        template = _template(marked.template)
        chosen = variant(place, held)
        if chosen is not None and isinstance(chosen.node, List) and is_list(held):
            keys = ListKeys(chosen, held, self.scope)
            for index, item in enumerate(held):
                bound = Bindings(
                    key_of(chosen, item, self.scope), None, segment, self.config
                )
                step = keys.step(held, index)
                self.found.append(
                    Requirement(
                        path.child(step),
                        template,
                        bound,
                        marked.blocks_delete,
                        marked.at_write,
                    )
                )
            return
        bound = Bindings(None, held, segment, self.config)
        self.found.append(
            Requirement(path, template, bound, marked.blocks_delete, marked.at_write)
        )


def _walked(
    module: str,
    data: Json,
    configuration_id: int | None,
    layer: Layer,
    reach: tuple[type, ...],
) -> _Walk:
    walk = _Walk(scope_of(module, layer), configuration_id, reach=reach)
    if module in MODULE_ROOTS:
        walk.value(root_place(root_of(module)), data, Path(()), None)
    return walk


@dataclass(frozen=True, slots=True)
class References:
    """What a module's data requires, and the objects its fields name."""

    requirements: tuple[Requirement, ...]
    objects: tuple[tuple[ObjectKnown, Path], ...]


def references(
    module: str, data: Json, configuration_id: int | None, layer: Layer
) -> References:
    walk = _walked(module, data, configuration_id, layer, _REFERENCES)
    return References(tuple(walk.found), tuple(walk.objects))


def requirements(
    module: str,
    data: Json,
    configuration_id: int | None,
    layer: Layer,
) -> tuple[Requirement, ...]:
    return tuple(_walked(module, data, configuration_id, layer, _REQUIRES).found)


def _segment_items(data: Json, scope: Scope, root: Object) -> list[tuple[int, Path]]:
    held = data.get(SEGMENTS) if is_dict(data) else None
    found = root.by_wire_or_key.get(SEGMENTS)
    if not is_list(held) or found is None:
        return []
    place = variant(field_place(root_place(root), found), held)
    if place is None or not isinstance(place.node, List):
        return []
    keys = ListKeys(place, held, scope)
    return [
        (number, Path((FieldStep(SEGMENTS), keys.step(held, index))))
        for index, item in enumerate(held)
        if (number := whole(segment_id(item))) is not None
    ]


def _pointed(target: Fact) -> tuple[Fact, ...]:
    if not isinstance(target, RoleEnabled) or target.key.role not in _USED_BY_RULES:
        return (target,)
    return tuple(RoleEnabled(replace(target.key, role=r)) for r in _USED_BY_RULES)


def providers(
    module: str, data: Json, config: int | None, facts: Facts, layer: Layer
) -> tuple[tuple[Located, ...], frozenset[str]]:
    """What *data* provides, an edge's interfaces and networks as it runs them."""
    found = located(root_of(module), data, scope_of(module, layer))[0]
    if module != DEVICE_SETTINGS or layer != "edge" or config is None:
        return found, frozenset()
    if config not in facts.profile_settings:
        return found, frozenset()
    profile, model = facts.profile_settings[config], facts.models.get(config)
    running = running_providers(root_of(module), data, profile, model)
    if running is None:
        return found, frozenset()
    kept = tuple(at for at in found if at.set[0] not in VIEWED)
    return (*kept, *running), VIEWED


def read_marks(  # noqa: PLR0913 (the references a caller already walked are passed in)
    module: str,
    data: Json,
    config: int | None,
    facts: Facts,
    layer: Layer,
    *,
    found: References | None = None,
) -> tuple[Footprint[Fact], tuple[Unbound, ...]]:
    """The module data's footprint, and the requirements it cannot bind."""
    root, scope = root_of(module), scope_of(module, layer)
    creates: list[tuple[Fact, Path]] = []
    points_at: list[tuple[Fact, Path]] = []
    needs: list[tuple[Fact, Path]] = []
    at_write: list[tuple[Fact, Path]] = []
    unbound: list[Unbound] = []
    _, refers = located(root, data, scope, given=facts.inherited)
    sets, viewed = providers(module, data, config, facts, layer)
    creates.extend(
        (SetMember(*at.set, at.member), at.path)
        for at in sets
        if at.set[0] in viewed or at.member not in facts.inherited.get(at.set, ())
    )
    referred = [(SetMember(*at.set, at.member), at.path) for at in refers if at.in_use]
    points_at.extend(referred)
    if found is None:
        found = references(module, data, config, layer)
    for each in found.requirements:
        target = named(each.template, each.bindings, facts)
        if isinstance(target, str):
            unbound.append(Unbound(each.template.text, target, each.path))
        elif target is not None:
            if each.blocks_delete:
                points_at.extend((p, each.path) for p in _pointed(target))
            (at_write if each.at_write else needs).append((target, each.path))
    for known, path in found.objects:
        points_at.append((known, path))
        if known.kind != _SEGMENTS_KIND:
            at_write.append((known, path))
    if module == DEVICE_SETTINGS and config is not None:
        creates.extend(
            (SegmentOn(config, number), path)
            for number, path in _segment_items(data, scope, root)
        )
        listed = role_places(root, data, config)
        creates.extend((HubListed(key), path) for key, path in listed.items())
        points_at.extend(
            (EdgeKnown(key.hub), path)
            for key, path in listed.items()
            if key.hub not in facts.clusters
        )
    footprint = Footprint(
        tuple(creates), tuple(points_at), tuple(needs), (*referred, *at_write)
    )
    return footprint, tuple(unbound)


def marks(
    module: str,
    data: Json,
    config: int | None,
    facts: Facts,
    layer: Layer,
) -> Footprint[Fact]:
    return read_marks(module, data, config, facts, layer)[0]


@functools.cache
def changes(target: str) -> frozenset[str]:
    return frozenset({target, *also_changed_by(target)})


@functools.cache
def role_modules() -> tuple[str, ...]:
    return tuple(sorted(m for m in MODULE_ROOTS if declares_roles(root_of(m))))


def read_order(units: Mapping[str, Json]) -> dict[str, tuple[int, int, str]]:
    read = list(units)
    return {
        module: (
            module != DEVICE_SETTINGS,
            read.index(module) if module in read else len(read) + _ORDER.index(module),
            module,
        )
        for module in (*read, *_ORDER)
    }


def configuration_of(state: Simulated, roles: Sequence[RoleEdit]) -> int | None:
    order = read_order(state.units)
    for module in sorted(state.units, key=order.__getitem__):
        found = whole(record_of(state.units[module]).get("configurationId"))
        if found is not None:
            return found
    keys = sorted((*state.roles, *(edit.key for edit in roles)))
    return keys[0].configuration_id if keys else None


type _Read = tuple[Footprint[Fact], tuple[Unbound, ...]]


type _References = Callable[[str, Json], References]


def _references_reader(config: int | None, layer: Layer) -> _References:
    held: dict[tuple[str, int], tuple[Json, References]] = {}

    def read(module: str, data: Json) -> References:
        found = held.get((module, id(data)))
        if found is not None and found[0] is data:
            return found[1]
        result = references(module, data, config, layer)
        held[module, id(data)] = (data, result)
        return result

    return read


def _reader(
    config: int | None, facts: Facts, layer: Layer, found: _References
) -> Callable[[str, Json], _Read]:
    held: dict[tuple[str, int], tuple[Json, _Read]] = {}

    def read(module: str, data: Json) -> _Read:
        known = held.get((module, id(data)))
        if known is not None and known[0] is data:
            return known[1]
        result = read_marks(
            module, data, config, facts, layer, found=found(module, data)
        )
        held[module, id(data)] = (data, result)
        return result

    return read


def role_path(key: RoleKey) -> Path:
    return Path((ItemStep((key.hub, key.configuration_id, key.segment_id, key.role)),))


def _role_pointer(key: RoleKey) -> tuple[Fact, Pointer]:
    path = role_path(key)
    return HubListed(key), Pointer(ROLE_UNIT, fold(path), path)


def _role_pointers(key: RoleKey) -> tuple[tuple[Fact, Pointer], ...]:
    fact, pointer = _role_pointer(key)
    return (fact, pointer), (EdgeKnown(key.hub), pointer)


def _role_job(edit: RoleEdit, *, sent: bool) -> Job[Fact, Pointer]:
    """A role call's job; one never *sent* waits as a call would but changes no role."""
    key = edit.key
    if edit.after is not None:
        needed = enable_needs(key)
        return Job(
            ROLE_UNIT,
            needs_before=(SegmentOn(key.configuration_id, key.segment_id),),
            needs_at_write=() if needed is None else (RoleEnabled(needed),),
            creates=frozenset({RoleEnabled(key)} if sent else ()),
            starts_pointing=_role_pointers(key) if sent else (),
        )
    gone = (key, *removed_with(key))
    return Job(
        ROLE_UNIT,
        deletes=tuple(sorted((RoleEnabled(g) for g in gone), key=fact_order)),
        stops_pointing=frozenset(
            held for g in gone if sent for held in _role_pointers(g)
        ),
    )


def role_jobs(roles: Sequence[RoleEdit]) -> tuple[EditJob[RoleEdit, Fact], ...]:
    return tuple(
        EditJob(
            edit,
            role_path(edit.key),
            _role_job(edit, sent=role_call(edit, None) is not None),
        )
        for edit in sorted(roles, key=lambda e: e.key)
    )


def _cached(exists: Exists) -> Callable[[Fact], bool]:
    known: dict[Fact, bool] = {}

    def held(fact: Fact) -> bool:
        if fact not in known:
            known[fact] = exists(fact)
        return known[fact]

    return held


def _start(
    state: Simulated,
    config: int | None,
    marks: Callable[[str, Json], Footprint[Fact]],
    objects: StoredRows | None,
) -> Start[Fact, Pointer]:
    pointers = dict(pointers_of(state.units, marks))
    for key in sorted(state.roles):
        for fact, pointer in _role_pointers(key):
            pointers[fact] = (*pointers.get(fact, ()), pointer)
    exists = _cached(Exists(state, config, objects=objects))
    return Start(exists, pointers, frozenset({ROLE_UNIT}))


def _holders(path: Path) -> list[Folded]:
    """The items holding *path*, innermost first, out to the first holding fields."""
    steps = path.steps
    found: list[Folded] = []
    for at in reversed(range(len(steps))):
        if isinstance(steps[at], ItemStep | EntryStep | AtStep):
            found.append(fold(Path(steps[: at + 1])))
            if at + 1 < len(steps):
                break
    return found


def _given_to(job: Job[Fact, Pointer], found: Unplaced[Fact]) -> Job[Fact, Pointer]:
    pointer = (found.fact, Pointer(found.module, fold(found.path), found.path))
    match found.change:
        case "creates":
            return replace(job, creates=job.creates | {found.fact})
        case "deletes":
            return replace(
                job, deletes=tuple(dict.fromkeys((*job.deletes, found.fact)))
            )
        case "stops_pointing":
            return replace(job, stops_pointing=job.stops_pointing | {pointer})
        case "starts_pointing":
            starts = (*job.starts_pointing, pointer)
            return replace(job, starts_pointing=tuple(dict.fromkeys(starts)))
        case "needs_before":
            needs = (*job.needs_before, found.fact)
            return replace(job, needs_before=tuple(dict.fromkeys(needs)))
        case _:
            needs = (*job.needs_at_write, found.fact)
            return replace(job, needs_at_write=tuple(dict.fromkeys(needs)))


def _placed_in_items(
    jobs: tuple[EditJob[Edit, Fact], ...], unplaced: tuple[Unplaced[Fact], ...]
) -> tuple[tuple[EditJob[Edit, Fact], ...], tuple[Unplaced[Fact], ...]]:
    """Each change no edit covers, given to the edits in the nearest item holding it."""
    given = list(jobs)
    left: list[Unplaced[Fact]] = []
    for found in unplaced:
        inside: list[int] = []
        for holder in _holders(found.path):
            inside = [
                at
                for at, each in enumerate(given)
                if each.job.target == found.module
                and fold(each.path)[: len(holder)] == holder
            ]
            if inside:
                break
        if not inside:
            left.append(found)
        for at in inside:
            each = given[at]
            given[at] = EditJob(each.edit, each.path, _given_to(each.job, found))
    return tuple(given), tuple(left)


def start_of(
    state: Simulated, config: int | None, *, objects: StoredRows | None = None
) -> Start[Fact, Pointer]:
    return _start(
        state,
        config,
        lambda m, d: marks(m, d, config, state.facts, state.layer),
        objects,
    )


@dataclass(frozen=True, slots=True)
class Jobs:
    jobs: tuple[EditJob[Edit | RoleEdit, Fact], ...]
    start: Start[Fact, Pointer]
    ends: Mapping[str, Ends]
    config: int | None
    unbound: tuple[tuple[str, Unbound], ...]
    unplaced: tuple[Unplaced[Fact], ...]
    pointers: Callable[[Mapping[str, Json]], Mapping[Fact, tuple[Pointer, ...]]]
    layer: Layer
    unassigned: tuple[tuple[str, Unassigned], ...] = ()


def _unbound(
    ends: Mapping[str, Ends], read: Callable[[str, Json], _Read]
) -> tuple[tuple[str, Unbound], ...]:
    found: list[tuple[str, Unbound]] = []
    for module, at in ends.items():
        before, after = (
            [((u.template, u.binding), u.path) for u in read(module, data)[1]]
            for data in (at.start, at.end)
        )
        found.extend(
            (module, Unbound(template, binding, path))
            for (template, binding), path in added(after, before)
        )
    return tuple(found)


def _unassigned_one(
    found: Requirement, config: int | None, facts: Facts
) -> Unassigned | None:
    if found.template.parts[0][0].name != "edges":
        return None
    target = named(found.template, found.bindings, facts)
    hub = found.bindings.item
    if not isinstance(target, SegmentOn) or target.configuration == config:
        return None
    assigned = facts.profile_segments.get(target.configuration)
    if not isinstance(hub, str) or assigned is None or target.segment in assigned:
        return None
    return Unassigned(hub.lower(), target.configuration, target.segment, found.path)


def _unassigned(
    ends: Mapping[str, Ends], config: int | None, facts: Facts, read: _References
) -> tuple[tuple[str, Unassigned], ...]:
    found: dict[tuple[str, Unassigned], None] = {}
    for module, at in ends.items():
        held = {(r.template.text, r.path) for r in read(module, at.start).requirements}
        for each in read(module, at.end).requirements:
            if (each.template.text, each.path) in held:
                continue
            made = _unassigned_one(each, config, facts)
            if made is not None:
                found[module, made] = None
    return tuple(found)


_HA_ENABLED = Path((FieldStep("ha"), FieldStep("enabled")))
_HA_INTERFACE = Path((FieldStep("ha"), FieldStep("interface")))


def _ha(value: Json) -> dict[str, Json]:
    held = value.get("ha") if is_dict(value) else None
    return held if is_dict(held) else {}


def _ha_change(
    jobs: list[EditJob[Edit | RoleEdit, Fact]], settings: Ends, config: int | None
) -> None:
    old, new = _ha(settings.start), _ha(settings.end)
    target = DEVICE_SETTINGS
    if (
        old.get("enabled") is not True
        or old.get("interface", "GE1") == new.get("interface", "GE1")
        or not new
    ):
        return
    interface = next(
        (
            at
            for at, job in enumerate(jobs)
            if job.job.target == target and within(_HA_INTERFACE, job.path)
        ),
        None,
    )
    if interface is None:
        return
    gate = HaOff(config)
    for at, job in enumerate(jobs):
        if job.job.target != target:
            continue
        requirements = (*job.job.needs_before, gate)
        extra = (
            (Set(_HA_ENABLED, before=False, after=True),)
            if at == interface and new.get("enabled") is True
            else ()
        )
        jobs[at] = replace(
            job, job=replace(job.job, needs_before=requirements), extra=extra
        )
    jobs.append(
        EditJob(
            Set(_HA_ENABLED, before=True, after=False),
            _HA_ENABLED,
            Job(target, creates=frozenset({gate})),
        )
    )


def jobs_of(
    pending: Mapping[str, tuple[Edit, ...]],
    roles: Sequence[RoleEdit],
    state: Simulated,
    *,
    objects: StoredRows | None = None,
    address: str | None = None,
) -> Jobs:
    """The jobs of *pending* and *roles*, where they start, and what cannot be bound."""
    config = configuration_of(state, roles)
    found = _references_reader(config, state.layer)
    read = _reader(config, state.facts, state.layer, found)

    def footprint(module: str, data: Json) -> Footprint[Fact]:
        return read(module, data)[0]

    order = read_order(state.units)
    modules = sorted((m for m in pending if m in MODULE_ROOTS), key=order.__getitem__)
    ends = ends_of(pending, state.units, modules, state.layer)
    start = _start(state, config, footprint, objects)
    calls = role_jobs(roles)
    edited = module_jobs(
        pending,
        ends,
        marks=footprint,
        exists=start.exists,
        ordered=fact_order,
        others=[_role_job(call.edit, sent=True) for call in calls],
        layer=state.layer,
    )
    every: list[EditJob[Edit | RoleEdit, Fact]] = [
        EditJob(call.edit, call.path, call.job) for call in calls
    ]
    placed, unplaced = _placed_in_items(edited.jobs, edited.unplaced)
    every.extend(EditJob(job.edit, job.path, job.job) for job in placed)
    if state.layer == "edge" and DEVICE_SETTINGS in ends:
        _ha_change(every, ends[DEVICE_SETTINGS], config)
    made = Jobs(
        tuple(every),
        start,
        ends,
        config,
        _unbound(ends, read),
        unplaced,
        lambda units: pointers_of(units, footprint),
        state.layer,
        _unassigned(ends, config, state.facts, found),
    )
    return made if address is None else _Addressed(address, config).jobs(made)


@dataclass(frozen=True, slots=True)
class _Addressed:
    """One configuration's jobs among others: its modules and set members named."""

    address: str
    config: int | None

    def target(self, name: str) -> str:
        return f"{self.address}.{name}" if name in MODULE_ROOTS else name

    def fact(self, fact: Fact) -> Fact:
        if isinstance(fact, SetMember) and fact.configuration is None:
            return replace(fact, configuration=self.config)
        return fact

    def pointing(self, held: tuple[Fact, Pointer]) -> tuple[Fact, Pointer]:
        fact, pointer = held
        return self.fact(fact), replace(pointer, target=self.target(pointer.target))

    def facts(self, found: Sequence[Fact]) -> tuple[Fact, ...]:
        return tuple(dict.fromkeys(self.fact(f) for f in found))

    def job(self, job: Job[Fact, Pointer]) -> Job[Fact, Pointer]:
        return replace(
            job,
            target=self.target(job.target),
            needs_before=self.facts(job.needs_before),
            needs_at_write=self.facts(job.needs_at_write),
            creates=frozenset(self.fact(f) for f in job.creates),
            deletes=self.facts(job.deletes),
            stops_pointing=frozenset(self.pointing(p) for p in job.stops_pointing),
            starts_pointing=tuple(
                dict.fromkeys(self.pointing(p) for p in job.starts_pointing)
            ),
        )

    def pointers(
        self, found: Mapping[Fact, Sequence[Pointer]]
    ) -> dict[Fact, tuple[Pointer, ...]]:
        moved: dict[Fact, dict[Pointer, None]] = {}
        for fact, held in found.items():
            into = moved.setdefault(self.fact(fact), {})
            for pointer in held:
                into[replace(pointer, target=self.target(pointer.target))] = None
        return {fact: tuple(held) for fact, held in moved.items()}

    def own(self, units: Mapping[str, Json]) -> dict[str, Json]:
        prefix = f"{self.address}."
        return {
            name.removeprefix(prefix): unit
            for name, unit in units.items()
            if name.startswith(prefix)
        }

    def jobs(self, made: Jobs) -> Jobs:
        start = made.start
        return Jobs(
            tuple(replace(j, job=self.job(j.job)) for j in made.jobs),
            Start(start.exists, self.pointers(start.pointers), start.call_targets),
            {self.target(m): ends for m, ends in made.ends.items()},
            made.config,
            tuple((self.target(m), found) for m, found in made.unbound),
            tuple(
                replace(u, module=self.target(u.module), fact=self.fact(u.fact))
                for u in made.unplaced
            ),
            lambda units: self.pointers(made.pointers(self.own(units))),
            made.layer,
            tuple((self.target(m), found) for m, found in made.unassigned),
        )
