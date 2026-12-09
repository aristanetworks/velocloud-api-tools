import functools
import ipaddress
import json
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from importlib.resources import files
from typing import Final, Literal, cast, final

from pyvelo.engine import choices, layers, membership
from pyvelo.engine.compose import compose_held
from pyvelo.engine.diff import Remove, Set, diff
from pyvelo.engine.document import target
from pyvelo.engine.grammar import pinned
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    copy_json,
    is_dict,
    is_list,
    same_json,
)
from pyvelo.engine.names import NameLookup, service_named
from pyvelo.engine.normalize import default_of, normalize_at
from pyvelo.engine.owned import AnyItem, PatternStep, nest
from pyvelo.engine.pairing import ListKeys, place_at, read_attr, typed_text, value_at
from pyvelo.engine.paths import (
    AtStep,
    EntryStep,
    FieldStep,
    ItemStep,
    Path,
    Step,
    render,
)
from pyvelo.engine.places import (
    Place,
    Scope,
    entry_place,
    field_place,
    item_place,
    root_place,
)
from pyvelo.engine.places import variant as place_variant
from pyvelo.engine.records import Context, DocumentError
from pyvelo.engine.schema import (
    FieldValueError,
    List,
    Map,
    NetworkServiceIdentity,
    Node,
    Object,
    any_below,
    read_field,
)
from pyvelo.engine.segment_ids import entry_segment
from pyvelo.engine.segments import TEMPLATE_FILE, template_entry
from pyvelo.engine.templates import (
    PACKAGE,
    Declared,
    declaration,
    held_at,
    held_family,
    pattern,
)
from pyvelo.engine.validate import (
    RULE_REPAIRS,
    Sets,
    Violation,
    fixed_repeats,
    off_switches,
    switched_fields,
    violations,
)
from pyvelo.engine.writing import document

TABLE: Final[tuple[Declared, ...]] = (
    Declared("QOS", "both", "segments[*].rules", "qos/templates/repairs.json"),
    Declared(
        "firewall", "both", "segments[*].outbound", "firewall/templates/repairs.json"
    ),
    Declared(
        "deviceSettings",
        "profile",
        "segments",
        "device_settings/templates/repairs.json",
    ),
)


MISSING_ITEMS: Final[tuple[Declared, ...]] = (
    Declared("QOS", "profile", "segments[*].defaults", TEMPLATE_FILE),
)

REMOVED_BY_REPAIR: Final = frozenset(
    {"copy_not_overriding", "router_advertisement_with_static_address"}
)

_INTERFACE_AREAS: Final = ("ospf.area", "v6Detail.ospf.area")
_ROUTED_AREAS: Final = tuple(
    f"{routed}.{area}"
    for routed in ("routedInterfaces[*]", "routedInterfaces[*].subinterfaces[*]")
    for area in _INTERFACE_AREAS
)

AREA_REFERENCES: Final[tuple[tuple[str, str], ...]] = (
    *(("deviceSettings", place) for place in _ROUTED_AREAS),
    *(("deviceSettings", f"models[*].{place}") for place in _ROUTED_AREAS),
    *(("deviceSettings", f"loopbackInterfaces[*].{a}") for a in _INTERFACE_AREAS),
    *(("deviceSettings", f"lan.networks[*].{a}") for a in _INTERFACE_AREAS),
)

NUMBERS_AS_TEXT: Final[tuple[tuple[str, str], ...]] = (
    ("deviceSettings", "routedInterfaces[*].addressing.cidrPrefix"),
    ("deviceSettings", "routedInterfaces[*].v6Detail.addressing.cidrPrefix"),
    ("deviceSettings", "segments[*].ospf.areas[*].id"),
    ("deviceSettings", "segments[*].ospf.v6Detail.areas[*].id"),
    *AREA_REFERENCES,
)

_ATTACKS: Final = ("tcpBasedAttacks", "icmpBasedAttacks", "ipBasedAttacks")
_SERVICES: Final = ("ssh", "snmp", "localUi", "console", "post")

DEFAULTS_ADDED: Final[tuple[tuple[str, str], ...]] = (
    *(
        ("firewall", f"{settings}.{attacks}")
        for settings in ("networkProtectionSettings", "networkProtectionSettingsV6")
        for attacks in _ATTACKS
    ),
    *(("firewall", f"services.{service}") for service in _SERVICES),
)

_DNS_PROVIDERS: Final = ("primaryProvider", "backupProvider", "privateProviders")

FORMS_REPLACED: Final[tuple[tuple[str, str, Json, Json], ...]] = tuple(
    (
        "deviceSettings",
        f"segments[*].dns.{key}",
        [],
        {"ref": f"deviceSettings:dns:{key}"},
    )
    for key in _DNS_PROVIDERS
)

INVALID_AREAS: Final = (
    ("deviceSettings", "segments[*].ospf.areas"),
    ("deviceSettings", "segments[*].ospf.v6Detail.areas"),
)
HELD_AREA: Final = (
    "this area id is neither a number nor a dotted quad, but an interface, "
    "loopback or LAN network names it: move that reference to a valid area, "
    "then the area is removed"
)

type RepairKind = Literal[
    "hubs_auto",
    "nsd_via_edge_auto",
    "nsd_kind_layout",
    "defaults_missing",
    "wrong_layer",
    "rule_broken",
    "family_addresses",
    "nat_missing",
    "number_as_text",
    "stale_inherited",
    "unused_route_action",
    "switched_off",
    "port_handed_back",
    "membership_disagrees",
    "invalid_area",
    "default_missing",
    "old_form",
]
type Steps = tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Repair:
    """A stored item to repair: what was found, and the document that fixes it."""

    path: Path
    kind: RepairKind
    reason: Json
    fix: Json | None


@dataclass(frozen=True, slots=True)
class _Declared:
    kind: RepairKind
    when: tuple[tuple[Steps, Json], ...]
    family: str | None
    fields: tuple[bool, tuple[str, ...]] | None
    values: tuple[tuple[str, tuple[str, ...]], ...] | None
    resets: tuple[tuple[str, Json], ...] | None
    listed: Steps | None
    held: str | None
    held_with: Json
    other_kind: bool
    reason: str
    fix: Json


def _steps(text: str) -> Steps:
    return tuple(text.split("."))


def _leaves(patch: Json, steps: Steps = ()) -> Iterator[tuple[Steps, Json]]:
    if is_dict(patch) and patch:
        for key, below in patch.items():
            yield from _leaves(below, (*steps, key))
    elif steps:
        yield steps, patch


class RepairDeclarationError(ValueError):
    pass


def _resets(file: str, names: dict[str, Json]) -> tuple[tuple[str, Json], ...]:
    fields = cast("list[str]", names["reset"])
    row = cast("dict[str, str]", names.get("from", {}))
    if len(row) != 1:
        raise RepairDeclarationError(
            f"{file}: a reset of {fields} names the choice row it resets to in 'from'"
        )
    ((choice, value),) = row.items()
    rules = next(r for r in TABLE if r.file == file)
    found: list[tuple[str, Json]] = []
    for text in fields:
        given = choices.gives(rules, choice, value, text)
        if isinstance(given, Absent):
            raise RepairDeclarationError(
                f"{file}: the choice row {choice}: {value} gives nothing at {text}"
            )
        found.append((text, given))
    return tuple(found)


def _declared(file: str, entry: dict[str, Json]) -> _Declared:
    names = cast("dict[str, Json]", entry["names"])
    listed = names.get("listed")
    held = next((h for h in ("present", "absent") if h in names), None)
    fields = None if held is None else cast("list[str]", names[held])
    values = cast("dict[str, list[str]] | None", names.get("value"))
    return _Declared(
        cast("RepairKind", entry["kind"]),
        tuple(_leaves(entry.get("when", {}))),
        cast("str | None", entry.get("family")),
        None if fields is None else (held == "present", tuple(fields)),
        None
        if values is None
        else tuple((text, tuple(prefixes)) for text, prefixes in values.items()),
        _resets(file, names) if "reset" in names else None,
        _steps(listed) if isinstance(listed, str) else None,
        cast("str | None", names.get("held")),
        names.get("with", {}),
        names.get("kind") == "other",
        cast("str", entry["reason"]),
        entry["fix"],
    )


@functools.cache
def loaded(file: str) -> tuple[_Declared, ...]:
    text = files(PACKAGE).joinpath(file).read_text(encoding="utf-8")
    data = cast("dict[str, list[dict[str, Json]]]", json.loads(text))
    return tuple(_declared(file, entry) for entry in data["repairs"])


def _merged(body: Json, over: Json) -> Json:
    if not (is_dict(body) and is_dict(over)):
        return copy_json(over)
    result = dict(body)
    for key, below in over.items():
        result[key] = _merged(result.get(key), below)
    return result


def _filled(fix: Json, names: list[Json]) -> Json:
    if is_dict(fix):
        return {key: _filled(below, names) for key, below in fix.items()}
    if fix == "{names}":
        return copy_json(names)
    if fix == "{name}":
        return names[0]
    return fix


type _Lookup = tuple[str, NameLookup]


def _other_kind(
    choice: str, place: Place, scope: Scope, stored: Json, found: _Lookup
) -> bool:
    name, names = found
    by_type = choices.kinds(place, scope, choice)
    try:
        target = service_named(names, NetworkServiceIdentity, name, tuple(by_type))
    except LookupError:
        return False
    kind = by_type.get(cast("NetworkServiceIdentity", target).type_)
    return kind != choices.held_kind(place, scope, stored, choice)


def _foreign(
    obj: Object, stored: dict[str, Json], text: str, ok: tuple[str, ...]
) -> bool:
    value = held_at(obj, stored, _steps(text))
    if isinstance(value, Absent) or value == "any":
        return False
    return not (isinstance(value, str) and value.startswith(ok))


def _unused(
    found: _Declared, place: Place, scope: Scope, stored: dict[str, Json]
) -> list[Json]:
    obj = cast("Object", place.node)
    return [
        text
        for text, reset in found.resets or ()
        if not isinstance(held := held_at(obj, stored, _steps(text)), Absent)
        and not same_json(held, reset)
        and not choices.accepts(place, scope, stored, text)
    ]


def _fielded(
    found: _Declared, obj: Object, stored: dict[str, Json]
) -> list[Json] | None:
    given: list[Json] = []
    if found.fields is not None:
        present, fields = found.fields
        given = [
            text
            for text in fields
            if isinstance(held_at(obj, stored, _steps(text)), Absent) != present
        ]
    elif found.values is not None:
        given = [text for text, ok in found.values if _foreign(obj, stored, text, ok)]
    return given or None


def _names(
    found: _Declared,
    place: Place,
    scope: Scope,
    stored: dict[str, Json],
    names: NameLookup | None,
) -> list[Json] | None:
    obj = cast("Object", place.node)
    if found.resets is not None:
        return _unused(found, place, scope, stored) or None
    if found.fields is not None or found.values is not None:
        return _fielded(found, obj, stored)
    if found.listed is not None:
        listed = held_at(obj, stored, found.listed)
        items = listed if is_list(listed) else []
        return [
            name
            if is_dict(item) and isinstance(name := item.get("name"), str)
            else None
            for item in items
        ]
    choice = cast("str", found.held)
    body = _merged(stored, found.held_with)
    name = choices.held(place, scope, body).get(choice)
    if not isinstance(name, str):
        return None
    if found.other_kind and (
        names is None or not _other_kind(choice, place, scope, body, (name, names))
    ):
        return None
    return [name]


def _reset(found: _Declared, given: list[str]) -> Json:
    fix: Json = {}
    for text, reset in found.resets or ():
        if text in given:
            at = Path(tuple(FieldStep(step) for step in _steps(text)))
            fix = _merged(fix, nest(at, reset))
    return fix


def _found(
    found: _Declared,
    place: Place,
    scope: Scope,
    stored: Json,
    names: NameLookup | None,
) -> tuple[Json, Json | None] | None:
    if not is_dict(stored):
        return None
    obj = cast("Object", place.node)
    if not all(same_json(held_at(obj, stored, s), v) for s, v in found.when):
        return None
    if found.family is not None and held_family(place, scope, stored) != found.family:
        return None
    given = _names(found, place, scope, stored, names)
    if given is None:
        return None
    if found.family is not None:
        held: Json = {"family": found.family, found.reason: given}
        return held, None if found.fix is None else _filled(found.fix, given)
    if found.resets is not None:
        fix = _reset(found, cast("list[str]", given))
    elif bool(given) and all(isinstance(name, str) for name in given):
        fix = _filled(found.fix, given)
    else:
        fix = None
    whole = found.listed is not None or found.resets is not None
    return {found.reason: given if whole else given[0]}, fix


def _table(place: Place, scope: Scope) -> tuple[_Declared, ...]:
    row = declaration(TABLE, place, scope)
    return () if row is None or not isinstance(place.node, Object) else loaded(row.file)


@final
class _Keyed:
    def __init__(self, place: Place, items: list[Json], scope: Scope) -> None:
        self._place: Place = place
        self._items: list[Json] = items
        self._scope: Scope = scope
        self._keys: ListKeys | None = None

    def step(self, index: int) -> Step:
        if self._keys is None:
            self._keys = ListKeys(self._place, self._items, self._scope)
        return self._keys.step(self._items, index)


type _Trail = tuple[Step | Callable[[], Step], ...]


@final
class _Walk:
    def __init__(
        self,
        scope: Scope,
        names: NameLookup | None,
        at: Callable[[Place, Json, _Trail], None] | None = None,
    ) -> None:
        self.scope: Scope = scope
        self.names: NameLookup | None = names
        self.at: Callable[[Place, Json, _Trail], None] = at or self.items
        self.found: list[Repair] = []

    def descend(
        self, place: Place, value: Json, ahead: tuple[PatternStep, ...], trail: _Trail
    ) -> None:
        chosen = place_variant(place, value)
        if chosen is None:
            return
        if not ahead:
            self.at(chosen, value, trail)
        elif isinstance(head := ahead[0], FieldStep):
            self.field(chosen, value, head, (ahead[1:], trail))
        elif isinstance(chosen.node, List) and is_list(value):
            keyed = _Keyed(chosen, value, self.scope)
            for index, item in enumerate(value):
                at = item_place(chosen, AtStep(index))
                step = functools.partial(keyed.step, index)
                self.descend(at, item, ahead[1:], (*trail, step))
        elif isinstance(chosen.node, Map) and is_dict(value):
            for key, entry in value.items():
                at = entry_place(chosen, key)
                self.descend(at, entry, ahead[1:], (*trail, EntryStep(key)))

    def field(
        self,
        place: Place,
        value: Json,
        head: FieldStep,
        onward: tuple[tuple[PatternStep, ...], _Trail],
    ) -> None:
        if not (isinstance(place.node, Object) and is_dict(value)):
            return
        named = place.node.by_wire_or_key.get(head.wire)
        held = ABSENT if named is None else named.held_value(value)
        if named is not None and not isinstance(held, Absent):
            ahead, trail = onward
            self.descend(field_place(place, named), held, ahead, (*trail, head))

    def items(self, place: Place, value: Json, trail: _Trail) -> None:
        if not (isinstance(place.node, List) and is_list(value)):
            return
        keyed = _Keyed(place, value, self.scope)
        for index, item in enumerate(value):
            at = item_place(place, AtStep(index))
            for found in _table(at, self.scope):
                hit = _found(found, at, self.scope, item, self.names)
                if hit is None:
                    continue
                step = keyed.step(index)
                path = Path(tuple(s() if callable(s) else s for s in (*trail, step)))
                reason, fix = hit
                fixed = None if fix is None else nest(path, fix)
                self.found.append(Repair(path, found.kind, reason, fixed))


def _pairs(items: list[Json], template: Sequence[dict[str, Json]]) -> dict[str, int]:
    paired: dict[str, int] = {}
    taken: set[int] = set()
    for by_name in (True, False):
        for entry in template:
            name = cast("str", entry["name"])
            if name in paired:
                continue
            for position, item in enumerate(items):
                if position in taken or not is_dict(item):
                    continue
                if not same_json(item.get("match", ABSENT), entry["match"]):
                    continue
                if by_name and item.get("name") != name:
                    continue
                paired[name] = position
                taken.add(position)
                break
    return paired


def _added(
    items: list[Json],
    template: Sequence[dict[str, Json]],
    paired: dict[str, int],
    *,
    backhaul: bool | None,
) -> list[Json]:
    result = list(items)
    at = 0
    for entry in template:
        name = cast("str", entry["name"])
        if name in paired:
            held = items[paired[name]]
            at = next(i for i, item in enumerate(result) if item is held) + 1
            continue
        body = copy_json(entry)
        action = body.get("action")
        if backhaul is not None and is_dict(action):
            action["allowConditionalBh"] = backhaul
        result.insert(at, body)
        at += 1
    return result


@final
class _MissingItems:
    def __init__(
        self,
        root: Object,
        scope: Scope,
        wires: tuple[str, str],
        backhaul: Mapping[int, bool] | None,
    ) -> None:
        module = cast("str", scope.module)
        held = template_entry(module, {})
        self.root: Object = root
        self.scope: Scope = scope
        self.holder: str = wires[0]
        self.wire: str = wires[1]
        items = held.get(self.wire) if is_dict(held) else None
        self.template: tuple[dict[str, Json], ...] = tuple(
            item for item in (items if is_list(items) else []) if is_dict(item)
        )
        self.backhaul: Mapping[int, bool] = backhaul or {}
        self.found: list[Repair] = []

    def segment(self, _place: Place, value: Json, trail: _Trail) -> None:
        if not is_dict(value):
            return
        items = value.get(self.wire)
        if items is None:
            items = []
        if not is_list(items):
            return
        paired = _pairs(items, self.template)
        missing: list[Json] = [
            name for e in self.template if (name := e["name"]) not in paired
        ]
        if not missing:
            return
        steps = tuple(s() if callable(s) else s for s in trail)
        path = Path((*steps, FieldStep(self.wire)))
        unknown = len(paired) < len(items)
        clash = any(is_dict(i) and i.get("name") in missing for i in items)
        fix = None if unknown or clash else self.fix(value, items, paired)
        self.found.append(Repair(path, "defaults_missing", {"missing": missing}, fix))

    def fix(
        self, value: dict[str, Json], items: list[Json], paired: dict[str, int]
    ) -> Json:
        number = entry_segment(value)
        backhaul = self.backhaul.get(number) if isinstance(number, int) else None
        added = _added(items, self.template, paired, backhaul=backhaul)
        before: Json = {self.holder: [value]}
        after: Json = {self.holder: [{**value, self.wire: added}]}
        edits = diff(self.root, before, after, self.scope)
        return document(self.root, edits, before, self.scope)


def _missing_items(
    root: Object, stored: Json, scope: Scope, backhaul: Mapping[int, bool] | None
) -> list[Repair]:
    found: list[Repair] = []
    for row in MISSING_ITEMS:
        if row.module != scope.module or row.layer not in {"both", scope.layer}:
            continue
        *ahead, last = pattern(row.module, row.place).steps
        head = ahead[0] if ahead else None
        if not isinstance(last, FieldStep) or not isinstance(head, FieldStep):
            continue
        items = _MissingItems(root, scope, (head.wire, last.wire), backhaul)
        walk = _Walk(scope, None, items.segment)
        walk.descend(root_place(root), stored, tuple(ahead), ())
        found.extend(items.found)
    return found


def _number_of(node: Node, value: Json) -> int | None:
    if not isinstance(value, str):
        return None
    number = typed_text(value, node)
    return number if type(number) is int else None


def _pattern_steps(text: str) -> tuple[PatternStep, ...]:
    found: list[PatternStep] = []
    for part in _steps(text):
        wire, star, _ = part.partition("[*]")
        found.append(FieldStep(wire))
        if star:
            found.append(AnyItem())
    return tuple(found)


def _numbers_as_text(root: Object, stored: Json, scope: Scope) -> list[Repair]:
    found: list[Repair] = []

    def at(place: Place, value: Json, trail: _Trail) -> None:
        texts: list[Json] = []
        fixed: Json = None
        reason: Json = None
        if isinstance(place.node, List) and is_list(value):
            numbers = [_number_of(place.node.item, item) for item in value]
            texts = [v for v, n in zip(value, numbers, strict=True) if n is not None]
            fixed = [v if n is None else n for v, n in zip(value, numbers, strict=True)]
            reason = {"text": texts}
        elif (fixed := _number_of(place.node, value)) is not None:
            texts, reason = [value], {"text": value}
        if texts:
            path = Path(tuple(s() if callable(s) else s for s in trail))
            found.append(Repair(path, "number_as_text", reason, nest(path, fixed)))

    walk = _Walk(scope, None, at)
    for module, place in NUMBERS_AS_TEXT:
        if module == scope.module:
            walk.descend(root_place(root), stored, _pattern_steps(place), ())
    return found


def _area_references(root: Object, stored: Json, scope: Scope) -> frozenset[str]:
    found: set[str] = set()

    def at(_place: Place, value: Json, _trail: _Trail) -> None:
        for area in value if is_list(value) else [value]:
            if isinstance(area, str | int) and not isinstance(area, bool):
                found.add(str(area))

    walk = _Walk(scope, None, at)
    for module, place in AREA_REFERENCES:
        if module == scope.module:
            walk.descend(root_place(root), stored, _pattern_steps(place), ())
    return frozenset(found)


def _valid_area(obj: Object, item: Json) -> bool:
    named = obj.by_wire_or_key.get("id")
    if named is None or not is_dict(item) or "id" not in item:
        return True
    value = item["id"]
    if _number_of(named.node, value) is not None:
        return True
    try:
        _ = read_field(obj, named, value)
    except FieldValueError:
        return False
    return True


def _invalid_areas(root: Object, stored: Json, scope: Scope) -> list[Repair]:
    found: list[Repair] = []
    named = functools.cache(lambda: _area_references(root, stored, scope))

    def at(place: Place, value: Json, trail: _Trail) -> None:
        if not (isinstance(place.node, List) and is_list(value)):
            return
        obj = place.node.item
        if not isinstance(obj, Object):
            return
        keyed = _Keyed(place, value, scope)
        for index, item in enumerate(value):
            if _valid_area(obj, item):
                continue
            area = cast("dict[str, Json]", item)["id"]
            steps = (*trail, keyed.step(index))
            path = Path(tuple(s() if callable(s) else s for s in steps))
            if str(area) in named():
                reason: Json = {"id": area, "why": HELD_AREA}
                found.append(Repair(path, "invalid_area", reason, None))
            else:
                fix = document(root, (Remove(path, item),), stored, scope)
                found.append(Repair(path, "invalid_area", {"id": area}, fix))

    walk = _Walk(scope, None, at)
    for module, place in INVALID_AREAS:
        if module == scope.module:
            walk.descend(root_place(root), stored, _pattern_steps(place), ())
    return found


PORTS_HANDED_BACK: Final = (("deviceSettings", "lan.interfaces"),)
PORT_HANDED_BACK: Final = (
    "the edge stores this switched port with its override off: it runs today, "
    "but the next save of the edge's interface page in the UI drops it and hands "
    "the port back to the profile; no document states the flag: re-save the port "
    "as overridden in the UI"
)


def _flag_off(node: Node, item: dict[str, Json]) -> bool:
    chosen = place_variant(Place(Path(), node, None), item)
    if chosen is None or not isinstance(chosen.node, Object):
        return False
    return any(
        flag.held_value(item) in (False, None)
        for flag in layers.flag_fields(chosen.node)
    )


def _ports_handed_back(root: Object, stored: Json, scope: Scope) -> list[Repair]:
    found: list[Repair] = []

    def at(place: Place, value: Json, trail: _Trail) -> None:
        if not (isinstance(place.node, List) and is_list(value)):
            return
        keyed = _Keyed(place, value, scope)
        for index, item in enumerate(value):
            if not (is_dict(item) and _flag_off(place.node.item, item)):
                continue
            steps = (*trail, keyed.step(index))
            path = Path(tuple(s() if callable(s) else s for s in steps))
            found.append(
                Repair(path, "port_handed_back", {"why": PORT_HANDED_BACK}, None)
            )

    if scope.layer != "edge":
        return found
    walk = _Walk(scope, None, at)
    for module, place in PORTS_HANDED_BACK:
        if module == scope.module:
            walk.descend(root_place(root), stored, _pattern_steps(place), ())
    return found


MEMBERSHIP_REPAIRED: Final = (
    "the edge stores this VLAN's interface list unlike its ports' VLAN IDs; the "
    "VCO runs the ports' VLANs, and the next write rebuilds the list from them: "
    "the fix writes the list from the ports, which the UI edits"
)


def _along(value: Value, path: Path) -> Value:
    for step in path.steps:
        if not (isinstance(step, FieldStep) and is_dict(value)):
            return ABSENT
        value = value.get(step.wire, ABSENT)
    return value


def _memberships_disagree(
    root: Object, stored: Json, scope: Scope, profile: Value
) -> list[Repair]:
    found: list[Repair] = []
    for here in membership.holders(root_place(root)):
        held, theirs = _along(stored, here.path), _along(profile, here.path)
        for path, listed, wanted in membership.disagreements(here, held, theirs, scope):
            fix = document(root, (Set(path, listed, wanted),), stored, scope)
            reason: Json = {"interfaces": wanted, "why": MEMBERSHIP_REPAIRED}
            found.append(Repair(path, "membership_disagrees", reason, fix))
    return found


def _runs_local(root: Object, stored: Json, wire: str, scope: Scope) -> bool:
    named = root.by_wire_or_key.get(wire)
    if named is None or not is_dict(stored) or not layers.inherits_here(named, scope):
        return True
    group = next((g for g in root.groups if named.attr in g.members), None)
    selector = named if group is None else root.field(group.anchor)
    return layers.runs_local(selector, selector.held_value(stored))


def _defaults_added(root: Object, stored: Json, scope: Scope) -> list[Repair]:
    found: list[Repair] = []

    def at(wire: str) -> Callable[[Place, Json, _Trail], None]:
        def holder(place: Place, value: Json, trail: _Trail) -> None:
            named = (
                place.node.by_wire_or_key.get(wire)
                if isinstance(place.node, Object)
                else None
            )
            if named is None or not is_dict(value) or wire in value:
                return
            default = default_of(named, scope)
            if isinstance(default, Absent):
                return
            steps = (*trail, FieldStep(wire))
            path = Path(tuple(s() if callable(s) else s for s in steps))
            fix = nest(path, pinned(default))
            found.append(Repair(path, "default_missing", {"field": wire}, fix))

        return holder

    for module, place in DEFAULTS_ADDED:
        if module != scope.module:
            continue
        *ahead, last = _pattern_steps(place)
        if not _runs_local(root, stored, cast("FieldStep", ahead[0]).wire, scope):
            continue
        walk = _Walk(scope, None, at(cast("FieldStep", last).wire))
        walk.descend(root_place(root), stored, tuple(ahead), ())
    return found


def _forms_replaced(root: Object, stored: Json, scope: Scope) -> list[Repair]:
    found: list[Repair] = []
    for module, place, old, new in FORMS_REPLACED:
        if module != scope.module:
            continue

        def at(
            _place: Place, value: Json, trail: _Trail, old: Json = old, new: Json = new
        ) -> None:
            if same_json(value, old):
                path = Path(tuple(s() if callable(s) else s for s in trail))
                found.append(Repair(path, "old_form", {"held": old}, nest(path, new)))

        walk = _Walk(scope, None, at)
        walk.descend(root_place(root), stored, _pattern_steps(place), ())
    return found


def _bare_address(value: Json) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_interface(value)).partition("/")[0]
    except ValueError:
        return None


def _neighbor_addresses(held: tuple[Place, Value] | None) -> Counter[str]:
    if held is None:
        return Counter()
    place, items = held
    if not (isinstance(place.node, List) and is_list(items)):
        return Counter()
    at = item_place(place, AtStep(0))
    return Counter(
        bare
        for item in items
        if (field := read_attr(at, item, "neighbor_ip")) is not None
        if (bare := _bare_address(field[1])) is not None
    )


def _neighbor_fix(broken: Violation, addresses: Callable[[Path], Counter[str]]) -> Json:
    value = broken.data.get("value")
    if not isinstance(value, str) or "/" not in value:
        return None
    bare = _bare_address(value)
    if bare is None or addresses(Path(broken.path.steps[:-2]))[bare] != 1:
        return None
    return nest(broken.path, bare)


def _broken_rules(
    root: Object, stored: Json, scope: Scope, sets: Sets | None
) -> list[Repair]:
    held = stored if is_dict(stored) else ABSENT
    found: list[Repair] = []
    edge = scope.layer == "edge"
    held_now = violations(
        root,
        stored,
        scope,
        sets or {},
        stored=held,
        whole=False,
        complete=edge and sets is not None,
    )
    unread = edge and sets is None
    addresses = functools.cache(
        lambda path: _neighbor_addresses(place_at(root, stored, path, scope=scope))
    )
    for broken in (*held_now, *fixed_repeats(root, stored, scope)):
        if unread and broken.rule == "reference_unknown":
            continue
        last = broken.path.steps[-1] if broken.path.steps else None
        if broken.rule == "wrong_layer" and isinstance(last, FieldStep):
            reason: Json = {"field": last.wire}
            found.append(
                Repair(broken.path, "wrong_layer", reason, nest(broken.path, None))
            )
        else:
            data = {
                "relation" if key == "rule" else key: value
                for key, value in broken.data.items()
            }
            reason = {"rule": broken.rule, **data}
            fix = (
                _neighbor_fix(broken, addresses)
                if broken.rule == "invalid_bgp_neighbor_ip"
                else nest(broken.path, None)
                if broken.rule in REMOVED_BY_REPAIR
                else None
            )
            found.append(Repair(broken.path, "rule_broken", reason, fix))
    return found


STALE_INHERITED: Final = (
    "the edge stores this under a section that inherits from its profile, and "
    "the profile does not hold it, so it never runs and would surface if the "
    "section were set to run local; no document removes it while the section "
    "inherits: state the section local with the profile's values and without "
    "it, then set it to inherit"
)


@functools.cache
def _inherits_below(node: Node) -> bool:
    return any_below(
        node,
        lambda found: (
            isinstance(found, Object)
            and any(layers.kind(f) == "inheritable" for f in found.fields)
        ),
    )


@final
class _Stale:
    def __init__(self, root: Object, docs: tuple[Json, Json], scope: Scope) -> None:
        self.root: Object = root
        self.stored: Json = docs[0]
        self.profile: Json = docs[1]
        self.scope: Scope = scope
        self.found: list[Repair] = []

    def walk(self, place: Place, stored: Json) -> None:
        chosen = place_variant(place, stored)
        if chosen is None or not _inherits_below(chosen.node):
            return
        if isinstance(chosen.node, List) and is_list(stored):
            keyed = _Keyed(chosen, stored, self.scope)
            for index, item in enumerate(stored):
                step = cast("ItemStep | AtStep", keyed.step(index))
                self.walk(item_place(chosen, step), item)
            return
        if not (isinstance(chosen.node, Object) and is_dict(stored)):
            return
        for field in chosen.node.fields:
            held = field.held_value(stored)
            if isinstance(held, Absent):
                continue
            here = field_place(chosen, field)
            if layers.inherits_here(field, self.scope) and not layers.runs_local(
                field, held
            ):
                self.section(here, held)
            else:
                self.walk(here, held)

    def runs_as_is(self, path: Path) -> bool:
        found = place_at(self.root, self.stored, path, scope=self.scope)
        if found is None:
            return True
        place, value = found
        if value in ({}, [], None):
            return True
        default = ABSENT if place.field is None else default_of(place.field, self.scope)
        return same_json(value, default)

    def missing(self, section: Path, path: Path) -> Path | None:
        for size in range(len(section.steps), len(path.steps) + 1):
            above = Path(path.steps[:size])
            held = value_at(self.root, self.profile, above, scope=self.scope)
            if isinstance(held, Absent):
                return above
        return None

    def section(self, place: Place, held: Json) -> None:
        chosen = place_variant(place, held)
        if not (
            chosen is not None and isinstance(chosen.node, Object) and is_dict(held)
        ):
            return
        reported: set[Path] = set()
        by = value_at(self.root, self.profile, place.path, scope=self.scope)
        for path in layers.taken_from_profile(chosen, held, self.scope, by=by):
            below = path.steps[len(place.path.steps) :]
            listed = any(isinstance(step, ItemStep | AtStep) for step in below)
            if not listed and self.runs_as_is(path):
                continue
            at = self.missing(place.path, path)
            if at is None or at in reported:
                continue
            reported.add(at)
            self.found.append(
                Repair(at, "stale_inherited", {"why": STALE_INHERITED}, None)
            )


def _stale_inherited(
    root: Object, stored: Json, profile: Value, scope: Scope
) -> list[Repair]:
    if scope.layer != "edge" or isinstance(profile, Absent):
        return []
    stale = _Stale(root, (stored, profile), scope)
    stale.walk(root_place(root), stored)
    return stale.found


@functools.cache
def _switched_below(node: Node) -> bool:
    return any_below(
        node, lambda found: isinstance(found, Object) and bool(switched_fields(found))
    )


@final
class _SwitchedOff:
    def __init__(self, scope: Scope) -> None:
        self.scope: Scope = scope
        self.switches: dict[Path, dict[str, Json]] = {}
        self.off: dict[Path, list[Path]] = {}

    def walk(
        self,
        place: Place,
        value: Json,
        holders: tuple[tuple[Path, dict[str, Json]], ...],
    ) -> None:
        chosen = place_variant(place, value)
        if chosen is None or not _switched_below(chosen.node):
            return
        node = chosen.node
        if isinstance(node, List) and is_list(value):
            keyed = _Keyed(chosen, value, self.scope)
            for index, item in enumerate(value):
                step = cast("ItemStep | AtStep", keyed.step(index))
                self.walk(item_place(chosen, step), item, holders)
        elif isinstance(node, Map) and is_dict(value):
            for key, item in value.items():
                self.walk(entry_place(chosen, key), item, holders)
        elif (
            isinstance(node, Object)
            and is_dict(value)
            and not (self.scope.layer == "edge" and layers.inherits_item(node, value))
        ):
            self.fields(chosen, (node, value), (*holders, (chosen.path, value)))

    def fields(
        self,
        place: Place,
        at: tuple[Object, dict[str, Json]],
        holders: tuple[tuple[Path, dict[str, Json]], ...],
    ) -> None:
        node, value = at
        views = tuple(held for _, held in holders)
        for named in node.fields:
            held = named.held_value(value)
            there = field_place(place, named)
            if (
                isinstance(held, Absent)
                or layers.refused_at(there, self.scope) is not None
                or (
                    layers.inherits_here(named, self.scope)
                    and not layers.runs_local(named, held)
                )
            ):
                continue
            switches = off_switches(named, at, views, self.scope)
            if not switches:
                self.walk(there, held, holders)
            for above, wire in switches:
                path, holder = holders[-1 - above]
                if wire in holder:
                    self.switches.setdefault(path, {})[wire] = holder[wire]
                    self.off.setdefault(path, []).append(there.path)


def _stale(root: Object, values: tuple[Json, Json], path: Path, scope: Scope) -> bool:
    before, after = (place_at(root, v, path, scope=scope) for v in values)
    if before is None or after is None:
        return before is not after
    place, held = before
    if isinstance(held, Absent) or isinstance(after[1], Absent):
        return not isinstance(held, Absent)
    return not same_json(
        normalize_at(place, held, scope), normalize_at(after[0], after[1], scope)
    )


def _switched_off(root: Object, stored: Json, ctx: Context) -> list[Repair]:
    scope = ctx.scope
    if not _switched_below(root):
        return []
    sections = _SwitchedOff(scope)
    sections.walk(root_place(root), stored, ())
    if not sections.off:
        return []
    fixes = {
        holder: nest(holder, cast("Json", switches))
        for holder, switches in sections.switches.items()
    }
    whole: Json = {}
    for fix in fixes.values():
        whole = _merged(whole, fix)
    repaired = target(root, whole, stored, ctx=ctx)
    found: list[Repair] = []
    for holder, off in sections.off.items():
        stale = [p for p in off if _stale(root, (stored, repaired), p, scope)]
        if stale:
            reason: Json = {"cleared": [render(p, root) for p in stale]}
            found.append(Repair(holder, "switched_off", reason, fixes[holder]))
    return found


def stored_repairs(  # noqa: PLR0913 (the stored module, how its names, backhaul, sets and profile are read)
    root: Object,
    stored: Json,
    scope: Scope,
    names: NameLookup | None = None,
    *,
    conditional_backhaul: Mapping[int, bool] | None = None,
    sets: Sets | None = None,
    profile: Value = ABSENT,
) -> tuple[Repair, ...]:
    """The repairs a stored module needs; an edge's references need the sets it runs."""
    walk = _Walk(scope, names)
    for row in TABLE:
        if row.module == scope.module and row.layer in {"both", scope.layer}:
            ahead = pattern(row.module, row.place).steps
            walk.descend(root_place(root), stored, ahead, ())
    broken = (
        _broken_rules(root, stored, scope, sets) if scope.module in RULE_REPAIRS else []
    )
    removed = {r.path for r in broken if r.fix == nest(r.path, None)}
    return (
        *walk.found,
        *_missing_items(root, stored, scope, conditional_backhaul),
        *_numbers_as_text(root, stored, scope),
        *_invalid_areas(root, stored, scope),
        *_ports_handed_back(root, stored, scope),
        *_memberships_disagree(root, stored, scope, profile),
        *_defaults_added(root, stored, scope),
        *_forms_replaced(root, stored, scope),
        *(
            r
            for r in _stale_inherited(root, stored, profile, scope)
            if not any(_within(r.path, gone) for gone in removed)
        ),
        *_switched_off(root, stored, Context(scope, profile=profile, names=names)),
        *broken,
    )


def _within(path: Path, above: Path) -> bool:
    return path.steps[: len(above.steps)] == above.steps


def repair_document(
    root: Object,
    repairs: Sequence[Repair],
    *,
    ctx: Context | None = None,
    stored: Json | None = None,
) -> Json:
    """One document of every fix, refusing two fixes of one item but a reset beside."""
    held = Context() if ctx is None else ctx
    # A reset composes first: a choice a later fix names replaces the fields it sets.
    resets = {d.kind for row in TABLE for d in loaded(row.file) if d.resets is not None}
    stated: dict[Path, list[tuple[RepairKind, set[Steps]]]] = {}
    fixes: list[Json] = []
    for repair in sorted(repairs, key=lambda r: r.kind not in resets):
        if repair.fix is None:
            continue
        leaves = {steps for steps, _ in _leaves(repair.fix)}
        for kind, earlier in stated.get(repair.path, []):
            if (leaves & earlier) or resets.isdisjoint({kind, repair.kind}):
                both: list[Json] = [kind, repair.kind]
                raise DocumentError(repair.path, "compose", {"repairs": both})
        stated.setdefault(repair.path, []).append((repair.kind, leaves))
        fixes.append(repair.fix)
    while len(fixes) > 1:
        pairs = range(0, len(fixes) - 1, 2)
        paired = [
            compose_held(
                root, (fixes[i], fixes[i + 1]), ctx=held, stored=stored
            ).document
            for i in pairs
        ]
        fixes = [*paired, *fixes[len(paired) * 2 :]]
    return fixes[0] if fixes else {}
