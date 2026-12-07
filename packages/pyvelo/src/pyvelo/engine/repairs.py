import functools
import ipaddress
import json
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from importlib.resources import files
from typing import Final, Literal, cast, final

from pyvelo.engine import choices, layers
from pyvelo.engine.compose import compose
from pyvelo.engine.diff import diff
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
from pyvelo.engine.normalize import default_of
from pyvelo.engine.owned import AnyItem, PatternStep, nest
from pyvelo.engine.pairing import ListKeys, place_at, read_attr, typed_text, value_at
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path, Step
from pyvelo.engine.places import Place, Scope, field_place, item_place, root_place
from pyvelo.engine.places import variant as place_variant
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import (
    List,
    NetworkServiceIdentity,
    Node,
    Object,
    any_below,
)
from pyvelo.engine.segments import TEMPLATE_FILE, segment_id, template_entry
from pyvelo.engine.template_files import PACKAGE, Declared, Fixed
from pyvelo.engine.templates import (
    declaration,
    held_at,
    held_family,
    missing_family_keys,
    pattern,
    put_at,
    unapplied_family_keys,
)
from pyvelo.engine.validate import (
    RULE_REPAIRS,
    Sets,
    Violation,
    fixed_repeats,
    violations,
)
from pyvelo.engine.writing import document

TABLE: Final[tuple[Declared, ...]] = (
    Declared("QOS", "both", "segments[*].rules", "qos/templates/repairs.json"),
    Declared(
        "firewall", "both", "segments[*].outbound", "firewall/templates/repairs.json"
    ),
)


MISSING_ITEMS: Final[tuple[Declared, ...]] = (
    Declared("QOS", "profile", "segments[*].defaults", TEMPLATE_FILE),
)

NUMBERS_AS_TEXT: Final[tuple[tuple[str, str, str], ...]] = (
    ("deviceSettings", "routedInterfaces", "addressing.cidrPrefix"),
    ("deviceSettings", "routedInterfaces", "v6Detail.addressing.cidrPrefix"),
)

type RepairKind = Literal[
    "hubs_auto",
    "nsd_via_edge_auto",
    "nsd_kind_layout",
    "defaults_missing",
    "wrong_layer",
    "rule_broken",
    "family_addresses",
    "family_keys_missing",
    "family_keys_not_applied",
    "number_as_text",
    "stale_inherited",
    "unmodeled_key",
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
    listed: Steps | None
    held: str | None
    held_with: Json
    other_kind: bool
    reason: str
    fix: Json
    why: str | None


def _steps(text: str) -> Steps:
    return tuple(text.split("."))


def _leaves(patch: Json, steps: Steps = ()) -> Iterator[tuple[Steps, Json]]:
    if is_dict(patch) and patch:
        for key, below in patch.items():
            yield from _leaves(below, (*steps, key))
    elif steps:
        yield steps, patch


def _declared(entry: dict[str, Json]) -> _Declared:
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
        _steps(listed) if isinstance(listed, str) else None,
        cast("str | None", names.get("held")),
        names.get("with", {}),
        names.get("kind") == "other",
        cast("str", entry["reason"]),
        entry["fix"],
        cast("str | None", entry.get("why")),
    )


@functools.cache
def loaded(file: str) -> tuple[_Declared, ...]:
    text = files(PACKAGE).joinpath(file).read_text(encoding="utf-8")
    data = cast("dict[str, list[dict[str, Json]]]", json.loads(text))
    return tuple(_declared(entry) for entry in data["repairs"])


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
    listed = found.listed is not None or found.fields is not None
    reason: dict[str, Json] = {found.reason: given if listed else given[0]}
    if found.why is not None:
        reason["why"] = found.why
    fixable = bool(given) and all(isinstance(name, str) for name in given)
    return reason, _filled(found.fix, given) if fixable else None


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


def _trail_path(trail: _Trail, keyed: _Keyed, index: int) -> Path:
    return Path(tuple(s() if callable(s) else s for s in (*trail, keyed.step(index))))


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
            path = functools.partial(_trail_path, trail, keyed, index)
            for found in _table(at, self.scope):
                hit = _found(found, at, self.scope, item, self.names)
                if hit is None:
                    continue
                reason, fix = hit
                fixed = None if fix is None else nest(path(), fix)
                self.found.append(Repair(path(), found.kind, reason, fixed))
            missing = missing_family_keys(at, self.scope, item)
            if missing is not None:
                self.found.extend(_family_keys_missing(path(), *missing))
            unapplied = unapplied_family_keys(at, self.scope, item)
            if unapplied is not None:
                self.found.extend(_family_keys_not_applied(path(), *unapplied))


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
        number = segment_id(value)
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


def _numbers_as_text(root: Object, stored: Json, scope: Scope) -> list[Repair]:
    found: list[Repair] = []

    def at(place: Place, value: Json, trail: _Trail) -> None:
        if not isinstance(value, str):
            return
        number = typed_text(value, place.node)
        if isinstance(number, int) and not isinstance(number, bool):
            path = Path(tuple(s() if callable(s) else s for s in trail))
            reason: Json = {"text": value}
            found.append(Repair(path, "number_as_text", reason, nest(path, number)))

    walk = _Walk(scope, None, at)
    for module, place, below in NUMBERS_AS_TEXT:
        if module == scope.module:
            fields = tuple(FieldStep(wire) for wire in _steps(below))
            ahead = (*pattern(module, place).steps, AnyItem(), *fields)
            walk.descend(root_place(root), stored, ahead, ())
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
                else None
            )
            found.append(Repair(broken.path, "rule_broken", reason, fix))
    return found


FAMILY_KEYS_MISSING: Final = (
    "the VCO has not migrated this rule to the payload its IP family now carries, "
    "so it lacks NAT objects or pre-NAT flags of its family, and edits over it send "
    "a partial rule; the fix states them at their reset values (NAT no/no, flags "
    "0), as a family change sends them"
)


def _stating(values: Mapping[Steps, Json]) -> Json:
    fix: Value = {}
    for steps, value in values.items():
        fix = put_at(fix, steps, value)
    return cast("Json", fix)


def _key_path(path: Path, steps: Steps) -> Path:
    return Path((*path.steps, *map(FieldStep, steps)))


def _family_keys_missing(
    path: Path, family: str, missing: Mapping[Steps, Json]
) -> Iterator[Repair]:
    for steps, value in missing.items():
        reason: Json = {
            "family": family,
            "missing": [".".join(steps)],
            "why": FAMILY_KEYS_MISSING,
        }
        fix = nest(path, _stating({steps: value}))
        yield Repair(_key_path(path, steps), "family_keys_missing", reason, fix)


def _family_keys_not_applied(
    path: Path, family: str, found: tuple[tuple[Fixed, Steps, dict[Steps, Json]], ...]
) -> Iterator[Repair]:
    for fixed, steps, values in found:
        reason: Json = {
            "family": family,
            "set": [".".join(leaf) for leaf in values],
            "why": fixed.why,
        }
        fix = nest(path, _stating(values))
        yield Repair(_key_path(path, steps), "family_keys_not_applied", reason, fix)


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
        for path in layers.taken_from_profile(chosen, held, self.scope):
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
    return (
        *walk.found,
        *_missing_items(root, stored, scope, conditional_backhaul),
        *_numbers_as_text(root, stored, scope),
        *_stale_inherited(root, stored, profile, scope),
        *(
            _broken_rules(root, stored, scope, sets)
            if scope.module in RULE_REPAIRS
            else ()
        ),
    )


def repair_document(root: Object, repairs: Sequence[Repair]) -> Json:
    """One document of every fix, refusing two fixes of one item or one key."""
    kinds: dict[Path, RepairKind] = {}
    stated: dict[Steps, RepairKind] = {}
    above: dict[Steps, RepairKind] = {}
    fixes: list[Json] = []
    for repair in repairs:
        if repair.fix is None:
            continue
        leaves = [steps for steps, _ in _leaves(repair.fix)]
        clash = kinds.get(repair.path) or next(
            (
                kind
                for steps in leaves
                for kind in (
                    above.get(steps),
                    *(stated.get(steps[:size]) for size in range(1, len(steps) + 1)),
                )
                if kind is not None
            ),
            None,
        )
        if clash is not None:
            both: list[Json] = [clash, repair.kind]
            raise DocumentError(repair.path, "compose", {"repairs": both})
        kinds[repair.path] = repair.kind
        for steps in leaves:
            stated[steps] = repair.kind
            above.update((steps[:size], repair.kind) for size in range(1, len(steps)))
        fixes.append(repair.fix)
    while len(fixes) > 1:
        pairs = range(0, len(fixes) - 1, 2)
        paired = [compose(root, fixes[i], fixes[i + 1]) for i in pairs]
        fixes = [*paired, *fixes[len(paired) * 2 :]]
    return fixes[0] if fixes else {}
