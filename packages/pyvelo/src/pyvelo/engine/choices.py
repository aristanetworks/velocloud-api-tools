import functools
import json
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from importlib.resources import files
from typing import Final, Literal, Protocol, cast, final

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
from pyvelo.engine.normalize import default_of, field_names, holds_default, is_dead
from pyvelo.engine.parsed import (
    Choice,
    Chosen,
    Fields,
    Given,
    Pin,
    Refused,
    Stated,
    Statement,
)
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.places import (
    Place,
    Scope,
    field_place,
    object_children,
)
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import Field, List, Node, Object, node_objects
from pyvelo.engine.templates import (
    PACKAGE,
    Declared,
    declaration,
    family_change_of,
    family_changed,
    held_at,
    held_family,
)

TABLE: Final[tuple[Declared, ...]] = (
    Declared("QOS", "both", "segments[*].rules", "qos/templates/choices.json"),
)

HUBS_KEY: Final = "backhaulEdges"
HUB_ENTRY_KEYS: Final = ("name", "logicalId", "edgeLogicalId")
ARGUMENT_KEYS: Final = {"hubs": (HUBS_KEY,), "service": ("name", "logicalId")}
ANY_FAMILY: Final = "IPv4v6"
SERVICE_FAMILY: Final = "service"
FAMILY_KEY: Final = "addressFamily"
DEFAULT_SERVICE_FAMILY: Final = "IPv4"

type Steps = tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Target:
    name: str
    alias: str
    sets: Json
    argument: Literal["hubs", "service"]
    types: tuple[str, ...]
    family: str | None = None


@dataclass(frozen=True, slots=True)
class Row:
    sets: Json
    fills: Json
    holds: tuple[Json, ...]
    targets: Mapping[str, Target]
    target_at: Steps
    whole: tuple[tuple[Steps, Json], ...] = ()
    entry: Json = field(default_factory=dict[str, Json])
    within: Mapping[str, tuple[str, ...]] = field(
        default_factory=dict[str, tuple[str, ...]]
    )
    family: str | None = None

    def target_named(self, key: str) -> Target | None:
        return next(
            (t for t in self.targets.values() if key in {t.name, t.alias}), None
        )


@dataclass(frozen=True, slots=True)
class Condition:
    at: "Steps"
    values: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Needs:
    choice: str
    alternatives: tuple[tuple[Condition, ...], ...]


@dataclass(frozen=True, slots=True)
class Option:
    name: str
    alias: str
    values: Mapping[str, Row]
    needs: Needs | None
    under: Steps = ()
    excludes: tuple[str, ...] = ()
    kinds: Mapping[str, str] = field(default_factory=dict[str, str])
    common: Row | None = None
    by_family: Mapping[str, Json] = field(default_factory=dict[str, Json])

    @property
    def target(self) -> Target:
        return Target(self.name, self.alias, {}, "service", tuple(self.kinds))


@dataclass(frozen=True, slots=True)
class Bound:
    logical_id: str
    name: str
    kind: str
    family: str


@dataclass(frozen=True, slots=True)
class Deprecated:
    at: "Steps"
    value: Json
    form: str
    instead: str

    @property
    def data(self) -> dict[str, Json]:
        return {"form": self.form, "instead": self.instead}


@dataclass(frozen=True, slots=True)
class Marker:
    at: "Steps"
    values: tuple[str, ...]
    starts: str | None

    def marks(self, value: Value) -> bool:
        if not isinstance(value, str):
            return False
        if self.starts is not None:
            return value.startswith(self.starts)
        return value in self.values


@dataclass(frozen=True, slots=True)
class Table:
    options: tuple[Option, ...]
    nsd_rule: tuple[Marker, ...]
    deprecated: tuple[Deprecated, ...]
    refused_choices: tuple[str, ...]
    family_at: Steps
    left_by: tuple[str, ...] = ()
    address: Mapping[str, tuple[Steps, ...]] = field(
        default_factory=dict[str, tuple[Steps, ...]]
    )

    def spelled(self, key: str) -> Option | None:
        return next((o for o in self.options if key in {o.name, o.alias}), None)


@dataclass(frozen=True, slots=True)
class Expansion:
    sets: Json
    fills: Json
    whole: tuple[tuple[Steps, Json], ...] = ()
    entry: Json = field(default_factory=dict[str, Json])


class TargetResolver(Protocol):
    def __call__(
        self, target: Target, argument: Json, *, held: bool = False
    ) -> Json | None:
        """The target a name stands for; with *held*, None where no names are loaded."""
        ...


def _steps(text: str) -> Steps:
    return tuple(text.split("."))


def _target(name: str, entry: dict[str, Json]) -> Target:
    return Target(
        name,
        cast("str", entry.get("alias", name)),
        entry["sets"],
        cast("Literal['hubs', 'service']", entry["argument"]),
        tuple(cast("list[str]", entry.get("types", []))),
        cast("str | None", entry.get("family")),
    )


def _row(row: dict[str, Json]) -> Row:
    targets = cast("dict[str, dict[str, Json]]", row.get("targets", {}))
    whole = cast("dict[str, Json]", row.get("whole", {}))
    within = cast("dict[str, list[str]]", row.get("within", {}))
    return Row(
        row["sets"],
        row.get("fills", {}),
        tuple(cast("list[Json]", row.get("holds", []))),
        {name: _target(name, entry) for name, entry in targets.items()},
        _steps(cast("str", row["target_at"])) if "target_at" in row else (),
        tuple((_steps(at), value) for at, value in whole.items()),
        row.get("entry", {}),
        {choice: tuple(values) for choice, values in within.items()},
        cast("str | None", row.get("family")),
    )


def _needs(needs: dict[str, Json]) -> Needs:
    alternatives = cast("list[list[dict[str, Json]]]", needs["any"])
    return Needs(
        cast("str", needs["choice"]),
        tuple(
            tuple(
                Condition(
                    _steps(cast("str", found["at"])),
                    tuple(cast("list[str]", found["values"])),
                )
                for found in alternative
            )
            for alternative in alternatives
        ),
    )


def _marker(entry: dict[str, Json]) -> Marker:
    return Marker(
        _steps(cast("str", entry["at"])),
        tuple(cast("list[str]", entry.get("values", []))),
        cast("str | None", entry.get("starts")),
    )


def _deprecated(entry: dict[str, Json]) -> Deprecated:
    return Deprecated(
        _steps(cast("str", entry["at"])),
        entry["value"],
        cast("str", entry["form"]),
        cast("str", entry["instead"]),
    )


@functools.cache
def loaded(file: str) -> Table:
    text = files(PACKAGE).joinpath(file).read_text(encoding="utf-8")
    data = cast("dict[str, Json]", json.loads(text))
    nsd_rule = cast("dict[str, Json]", data["nsd_rule"])
    options: list[Option] = []
    for entry in cast("list[dict[str, Json]]", data["choices"]):
        name = cast("str", entry["name"])
        needs = cast("dict[str, Json] | None", entry.get("needs"))
        rows = cast("dict[str, dict[str, Json]]", entry["values"])
        under = cast("str | None", entry.get("under"))
        options.append(
            Option(
                name,
                cast("str", entry.get("alias", name)),
                {value: _row(row) for value, row in rows.items()},
                None if needs is None else _needs(needs),
                () if under is None else _steps(under),
                tuple(cast("list[str]", entry.get("excludes", []))),
                cast("dict[str, str]", entry.get("kinds", {})),
                _row(entry) if "kinds" in entry else None,
                cast("dict[str, Json]", entry.get("by_family", {})),
            )
        )
    deprecated = tuple(
        _deprecated(entry)
        for entry in cast("list[dict[str, Json]]", data.get("deprecated", []))
    )
    return Table(
        tuple(options),
        tuple(_marker(e) for e in cast("list[dict[str, Json]]", nsd_rule["any"])),
        deprecated,
        tuple(cast("list[str]", nsd_rule["choices"])),
        _steps(cast("str", data["family_at"])),
        tuple(cast("list[str]", nsd_rule.get("left_by", []))),
        {
            family: tuple(_steps(text) for text in keys)
            for family, keys in cast(
                "dict[str, list[str]]", nsd_rule.get("address", {})
            ).items()
        },
    )


def _table(place: Place, scope: Scope | None) -> Table | None:
    found = declaration(TABLE, place, scope)
    if found is None or not isinstance(place.node, Object):
        return None
    return loaded(found.file)


def _within(place: Place, scope: Scope | None) -> tuple[Table, Steps] | None:
    steps = place.path.steps
    for depth in range(1, len(steps)):
        tail = steps[-depth:]
        if not all(isinstance(step, FieldStep) for step in tail):
            return None
        found = declaration(TABLE, Place(Path(steps[:-depth]), place.node, None), scope)
        if found is not None:
            return loaded(found.file), tuple(cast("FieldStep", s).wire for s in tail)
    return None


def _option_at(
    place: Place, scope: Scope | None, key: str
) -> tuple[Table, Option] | None:
    table, under = _table(place, scope), ()
    if table is None:
        found = _within(place, scope)
        if found is None:
            return None
        table, under = found
    option = table.spelled(key)
    return None if option is None or option.under != under else (table, option)


def declared_deprecated(place: Place, scope: Scope | None) -> bool:
    """Whether *place* is a field a choice table declares a deprecated form at."""
    found = _within(place, scope)
    return found is not None and any(e.at == found[1] for e in found[0].deprecated)


def has_table(place: Place, scope: Scope | None) -> bool:
    return _table(place, scope) is not None


def declared(place: Place, scope: Scope | None) -> Mapping[str, Mapping[str, Row]]:
    table = _table(place, scope)
    if table is None:
        return {}
    return {
        key: option.values
        for option in table.options
        for key in (option.name, option.alias)
    }


def canonical(place: Place, scope: Scope | None, key: str) -> str | None:
    found = _option_at(place, scope, key)
    return None if found is None else found[1].name


def _hubs_refusal(
    table: Table, key: str, target: Target, value: Json, argument: Json
) -> Refused | None:
    if argument == "auto":
        form = f"{target.name}: auto"
        found = next((d for d in table.deprecated if d.form == form), None)
        if found is not None:
            return Refused("deprecated", value, key, tuple(found.data.items()))
    ok = (
        isinstance(argument, list)
        and bool(argument)
        and all(isinstance(text, str) for text in argument)
        and len(set(argument)) == len(argument)
    )
    return None if ok else Refused("invalid", value, key)


def _mapping_refusal(
    table: Table, option: Option, key: str, value: Json
) -> Refused | None:
    if not is_dict(value) or len(value) != 1:
        return Refused("invalid", value, key)
    ((text, inner),) = value.items()
    row = option.values.get(text)
    if row is None or not row.targets:
        return Refused("invalid", value, key)
    if not is_dict(inner) or len(inner) != 1:
        return Refused("invalid", value, key)
    ((spelled, argument),) = inner.items()
    target = row.target_named(spelled)
    if target is None:
        return Refused("invalid", value, key)
    if target.argument == "hubs":
        return _hubs_refusal(table, key, target, value, argument)
    return None if isinstance(argument, str) else Refused("invalid", value, key)


def _refusal(table: Table, option: Option, key: str, value: Json) -> Refused | None:
    if option.common is not None:
        return None if _text(value) else Refused("invalid", value, key)
    if is_dict(value):
        return _mapping_refusal(table, option, key, value)
    if not isinstance(value, str | bool):
        return Refused("invalid", value, key)
    row = option.values.get(value) if isinstance(value, str) else None
    return Refused("invalid", value, key) if row is not None and row.targets else None


def recognized(
    place: Place, scope: Scope | None, key: str, value: Json
) -> tuple[str, Chosen | Refused] | None:
    """The canonical name of the choice a key states there, and its statement."""
    found = _option_at(place, scope, key)
    if found is None:
        return None
    table, option = found
    refused = _refusal(table, option, key, value)
    if refused is not None:
        return option.name, refused
    return option.name, Chosen(place.path.child(FieldStep(key)), key, value)


def _unknown(
    place: Place, scope: Scope | None, entry: Stated | Chosen | Refused
) -> tuple[str, Chosen | Refused] | None:
    if isinstance(entry, Refused) and entry.rule == "unknown_key" and entry.key:
        return recognized(place, scope, entry.key, entry.source)
    return None


def recognized_in(place: Place, scope: Scope | None, fields: Fields) -> Fields:
    """The fields of an offline parse with each choice stated once as its choice."""
    found = [_unknown(place, scope, entry) for entry in fields.stated]
    names = [hit[0] for hit in found if hit is not None]
    table = _table(place, scope)
    heads = {o.under[0] for o in table.options if o.under} if table else set[str]()
    return replace(
        fields,
        stated=tuple(
            Chosen(hit[1].path, hit[0], hit[1].value)
            if hit is not None
            and isinstance(hit[1], Chosen)
            and names.count(hit[0]) == 1
            else _recognized_below(place, scope, entry, heads)
            for entry, hit in zip(fields.stated, found, strict=True)
        ),
    )


def _recognized_below(
    place: Place, scope: Scope | None, entry: Stated | Chosen | Refused, heads: set[str]
) -> Stated | Chosen | Refused:
    if not (isinstance(entry, Stated) and entry.field.wire in heads):
        return entry
    if not isinstance(entry.value, Fields):
        return entry
    below = recognized_in(field_place(place, entry.field), scope, entry.value)
    return replace(entry, value=below)


def value_text(value: Json) -> str:
    if is_dict(value):
        return next(iter(value))
    return str(value).lower() if isinstance(value, bool) else cast("str", value)


def _leaves(patch: Json, steps: Steps = ()) -> Iterator[tuple[Steps, Json]]:
    if is_dict(patch) and patch:
        for key, below in patch.items():
            yield from _leaves(below, (*steps, key))
    elif steps:
        yield steps, patch


def _merged(first: Json, second: Json) -> Json:
    if not (is_dict(first) and is_dict(second)):
        return copy_json(second)
    result = {key: copy_json(below) for key, below in first.items()}
    for key, below in second.items():
        result[key] = _merged(result[key], below) if key in result else copy_json(below)
    return result


def _gone(value: Value) -> bool:
    return value is None or isinstance(value, Absent)


def _below(place: Place, field: Field) -> Place:
    objects = node_objects(field.node)
    child = field_place(place, field)
    return replace(child, node=objects[0]) if len(objects) == 1 else child


@dataclass(frozen=True, slots=True)
class _Look:
    place: Place
    scope: Scope
    exact: bool = False

    @property
    def obj(self) -> Object:
        return cast("Object", self.place.node)

    def at(self, body: Value, steps: Steps) -> Value:
        value, node = body, self.obj
        for depth, step in enumerate(steps):
            named = node.by_key(step)
            if named is None or not is_dict(value):
                return held_at(node, value, steps[depth:])
            value = named.held_value(value)
            if isinstance(value, Absent):
                value = default_of(named, self.scope)
            objects = node_objects(named.node)
            if len(objects) == 1:
                node = objects[0]
        return value

    def _bare(self, place: Place | None, value: dict[str, Json]) -> dict[str, Json]:
        if place is None or not isinstance(place.node, Object):
            return value
        return {
            key: value[key]
            for key, child in object_children(place, value)
            if not is_dead(child) and not holds_default(child, value[key], self.scope)
        }

    def bare(self, body: Value, steps: Steps) -> Value:
        place: Place | None = self.place
        value = body
        for step in steps:
            if not is_dict(value):
                return ABSENT
            named = (
                place.node.by_key(step)
                if place is not None and isinstance(place.node, Object)
                else None
            )
            if place is None or named is None:
                place, value = None, value.get(step, ABSENT)
            else:
                place, value = _below(place, named), named.held_value(value)
        return self._bare(place, value) if is_dict(value) else value

    def _within(
        self, place: Place | None, found: dict[str, Json], wanted: dict[str, Json]
    ) -> bool:
        node = None if place is None else place.node
        for key, below in wanted.items():
            named = node.by_key(key) if isinstance(node, Object) else None
            if named is None:
                child, value = None, found.get(key, ABSENT)
            else:
                child = _below(cast("Place", place), named)
                value = named.held_value(found)
            if not self.agrees(child, value, below):
                return False
        return True

    def agrees(self, place: Place | None, found: Value, wanted: Json) -> bool:
        if isinstance(found, Absent):
            if wanted is None or (is_dict(wanted) and not wanted):
                return True
            return place is not None and _wanted_default(place, wanted, self.scope)
        if is_dict(wanted) and wanted:
            return is_dict(found) and self._within(place, found, wanted)
        if is_dict(wanted):
            return is_dict(found) and not (
                found if self.exact else self._bare(place, found)
            )
        if wanted is None:
            return found is None
        return same_json(found, wanted)


_WANTED_DEFAULTS: dict[
    tuple[int, int, tuple[str | None, ...], Scope, str], tuple[Node, Field | None, bool]
] = {}
_WANTED_TEXT = [0]
_WANTED_HELD = 8_000_000
_WANTED_ENTRY = 800


def _wanted_default(place: Place, wanted: Json, scope: Scope) -> bool:
    """Whether a row's value reads as the absent Default, once per place and value."""
    text = json.dumps(wanted, sort_keys=True)
    key = (id(place.node), id(place.field), field_names(place.path), scope, text)
    found = _WANTED_DEFAULTS.get(key)
    if found is not None:
        return found[2]
    charge = len(text) + _WANTED_ENTRY
    if _WANTED_TEXT[0] + charge > _WANTED_HELD:
        _WANTED_DEFAULTS.clear()
        _WANTED_TEXT[0] = 0
    answer = holds_default(place, wanted, scope)
    _WANTED_DEFAULTS[key] = (place.node, place.field, answer)
    _WANTED_TEXT[0] += charge
    return answer


def _contains(look: _Look, stored: Value, patch: Json) -> bool:
    return is_dict(stored) and look.agrees(look.place, stored, patch)


def _forms(row: Row) -> Iterator[Json]:
    """A row's sets, then each older form of them."""
    yield row.sets
    for over in row.holds:
        yield _merged(row.sets, over)


def _holds(look: _Look, stored: Value, row: Row, *, older: bool) -> bool:
    forms = _forms(row)
    if _contains(look, stored, next(forms)) and not any(
        _gone(look.at(stored, steps)) for steps, _ in _leaves(row.fills)
    ):
        return True
    return older and any(_contains(look, stored, form) for form in forms)


def _nested(steps: Steps, value: Json) -> Json:
    for step in reversed(steps):
        value = {step: value}
    return value


def _text(value: Json | None) -> bool:
    return isinstance(value, str) and bool(value)


def _held_entries(cfg: dict[str, Json]) -> Json | None:
    entries = cfg.get(HUBS_KEY)
    if not is_list(entries) or not entries:
        return None
    ok = all(
        is_dict(e) and all(_text(e.get(key)) for key in HUB_ENTRY_KEYS) for e in entries
    )
    if not ok:
        return None
    return cast("Json", [cast("dict[str, Json]", e)["name"] for e in entries])


def _held_argument(look: _Look, stored: Value, row: Row, target: Target) -> Json | None:
    cfg = look.bare(stored, row.target_at)
    if not is_dict(cfg):
        return None
    allowed = {*cast("dict[str, Json]", target.sets), *ARGUMENT_KEYS[target.argument]}
    if not set(cfg) <= allowed:
        return None
    if target.argument == "service":
        named = cfg.get("name")
        return named if _text(named) and _text(cfg.get("logicalId")) else None
    return _held_entries(cfg)


def _family(look: _Look, table: Table, body: Value) -> str:
    found = look.at(body if is_dict(body) else {}, table.family_at)
    return found if isinstance(found, str) else ANY_FAMILY


def _absent_or(found: Value, wanted: Json) -> bool:
    return isinstance(found, Absent) or same_json(found, wanted)


def _outside(
    table: Table, row: Row, value_of: Callable[[Steps], Value]
) -> tuple[str, tuple[str, ...]] | None:
    """The choice and values a row is offered under, where the rule is under none."""
    for choice, wanted in row.within.items():
        option = cast("Option", table.spelled(choice))
        if not any(
            all(
                _absent_or(value_of(steps), value)
                for steps, value in _leaves(option.values[each].sets)
                if not is_dict(value)
            )
            for each in wanted
        ):
            return choice, wanted
    return None


def _is_nsd(table: Table, value_of: Callable[[Steps], Value]) -> bool:
    return any(marker.marks(value_of(marker.at)) for marker in table.nsd_rule)


def _held_target(look: _Look, stored: Value, row: Row) -> Json | None:
    for target in row.targets.values():
        if not _contains(look, stored, _nested(row.target_at, target.sets)):
            continue
        argument = _held_argument(look, stored, row, target)
        if argument is not None:
            return {target.name: argument}
    return None


def _formatted(value: Json, bound: Bound) -> Json:
    if is_dict(value):
        return {key: _formatted(below, bound) for key, below in value.items()}
    if isinstance(value, str) and "{" in value:
        return value.format_map({"logical_id": bound.logical_id, "name": bound.name})
    return value


def _over_common(option: Option, kind: str, family: str | None) -> Row:
    common, row = cast("Row", option.common), option.values[kind]
    marked = _merged(common.sets, option.by_family.get(family or "", {}))
    return Row(
        _merged(marked, row.sets),
        _merged(common.fills, row.fills),
        row.holds,
        {},
        (),
        tuple(
            (steps, _merged(value, dict(row.whole).get(steps, {})))
            for steps, value in common.whole
        ),
        common.entry,
        family=row.family,
    )


def bound_row(option: Option, bound: Bound) -> Row:
    """The row of a choice bound to the target it names, in the rule's family."""
    row = _over_common(option, bound.kind, bound.family)
    return replace(
        row,
        sets=_formatted(row.sets, bound),
        holds=tuple(_formatted(over, bound) for over in row.holds),
        whole=tuple((steps, _formatted(value, bound)) for steps, value in row.whole),
    )


def _binding(look: _Look, stored: Value, option: Option) -> dict[str, str] | None:
    found: dict[str, str] = {}
    for steps, template in cast("Row", option.common).whole:
        held_cfg = look.bare(stored, steps)
        if not (
            is_dict(held_cfg) and is_dict(template) and set(held_cfg) <= set(template)
        ):
            return None
        for key, text in template.items():
            if isinstance(text, str) and text.startswith("{"):
                value = held_cfg.get(key)
                if not isinstance(value, str) or not value:
                    return None
                found[text.strip("{}")] = value
    return found


def _held_bound(
    look: _Look, stored: Value, option: Option, family: str, *, older: bool
) -> Bound | None:
    found = _binding(look, stored, option)
    if found is None:
        return None
    for kind in option.values:
        bound = Bound(found["logical_id"], found["name"], kind, family)
        row = bound_row(option, bound)
        sets = functools.reduce(
            lambda patch, put: _merged(patch, _nested(*put)), row.whole, row.sets
        )
        if _holds(look, stored, replace(row, sets=sets), older=older):
            return bound
    return None


def held(
    place: Place,
    scope: Scope | None,
    stored: Value,
    *,
    older: bool = True,
    exact: bool = False,
) -> Mapping[str, Json]:
    """The choices whose rows a stored item holds, by the diff's equality or exactly."""
    table = _table(place, scope)
    if table is None or not isinstance(place.node, Object):
        return {}
    look = _Look(place, scope or Scope(), exact=exact)
    found: dict[str, Json] = {}
    family = _family(look, table, stored)
    for option in table.options:
        if option.common is not None:
            bound = _held_bound(look, stored, option, family, older=older)
            if bound is not None:
                found[option.name] = bound.name
            continue
        for value, row in option.values.items():
            if not _holds(look, stored, row, older=older):
                continue
            if _outside(table, row, functools.partial(look.at, stored)) is not None:
                continue
            if not row.targets:
                found[option.name] = value
            elif (target := _held_target(look, stored, row)) is not None:
                found[option.name] = {value: target}
    return found


def held_kind(
    place: Place, scope: Scope | None, stored: Value, choice: str
) -> str | None:
    """The kind of target a stored item holds a bound choice's row for."""
    table = _table(place, scope)
    option = None if table is None else table.spelled(choice)
    if table is None or option is None or option.common is None:
        return None
    look = _Look(place, scope or Scope())
    family = _family(look, table, stored)
    found = _held_bound(look, stored, option, family, older=True)
    return None if found is None else found.kind


def kinds(place: Place, scope: Scope | None, choice: str) -> Mapping[str, str]:
    """A bound choice's kinds of target, by the target's type."""
    table = _table(place, scope)
    option = None if table is None else table.spelled(choice)
    return {} if option is None else option.kinds


def _stated(patch: Json, steps: Steps) -> Value:
    for step in steps:
        if not is_dict(patch) or step not in patch:
            return ABSENT
        patch = patch[step]
    return patch


def gives(rules: Declared, choice: str, value: str, at: str) -> Value:
    """What a choice value's row, over its option's common row, puts at a place."""
    found = next(
        (d for d in TABLE if (d.module, d.place) == (rules.module, rules.place)), None
    )
    option = None if found is None else loaded(found.file).spelled(choice)
    if option is None or value not in option.values:
        return ABSENT
    row = (
        option.values[value]
        if option.common is None
        else _over_common(option, value, None)
    )
    return _stated(_merged(row.sets, row.entry), _steps(at))


def accepts(place: Place, scope: Scope | None, stored: Value, at: str) -> bool:
    """Whether a held row, or an older form of it, states the value stored there."""
    table = _table(place, scope)
    if table is None or not isinstance(place.node, Object):
        return False
    look, steps = _Look(place, scope or Scope()), _steps(at)
    found = held(place, scope, stored)
    for option in table.options:
        name = found.get(option.name)
        if option.common is not None:
            value = held_kind(place, scope, stored, option.name)
        else:
            value = next(iter(name)) if is_dict(name) else name
        row = option.values.get(value) if isinstance(value, str) else None
        if row is not None and any(
            not isinstance(_stated(form, steps), Absent)
            and _contains(look, stored, form)
            for form in _forms(row)
        ):
            return True
    return False


def _at(statement: Statement, steps: Steps) -> Statement | None:
    if not steps:
        return statement
    match statement:
        case Pin(value=value):
            return _at(value, steps)
        case Choice(readings=readings):
            return next(
                (found for _, r in readings if (found := _at(r, steps)) is not None),
                None,
            )
        case Fields(stated=entries):
            for entry in entries:
                if isinstance(entry, Stated) and entry.field.wire == steps[0]:
                    return _at(entry.value, steps[1:])
            return None
        case _:
            return statement


def _where(place: Place, option: Option, written: str) -> Path:
    return _path(place, (*option.under, written))


def _refuse(
    place: Place, written: str, option: Option, value: str, **more: Json
) -> DocumentError:
    return DocumentError(
        _where(place, option, written),
        "choice_unsupported",
        {"choice": option.name, "value": value, **more},
    )


type Planner = Callable[[Steps], Value]


def _planner(patch: Json | None, stated: Fields) -> Planner:
    """What a picked row or the document gives a field, if either does."""
    leaves = [] if patch is None else list(_leaves(patch))

    def planned(steps: Steps) -> Value:
        for found, value in leaves:
            if found == steps:
                return value
            if steps[: len(found)] == found and value == {}:
                return None
        given = _at(stated, steps)
        if given is None:
            return ABSENT
        if isinstance(given, Pin):
            given = given.value
        return given.value if isinstance(given, Given) else None

    return planned


def _requires(needs: Needs, planned: Planner, obj: Object, body: Value) -> bool:
    def holds(condition: Condition) -> bool:
        found = planned(condition.at)
        if isinstance(found, Absent):
            found = held_at(obj, body, condition.at)
        return isinstance(found, str) and found in condition.values

    return any(all(holds(c) for c in each) for each in needs.alternatives)


@dataclass(frozen=True, slots=True)
class _Pick:
    written: str
    option: Option
    text: str
    row: Row | None
    target: Target | None
    argument: Json
    stated: Json

    @property
    def sets(self) -> Json | None:
        if self.row is None:
            return None
        if self.target is None:
            return self.row.sets
        return _merged(self.row.sets, _nested(self.row.target_at, self.target.sets))


def _pick(option: Option, written: str, raw: Json) -> _Pick:
    text = value_text(raw)
    row = None if option.common is not None else option.values.get(text)
    target: Target | None = None
    argument: Json = None
    inner = raw[text] if row is not None and is_dict(raw) else None
    if is_dict(inner):
        ((spelled, argument),) = inner.items()
        target = None if row is None else row.target_named(spelled)
    stated: Json = text
    if target is not None:
        stated = {text: {target.name: argument}}
    return _Pick(written, option, text, row, target, argument, stated)


def _refuse_fields(
    place: Place, pick: _Pick, stated: Fields, family: str | None
) -> None:
    for steps in _set_steps(pick.option, pick.stated, family):
        if _at(stated, steps) is not None:
            raise _beside(place, pick, ".".join(steps))


def _beside(place: Place, pick: _Pick, field: str) -> DocumentError:
    return DocumentError(
        _where(place, pick.option, pick.written),
        "choice_and_field",
        {"choice": pick.option.name, "field": field},
    )


def _refuse_excluded(place: Place, picked: Mapping[str, _Pick]) -> None:
    for pick in picked.values():
        other = next((x for x in pick.option.excludes if x in picked), None)
        if other is not None:
            raise _beside(place, pick, other)


def _needed(family: str | None, found: Mapping[str, Json] | None) -> str | None:
    if family != SERVICE_FAMILY or found is None:
        return family
    given = found.get(FAMILY_KEY)
    return given if isinstance(given, str) else DEFAULT_SERVICE_FAMILY


def _valuer(look: _Look, planned: Planner, stored: Value) -> Callable[[Steps], Value]:
    def value_of(steps: Steps) -> Value:
        found = planned(steps)
        if not isinstance(found, Absent):
            return found
        return look.at(stored, steps) if is_dict(stored) else ABSENT

    return value_of


@final
class _Expanding:
    def __init__(  # noqa: PLR0913, PLR0917 (the place, its table, the document, what is stored)
        self,
        place: Place,
        table: Table,
        look: _Look,
        stated: Fields,
        stored: Value,
        picked: Mapping[str, _Pick],
        *,
        restate: bool = False,
    ) -> None:
        self.place: Place = place
        self.restate: bool = restate
        self.table: Table = table
        self.look: _Look = look
        self.stated: Fields = stated
        self.stored: Value = stored
        self.picked: Mapping[str, _Pick] = picked
        sets = [p.sets for p in picked.values() if p.sets is not None]
        planner = _planner(functools.reduce(_merged, sets, {}), stated)
        self.value_of: Callable[[Steps], Value] = _valuer(look, planner, stored)
        stated_family = planner(table.family_at)
        held_family = _family(look, table, stored) if is_dict(stored) else None
        self.family: str | None = (
            stated_family if isinstance(stated_family, str) else held_family
        )
        self.family_moves: bool = (
            isinstance(stated_family, str) and stated_family != held_family
        )

    def refused(self, pick: _Pick, **more: Json) -> DocumentError:
        return _refuse(self.place, pick.written, pick.option, pick.text, **more)

    def checked(self, pick: _Pick) -> None:
        row, option = pick.row, pick.option
        if row is None and option.common is None:
            raise self.refused(pick)
        if self.restate:
            return
        if option.name in self.table.refused_choices and (
            _is_nsd(self.table, self.value_of) or not self.leaves_nsd(option)
        ):
            address = self.table.address.get(self.family or ANY_FAMILY, ())
            raise self.refused(pick, address=[".".join(s) for s in address])
        needs = option.needs
        if needs is not None and not _requires(
            needs,
            _planner(_sets_of(self.picked, needs.choice), self.stated),
            self.look.obj,
            self.stored,
        ):
            raise self.refused(pick)
        out = None if row is None else _outside(self.table, row, self.value_of)
        if out is not None:
            raise self.refused(pick, **{out[0]: list[Json](out[1])})
        _refuse_fields(self.place, pick, self.stated, self.family)

    def leaves_nsd(self, option: Option) -> bool:
        """Whether a choice that leaves an NSD rule has a planned address of no NSD."""
        if option.name not in self.table.left_by:
            return True
        if not _on_nsd_body(self.table, self.look.obj, self.stored):
            return True
        planned = _valuer(self.look, _planner(None, self.stated), self.stored)
        address = self.table.address.get(self.family or ANY_FAMILY, ())
        return all(
            isinstance(given := planned(steps), str)
            and not any(marker.marks(given) for marker in self.table.nsd_rule)
            for steps in address
        )

    def fitted(self, pick: _Pick, needed: str | None) -> Json:
        """The family fill a target needs, refusing a rule of another family."""
        if needed is None:
            return {}
        if self.family is None:
            return _nested(self.table.family_at, needed)
        if self.family != needed:
            raise self.refused(pick, family=needed)
        return {}

    def bound(
        self, pick: _Pick, resolve: TargetResolver, *, same: bool
    ) -> tuple[Row, Json] | None:
        option = pick.option
        found = cast(
            "dict[str, str] | None", resolve(option.target, pick.stated, held=same)
        )
        if found is None:
            return self.moved(pick, resolve) if same and self.family_moves else None
        kind = option.kinds[found["type"]]
        needed = _needed(option.values[kind].family, found)
        fill = self.fitted(pick, needed)
        if same and self.holds_bound(option, kind, found["logicalId"]):
            return None
        family = self.family or needed or _family(self.look, self.table, {})
        bound = Bound(found["logicalId"], found["name"], kind, family)
        return bound_row(option, bound), fill

    def picked_row(
        self, pick: _Pick, resolve: TargetResolver, *, same: bool
    ) -> tuple[Row, Json, tuple[tuple[Steps, Json], ...]] | None:
        if pick.option.common is None:
            if same and not self.family_moves:
                return None
            return self.targeted(pick, resolve, same=same)
        found = self.bound(pick, resolve, same=same)
        return None if found is None else (*found, ())

    def planned_family(self) -> str:
        return self.family or _family(self.look, self.table, self.stored)

    def holds_bound(self, option: Option, kind: str, logical_id: str) -> bool:
        family = self.planned_family()
        held = _held_bound(self.look, self.stored, option, family, older=True)
        return held is not None and (held.kind, held.logical_id) == (kind, logical_id)

    def moved(self, pick: _Pick, resolve: TargetResolver) -> tuple[Row, Json] | None:
        """The held target's row in a moved family, where no names are loaded."""
        option = pick.option
        family = _family(self.look, self.table, self.stored)
        held = _held_bound(self.look, self.stored, option, family, older=True)
        if held is None:
            return None
        if option.values[held.kind].family is not None:
            _ = resolve(option.target, pick.stated)
        if self.holds_bound(option, held.kind, held.logical_id):
            return None
        return bound_row(option, replace(held, family=self.planned_family())), {}

    def kept(
        self, option: Option, value: Json, resolve: TargetResolver
    ) -> tuple[Row, Json] | None:
        """A held choice judged in a moved family: refused where it does not fit."""
        pick = _pick(option, option.name, value)
        if option.common is not None:
            address = self.table.address.get(self.planned_family(), ())
            if any(states(self.stated, steps) for steps in address):
                return None
            return self.bound(pick, resolve, same=True)
        if pick.target is None or pick.target.family is None:
            return None
        if pick.target.family == SERVICE_FAMILY:
            found = cast("dict[str, Json]", resolve(pick.target, pick.argument))
            needed = _needed(pick.target.family, found)
        else:
            needed = pick.target.family
        _ = self.fitted(pick, needed)
        return None

    def moved_rows(
        self, now: Mapping[str, Json], resolve: TargetResolver
    ) -> Iterator[Row]:
        """The rows of the held choices the document leaves, in a moved family."""
        if not self.family_moves:
            return
        for option in self.table.options:
            if option.name not in self.picked and option.name in now:
                kept = self.kept(option, now[option.name], resolve)
                if kept is not None:
                    yield kept[0]

    def targeted(
        self, pick: _Pick, resolve: TargetResolver, *, same: bool
    ) -> tuple[Row, Json, tuple[tuple[Steps, Json], ...]] | None:
        row, target = cast("Row", pick.row), pick.target
        if target is None:
            return None if same else (row, {}, ())
        found = cast("dict[str, Json]", resolve(target, pick.argument))
        fill = self.fitted(pick, _needed(target.family, found))
        if same:
            return None
        return row, fill, _target_whole(row, target, found)


def expand(  # noqa: PLR0913, PLR0917 (the place, the choices, the document, what is stored)
    place: Place,
    scope: Scope | None,
    chosen: Mapping[str, Json],
    stated: Fields,
    stored: Value,
    resolve: TargetResolver,
    *,
    restate: bool = False,
) -> Expansion:
    table = _table(place, scope)
    if table is None:
        raise TypeError("choices are stated where none are declared")
    picked: dict[str, _Pick] = {}
    for written, raw in chosen.items():
        option = cast("Option", table.spelled(written))
        picked[option.name] = _pick(option, written, raw)
    _refuse_excluded(place, picked)
    look = _Look(place, scope or Scope())
    now = held(place, scope, stored)
    expanding = _Expanding(place, table, look, stated, stored, picked, restate=restate)
    stored_nsd = not restate and _on_nsd_body(table, look.obj, stored)
    sets: Json = {}
    fills: Json = {}
    entry: Json = {}
    whole: list[tuple[Steps, Json]] = []
    for option in table.options:
        pick = picked.get(option.name)
        if pick is None:
            continue
        expanding.checked(pick)
        same = not restate and _keeps(now, option.name, pick.stated)
        found = expanding.picked_row(pick, resolve, same=same)
        if found is None:
            continue
        row, fill, extra = found
        sets = _merged(sets, row.sets)
        fills = _merged(_merged(fills, row.fills), fill)
        if not stored_nsd:
            entry = _merged(entry, row.entry)
        whole.extend((*row.whole, *extra))
    for row in expanding.moved_rows(now, resolve):
        sets = _merged(sets, row.sets)
        whole.extend(row.whole)
    return Expansion(sets, fills, tuple(whole), entry)


@final
class _Standing:
    def __init__(self, family: str | None, index: int) -> None:
        self.family: str | None = family
        self.index: int = index
        self.kinds: int = 1

    def __call__(
        self, target: Target, argument: Json, *, held: bool = False
    ) -> Json | None:
        del argument, held
        if target.argument == "hubs":
            return {HUBS_KEY: []}
        self.kinds = max(self.kinds, len(target.types))
        kind = target.types[self.index % len(target.types)] if target.types else ""
        return {"logicalId": "", "name": "", "type": kind, FAMILY_KEY: self.family}


type _Reached = tuple[Steps, Json, bool]


def _reached(expansion: Expansion) -> Iterator[_Reached]:
    for patch, fill in ((expansion.sets, False), (expansion.fills, True)):
        yield from ((steps, value, fill) for steps, value in _leaves(patch))
    yield from ((steps, value, False) for steps, value in _leaves(expansion.entry))
    yield from ((steps, value, False) for steps, value in expansion.whole)


def _restated(  # noqa: PLR0913, PLR0917 (the place, the choices, the document, what is held, the resolver)
    place: Place,
    scope: Scope | None,
    chosen: Mapping[str, Json],
    fields: Fields,
    held: Value,
    resolve: TargetResolver,
) -> list[Expansion]:
    try:
        return [expand(place, scope, chosen, fields, held, resolve, restate=True)]
    except DocumentError:
        if len(chosen) <= 1:
            return []
    return [
        found
        for name, value in chosen.items()
        for found in _restated(place, scope, {name: value}, fields, held, resolve)
    ]


def _expanded(  # noqa: PLR0913, PLR0917 (the place, the choices, the document, what is held, the family)
    place: Place,
    scope: Scope | None,
    chosen: Mapping[str, Json],
    fields: Fields,
    held: Value,
    family: str | None,
) -> Iterator[_Reached]:
    index, kinds = 0, 1
    while index < kinds:
        standing = _Standing(family, index)
        for expansion in _restated(place, scope, chosen, fields, held, standing):
            yield from _reached(expansion)
        kinds = standing.kinds
        index += 1


def _families(
    place: Place, scope: Scope | None, table: Table, fields: Fields, held: Value
) -> tuple[str | None, ...]:
    given = _planner(None, fields)(table.family_at)
    if isinstance(given, str):
        return (given,)
    if is_dict(held):
        return (_family(_Look(place, scope or Scope()), table, held),)
    return tuple(table.address) or (None,)


def _rows(
    place: Place,
    scope: Scope | None,
    chosen: Mapping[str, Json],
    fields: Fields,
    held: Value,
) -> list[_Reached]:
    table = cast("Table", _table(place, scope))
    return [
        found
        for family in _families(place, scope, table, fields, held)
        for found in _expanded(place, scope, chosen, fields, held, family)
    ]


@dataclass(frozen=True, slots=True)
class Reach:
    places: frozenset[Path] = frozenset()
    fills: Mapping[Path, Json] = field(default_factory=dict[Path, Json])
    emptied: frozenset[Path] = frozenset()


def _reach(place: Place, rows: Iterable[_Reached]) -> Reach:
    places: set[Path] = set()
    fills: dict[Path, Json] = {}
    emptied: set[Path] = set()
    for steps, value, fill in rows:
        if value == {}:
            emptied.add(_path(place, steps))
        elif fill:
            fills[_path(place, steps)] = value
        else:
            places.add(_path(place, steps))
    return Reach(frozenset(places), fills, frozenset(emptied))


def _picks(place: Place, scope: Scope | None, fields: Fields) -> dict[str, Json]:
    return {e.name: e.value for e in chosen_of(place, scope, fields)}


def reach(place: Place, scope: Scope | None, fields: Fields, held: Value) -> Reach:
    """The places the choices stated in *fields* write, and the places they empty."""
    moved = moved_family(place, scope, fields, held)
    picks = _picks(place, scope, fields)
    if not picks and moved is None:
        return Reach()
    found = (
        Reach()
        if _table(place, scope) is None
        else _reach(place, _rows(place, scope, picks, fields, held))
    )
    if moved is None or not is_dict(held):
        return found
    scope = scope or Scope()
    _, changed = family_changed(
        place,
        scope,
        held,
        (held_family(place, scope, held), moved),
        functools.partial(states, fields),
    )
    return replace(found, places=found.places | {_path(place, s) for s in changed})


def replaced(
    place: Place, scope: Scope | None, earlier: Fields, later: Fields, held: Value
) -> frozenset[Path]:
    """The rows of earlier choices a later value replaces, less the earlier states."""
    table = _table(place, scope)
    if table is None:
        return frozenset()

    def option(name: str) -> str:
        return cast("Option", table.spelled(name)).name

    now = {option(name): value for name, value in _picks(place, scope, later).items()}
    picks = {
        name: value
        for name, value in _picks(place, scope, earlier).items()
        if not same_json(now.get(option(name), value), value)
    }
    if not picks:
        return frozenset()
    rows = _rows(place, scope, picks, earlier, held)
    return frozenset(
        _path(place, steps) for steps, _, _ in rows if not states(earlier, steps)
    )


def moved_family(
    place: Place, scope: Scope | None, stated: Fields, stored: Value
) -> str | None:
    """The family the fields state, where it is not the stored item's."""
    table = _table(place, scope)
    if table is None:
        return _moved_variant(place, scope, stated, stored)
    if not is_dict(stored):
        return None
    given = _planner(None, stated)(table.family_at)
    look = _Look(place, scope or Scope())
    moved = isinstance(given, str) and given != _family(look, table, stored)
    return cast("str", given) if moved else None


def _moved_variant(
    place: Place, scope: Scope | None, stated: Fields, stored: Value
) -> str | None:
    switch = None if scope is None else family_change_of(place, scope)
    if not switch or not is_dict(stored) or not isinstance(place.node, Object):
        return None
    given = _planner(None, stated)(switch)
    held = held_family(place, scope or Scope(), stored)
    moved = isinstance(given, str) and isinstance(held, str) and given != held
    return cast("str", given) if moved else None


def states(fields: Fields, steps: Steps) -> bool:
    return _at(fields, steps) is not None


def _target_whole(
    row: Row, target: Target, found: Mapping[str, Json]
) -> tuple[tuple[Steps, Json], ...]:
    keys = ARGUMENT_KEYS[target.argument]
    kept = {key: value for key, value in found.items() if key in keys}
    return ((row.target_at, _merged(target.sets, kept)),)


def _sets_of(picked: Mapping[str, _Pick], choice: str) -> Json | None:
    pick = picked.get(choice)
    return None if pick is None else pick.sets


def _put(
    obj: Object | None, body: dict[str, Json], steps: Steps, value: Json
) -> dict[str, Json]:
    field = None if obj is None else obj.by_key(steps[0])
    key = steps[0] if field is None else (field.held_key(body) or field.wire)
    if len(steps) == 1:
        new = copy_json(value)
    else:
        below = body.get(key)
        inner = None if field is None else node_objects(field.node)
        new = _put(
            inner[0] if inner is not None and len(inner) == 1 else None,
            below if is_dict(below) else {},
            steps[1:],
            value,
        )
    if key in body and same_json(body[key], new):
        return body
    return {**body, key: new}


def applied(
    place: Place, body: dict[str, Json], expansion: Expansion, stated: Fields
) -> tuple[dict[str, Json], tuple[Path, ...]]:
    obj = cast("Object", place.node)
    result = body
    reached = [_path(place, steps) for steps, _ in _leaves(expansion.sets)]
    for steps, value in _leaves(expansion.sets):
        result = _put(obj, result, steps, value)
    for steps, value in expansion.whole:
        result = _put(obj, result, steps, value)
        reached.append(_path(place, steps))
    for steps, value in _leaves(expansion.fills):
        if _at(stated, steps) is None and _gone(held_at(obj, result, steps)):
            result = _put(obj, result, steps, value)
            reached.append(_path(place, steps))
    for steps, value in _leaves(expansion.entry):
        if _at(stated, steps) is None:
            result = _put(obj, result, steps, value)
            reached.append(_path(place, steps))
    return result, tuple(reached)


def _path(place: Place, steps: Steps) -> Path:
    return Path((*place.path.steps, *(FieldStep(step) for step in steps)))


@dataclass(frozen=True, slots=True)
class Giving:
    picks: Mapping[str, Json]
    omit: tuple[Steps, ...]
    under: Mapping[str, Steps] = field(default_factory=dict[str, Steps])
    keeps: tuple[Steps, ...] = ()


NOTHING: Final = Giving({}, ())


def _stated_value(value: Json) -> Json:
    if isinstance(value, str) and value in {"true", "false"}:
        return value == "true"
    return value


def _on_nsd_body(table: Table, obj: Object, body: Value) -> bool:
    return _is_nsd(table, lambda steps: held_at(obj, body, steps))


def _unplanned(_: Steps) -> Value:
    return ABSENT


def _is(value: Value, wanted: Json) -> bool:
    return not isinstance(value, Absent) and same_json(value, wanted)


def _giving(
    place: Place,
    scope: Scope | None,
    body: Value,
    held_now: tuple[Mapping[str, Json], Mapping[str, Json]],
    left_out: Callable[[Steps, Json], bool],
) -> Giving:
    table = _table(place, scope)
    if table is None or not is_dict(body):
        return NOTHING
    obj = cast("Object", place.node)
    refused = table.refused_choices if _on_nsd_body(table, obj, body) else ()
    was, now = held_now
    family = _family(_Look(place, scope or Scope()), table, body)
    found: dict[str, tuple[Json, list[Steps]]] = {}
    for option in table.options:
        value = now.get(option.name)
        if value is None or was.get(option.name) == value or option.name in refused:
            continue
        if option.needs is not None and not _requires(
            option.needs, _unplanned, obj, body
        ):
            continue
        omit = _set_steps(option, value, family)
        fills = _fills(option, value)
        omit.extend(steps for steps, fill in _leaves(fills) if left_out(steps, fill))
        found[option.name] = (_stated_value(value), omit)
    excluded = {
        x for name in found for x in cast("Option", table.spelled(name)).excludes
    }
    given = {name: hit for name, hit in found.items() if name not in excluded}
    return Giving(
        {name: value for name, (value, _) in given.items()},
        tuple(steps for _, omit in given.values() for steps in omit),
        {n: o.under for n in given if (o := cast("Option", table.spelled(n))).under},
        _needed_fields(table, given, obj, body),
    )


def _needed_fields(
    table: Table, given: Mapping[str, object], obj: Object, body: Value
) -> tuple[Steps, ...]:
    """The fields a given choice needs that no given choice states, as held."""
    keeps: list[Steps] = []
    for name in given:
        needs = cast("Option", table.spelled(name)).needs
        if needs is None or needs.choice in given:
            continue
        for each in needs.alternatives:
            if _requires(Needs(needs.choice, (each,)), _unplanned, obj, body):
                keeps.extend(c.at for c in each)
                break
    return tuple(keeps)


def exported(
    place: Place, scope: Scope | None, stored: Value, start: Value | None = None
) -> Giving:
    obj = cast("Object", place.node)
    found = held(place, scope, stored)
    if start is not None:
        found = {
            name: value
            for name, value in found.items()
            if _reads_back(place, scope, (start, stored), name, value)
        }
    return _giving(
        place,
        scope,
        stored,
        ({}, found),
        lambda steps, fill: _is(held_at(obj, stored, steps), fill),
    )


def _keeps(now: Mapping[str, Json], name: str, stated: Json) -> bool:
    """Whether a stated choice keeps the stored item: it holds a form of the choice."""
    return same_json(now.get(name, ABSENT), stated)


def _reads_back(
    place: Place,
    scope: Scope | None,
    items: tuple[Value, Value],
    name: str,
    value: Json,
) -> bool:
    """Whether a held choice, read over the start, gives what the item leaves out."""
    start, item = items
    table = cast("Table", _table(place, scope))
    option = cast("Option", table.spelled(name))
    look = _Look(place, scope or Scope())
    keeps = _keeps(held(place, scope, start), name, value)
    if not keeps and not same_json(
        held(place, scope, item, older=False).get(name, ABSENT), value
    ):
        return False
    family = _family(look, table, item)
    if keeps and any(
        not _same_at(look.at(start, steps), look.at(item, steps))
        for steps in _set_steps(option, value, family)
    ):
        return False
    return all(
        not _is(held_at(look.obj, item, steps), fill)
        or _is(held_at(look.obj, start, steps), fill)
        or (not keeps and _gone(held_at(look.obj, start, steps)))
        for steps, fill in _leaves(_fills(option, value))
    )


def _same_at(one: Value, other: Value) -> bool:
    if isinstance(one, Absent) or isinstance(other, Absent):
        return isinstance(one, Absent) and isinstance(other, Absent)
    return same_json(one, other)


def written(place: Place, scope: Scope | None, before: Value, after: Json) -> Giving:
    obj = cast("Object", place.node)
    return _giving(
        place,
        scope,
        after,
        (
            held(place, scope, before),
            held(place, scope, after, older=False, exact=isinstance(before, Absent)),
        ),
        lambda steps, fill: (
            _gone(held_at(obj, before, steps)) and _is(held_at(obj, after, steps), fill)
        ),
    )


def _dropped(statement: Statement, steps: Steps) -> Statement | None:
    match statement:
        case Pin(value=inner):
            kept = _dropped(inner, steps)
            return None if kept is None else replace(statement, value=kept)
        case Fields(stated=entries):
            if not any(_named_by(entry, steps[0]) for entry in entries):
                return statement
            out: list[Stated | Chosen | Refused] = []
            for entry in entries:
                if not _named_by(entry, steps[0]):
                    out.append(entry)
                    continue
                kept = (
                    None
                    if len(steps) == 1
                    else _dropped(cast("Stated", entry).value, steps[1:])
                )
                if kept is not None:
                    out.append(replace(cast("Stated", entry), value=kept))
            return replace(statement, stated=tuple(out)) if out else None
        case _:
            return statement


def _named_by(entry: Stated | Chosen | Refused, wire: str) -> bool:
    return isinstance(entry, Stated) and entry.field.wire == wire


def without(fields: Fields, omit: Sequence[Steps]) -> Fields:
    result = fields
    for steps in omit:
        kept = _dropped(result, steps)
        result = replace(result, stated=()) if kept is None else cast("Fields", kept)
    return result


def give(place: Place, fields: Fields, giving: Giving) -> Fields:
    result = without(fields, giving.omit)
    for name, value in giving.picks.items():
        under = giving.under.get(name, ())
        result = _given_in(cast("Object", place.node), result, under, (name, value))
    return result


def _given_in(
    obj: Object, fields: Fields, under: Steps, pick: tuple[str, Json]
) -> Fields:
    if not under:
        name, value = pick
        chosen = Chosen(fields.path.child(FieldStep(name)), name, value)
        return replace(fields, stated=(*fields.stated, chosen))
    named = cast("Field", obj.by_key(under[0]))
    at = next((e for e in fields.stated if _named_by(e, named.wire)), None)
    below = (
        cast("Fields", cast("Stated", at).value)
        if at is not None
        else Fields(fields.path.child(FieldStep(named.wire)), ())
    )
    inner = _given_in(node_objects(named.node)[0], below, under[1:], pick)
    new = Stated(named.wire, named, inner)
    if at is None:
        return replace(fields, stated=(*fields.stated, new))
    return replace(fields, stated=tuple(new if e is at else e for e in fields.stated))


def shown_with(obj: Object, shown: dict[str, Json], giving: Giving) -> dict[str, Json]:
    """The export of an object with each given choice under the object it sits in."""
    for name, value in giving.picks.items():
        shown = _shown_in(obj, shown, giving.under.get(name, ()), (name, value))
    return shown


def _shown_in(
    obj: Object, shown: dict[str, Json], under: Steps, pick: tuple[str, Json]
) -> dict[str, Json]:
    if not under:
        return {**shown, pick[0]: pick[1]}
    named = cast("Field", obj.by_key(under[0]))
    below = shown.get(named.attr)
    inner = node_objects(named.node)[0]
    below = _shown_in(inner, below if is_dict(below) else {}, under[1:], pick)
    return {**shown, named.attr: below}


def chosen_of(place: Place, scope: Scope | None, fields: Fields) -> tuple[Chosen, ...]:
    """The choices of an item: its own, and those inside the objects they sit under."""
    table = _table(place, scope)
    if table is None:
        return ()
    found = [e for e in fields.stated if isinstance(e, Chosen)]
    for under in dict.fromkeys(o.under for o in table.options if o.under):
        inner = _at(fields, under)
        if isinstance(inner, Pin):
            inner = inner.value
        if isinstance(inner, Fields):
            found.extend(e for e in inner.stated if isinstance(e, Chosen))
    return tuple(found)


def by_name(place: Place, scope: Scope | None, chosen: Chosen) -> bool:
    """Whether the choice states a target by name, which only a names table resolves."""
    table = _table(place, scope)
    option = None if table is None else table.spelled(chosen.name)
    return is_dict(chosen.value) or (option is not None and option.common is not None)


def _set_steps(option: Option, value: Json, family: str | None = None) -> list[Steps]:
    if option.common is not None:
        patches = (*(r.sets for r in (option.common, *option.values.values())),)
        marked = option.by_family
        families = list(marked.values()) if family is None else [marked.get(family, {})]
        patches = (*patches, *families)
        found = [steps for patch in patches for steps, _ in _leaves(patch)]
        found.extend(steps for steps, _ in option.common.whole)
        return list(dict.fromkeys(found))
    row = option.values.get(value_text(value))
    if row is None:
        return []
    found = [steps for steps, _ in _leaves(row.sets)]
    return [*found, row.target_at] if is_dict(value) else found


def _fills(option: Option, value: Json) -> Json:
    if option.common is not None:
        return option.common.fills
    row = option.values.get(value_text(value))
    return {} if row is None else row.fills


def overrun(
    place: Place, scope: Scope | None, earlier: Fields, later: Fields
) -> tuple[Chosen, Path] | None:
    """An earlier choice whose row the later fields set, and where they state it."""
    restated = {e.name for e in chosen_of(place, scope, later)}
    for entry in chosen_of(place, scope, earlier):
        if entry.name in restated:
            continue
        for steps in _sets(place, scope, entry):
            found = _at(later, steps)
            if isinstance(found, Refused):
                return entry, Path((*later.path.steps, *map(FieldStep, steps)))
            if found is not None:
                return entry, found.path
    return None


def _sets(place: Place, scope: Scope | None, chosen: Chosen) -> list[Steps]:
    table = _table(place, scope)
    option = None if table is None else table.spelled(chosen.name)
    return [] if option is None else _set_steps(option, chosen.value)


def cleared(
    place: Place, scope: Scope | None, earlier: Fields, later: Fields
) -> Fields:
    """The earlier fields less those the row of a later choice sets."""
    chosen = chosen_of(place, scope, later)
    return without(earlier, [s for e in chosen for s in _sets(place, scope, e)])


def contends(
    place: Place, scope: Scope | None, first: Fields, then: Fields
) -> tuple[Chosen, ...]:
    """The choices of either fields the other's fields state a field their row sets."""
    return tuple(
        entry
        for mine, theirs in ((first, then), (then, first))
        for entry in chosen_of(place, scope, mine)
        if any(_at(theirs, steps) is not None for steps in _sets(place, scope, entry))
    )


def deprecated_refused(
    place: Place, scope: Scope | None, stated: Fields, stored: Value
) -> None:
    table = _table(place, scope)
    if table is None:
        return
    obj = cast("Object", place.node)
    for entry in table.deprecated:
        given = _at(stated, entry.at)
        if isinstance(given, Pin):
            given = given.value
        if isinstance(given, Given) and _newly(obj, entry, given.value, stored):
            raise DocumentError(given.path, "deprecated", entry.data)


def _newly(obj: Object, entry: Deprecated, given: Value, stored: Value) -> bool:
    return _is(given, entry.value) and not _is(
        held_at(obj, stored, entry.at), entry.value
    )


def deprecated_set(
    place: Place, scope: Scope | None, at: Path, value: Value, stored: Value
) -> None:
    """Refuse a set at *at*, in the item at *place*, that gives a deprecated value."""
    table = _table(place, scope)
    if table is None:
        return
    obj = cast("Object", place.node)
    below = at.steps[len(place.path.steps) :]
    for entry in table.deprecated:
        steps = tuple(FieldStep(key) for key in entry.at)
        if steps[: len(below)] != below:
            continue
        given: Value = value
        for key in entry.at[len(below) :]:
            given = given.get(key, ABSENT) if is_dict(given) else ABSENT
        if _newly(obj, entry, given, stored):
            raise DocumentError(
                Path((*place.path.steps, *steps)), "deprecated", entry.data
            )


def hub_object(place: Place, scope: Scope | None) -> Object | None:
    """The object of the entries a hubs target lists, below the rule of *place*."""
    table = _table(place, scope)
    rows = (
        [] if table is None else [r for o in table.options for r in o.values.values()]
    )
    row = next((r for r in rows if r.targets), None)
    if row is None:
        return None
    node = place.node
    for step in row.target_at:
        named = cast("Object", node).by_key(step)
        below = [] if named is None else node_objects(named.node)
        if len(below) != 1:
            return None
        node = below[0]
    listed = cast("Object", node).by_key(HUBS_KEY)
    items = (
        []
        if listed is None or not isinstance(listed.node, List)
        else node_objects(listed.node.item)
    )
    return items[0] if len(items) == 1 else None
