import functools
import json
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from importlib.resources import files
from typing import Final, cast

from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    copy_json,
    is_dict,
    same_json,
)
from pyvelo.engine.normalize import default_of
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
from pyvelo.engine.places import Place, Scope
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import Object, node_objects
from pyvelo.engine.templates import PACKAGE, Declared, declaration, held_at

TABLE: Final[tuple[Declared, ...]] = (
    Declared("QOS", "both", "segments[*].rules", "qos/templates/choices.json"),
)

type Steps = tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Row:
    sets: Json
    fills: Json
    holds: tuple[Json, ...]


@dataclass(frozen=True, slots=True)
class Needs:
    choice: str
    at: "Steps"
    values: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Option:
    name: str
    alias: str
    values: Mapping[str, Row]
    needs: Needs | None
    unsupported: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Table:
    options: tuple[Option, ...]
    refused_at: Steps
    refused_prefix: str

    def spelled(self, key: str) -> Option | None:
        return next((o for o in self.options if key in {o.name, o.alias}), None)


@dataclass(frozen=True, slots=True)
class Expansion:
    sets: Json
    fills: Json


def _steps(text: str) -> Steps:
    return tuple(text.split("."))


@functools.cache
def loaded(file: str) -> Table:
    text = files(PACKAGE).joinpath(file).read_text(encoding="utf-8")
    data = cast("dict[str, Json]", json.loads(text))
    refused = cast("dict[str, str]", data["refused_at"])
    options: list[Option] = []
    for entry in cast("list[dict[str, Json]]", data["choices"]):
        name = cast("str", entry["name"])
        needs = cast("dict[str, Json] | None", entry.get("needs"))
        rows = cast("dict[str, dict[str, Json]]", entry["values"])
        options.append(
            Option(
                name,
                cast("str", entry.get("alias", name)),
                {
                    value: Row(
                        row["sets"],
                        row.get("fills", {}),
                        tuple(cast("list[Json]", row.get("holds", []))),
                    )
                    for value, row in rows.items()
                },
                None
                if needs is None
                else Needs(
                    cast("str", needs["choice"]),
                    _steps(cast("str", needs["at"])),
                    tuple(cast("list[str]", needs["values"])),
                ),
                tuple(cast("list[str]", entry.get("unsupported", []))),
            )
        )
    return Table(tuple(options), _steps(refused["at"]), refused["starts"])


def _table(place: Place, scope: Scope | None) -> Table | None:
    found = declaration(TABLE, place, scope)
    if found is None or not isinstance(place.node, Object):
        return None
    return loaded(found.file)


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
    table = _table(place, scope)
    option = None if table is None else table.spelled(key)
    return None if option is None else option.name


def recognized(
    place: Place, scope: Scope | None, key: str, value: Json
) -> tuple[str, Chosen | Refused] | None:
    """The canonical name of the choice a key states there, and its statement."""
    table = _table(place, scope)
    option = None if table is None else table.spelled(key)
    if option is None:
        return None
    form = next((f for f in option.unsupported if is_dict(value) and f in value), None)
    if form is not None:
        shown = (("choice", option.name), ("value", form))
        return option.name, Refused("choice_unsupported", value, key, shown)
    if not isinstance(value, str | bool):
        return option.name, Refused("invalid", value, key)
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
    return replace(
        fields,
        stated=tuple(
            Chosen(hit[1].path, hit[0], hit[1].value)
            if hit is not None
            and isinstance(hit[1], Chosen)
            and names.count(hit[0]) == 1
            else entry
            for entry, hit in zip(fields.stated, found, strict=True)
        ),
    )


def value_text(value: str | bool) -> str:  # noqa: FBT001 (a stated value, not a flag)
    return str(value).lower() if isinstance(value, bool) else value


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


def _holds_leaf(found: Value, wanted: Json) -> bool:
    if is_dict(wanted) and not wanted:
        return isinstance(found, Absent) or (is_dict(found) and not found)
    if wanted is None:
        return _gone(found)
    return not isinstance(found, Absent) and same_json(found, wanted)


type Lookup = Callable[[Object, Value, Steps], Value]


def _with_defaults(scope: Scope | None) -> Lookup:
    def found(obj: Object, body: Value, steps: Steps) -> Value:
        value, node = body, obj
        for depth, step in enumerate(steps):
            named = node.by_key(step)
            if named is None or not is_dict(value):
                return held_at(node, value, steps[depth:])
            value = named.held_value(value)
            if isinstance(value, Absent):
                value = default_of(named, scope or Scope())
            if isinstance(value, Absent) and depth < len(steps) - 1:
                value = {}
            objects = node_objects(named.node)
            if len(objects) == 1:
                node = objects[0]
        return value

    return found


def _contains(obj: Object, stored: Value, patch: Json, at: Lookup) -> bool:
    return is_dict(stored) and all(
        _holds_leaf((held_at if is_dict(wanted) else at)(obj, stored, steps), wanted)
        for steps, wanted in _leaves(patch)
    )


def _holds(obj: Object, stored: Value, row: Row, at: Lookup, *, older: bool) -> bool:
    if _contains(obj, stored, row.sets, at) and not any(
        _gone(at(obj, stored, steps)) for steps, _ in _leaves(row.fills)
    ):
        return True
    return older and any(
        _contains(obj, stored, _merged(row.sets, over), at) for over in row.holds
    )


def held(
    place: Place,
    scope: Scope | None,
    stored: Value,
    *,
    older: bool = True,
    defaults: bool = False,
) -> Mapping[str, str]:
    table = _table(place, scope)
    if table is None or not isinstance(place.node, Object):
        return {}
    obj = place.node
    at = _with_defaults(scope) if defaults else held_at
    return {
        option.name: value
        for option in table.options
        for value, row in option.values.items()
        if _holds(obj, stored, row, at, older=older)
    }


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


def _refuse(place: Place, written: str, option: Option, value: str) -> DocumentError:
    return DocumentError(
        place.path.child(FieldStep(written)),
        "choice_unsupported",
        {"choice": option.name, "value": value},
    )


def _on_nsd(table: Table, place: Place, stated: Fields, stored: Value) -> bool:
    found = _at(stated, table.refused_at)
    if isinstance(found, Given) and isinstance(found.value, str):
        return found.value.startswith(table.refused_prefix)
    return _on_nsd_body(table, cast("Object", place.node), stored)


def _planned(
    table: Table, needs: Needs, picked: Mapping[str, str], stated: Fields
) -> Value:
    """The value a picked row or the document gives the required field, if any."""
    option = table.spelled(needs.choice)
    text = picked.get(needs.choice)
    row = None if option is None or text is None else option.values.get(text)
    sets = () if row is None else _leaves(row.sets)
    found: Value = next((v for steps, v in sets if steps == needs.at), ABSENT)
    given = _at(stated, needs.at)
    if not isinstance(found, Absent) or given is None:
        return found
    if isinstance(given, Pin):
        given = given.value
    return given.value if isinstance(given, Given) else None


def _requires(needs: Needs, planned: Value, obj: Object, body: Value) -> bool:
    found = held_at(obj, body, needs.at) if isinstance(planned, Absent) else planned
    return isinstance(found, str) and found in needs.values


def expand(
    place: Place,
    scope: Scope | None,
    chosen: Mapping[str, str | bool],
    stated: Fields,
    stored: Value,
) -> Expansion:
    table = _table(place, scope)
    if table is None:
        raise TypeError("choices are stated where none are declared")
    picked: dict[str, tuple[str, str]] = {}
    for written, raw in chosen.items():
        option = cast("Option", table.spelled(written))
        picked[option.name] = (written, value_text(raw))
    now = held(place, scope, stored)
    obj = cast("Object", place.node)
    texts = {name: text for name, (_, text) in picked.items()}
    nsd = _on_nsd(table, place, stated, stored)
    sets: Json = {}
    fills: Json = {}
    for option in table.options:
        if option.name not in picked:
            continue
        written, text = picked[option.name]
        row = option.values.get(text)
        if row is None or nsd:
            raise _refuse(place, written, option, text)
        needs = option.needs
        if needs is not None and not _requires(
            needs, _planned(table, needs, texts, stated), obj, stored
        ):
            raise _refuse(place, written, option, text)
        for steps, _ in _leaves(row.sets):
            if _at(stated, steps) is not None:
                raise DocumentError(
                    place.path.child(FieldStep(written)),
                    "choice_and_field",
                    {"choice": option.name, "field": ".".join(steps)},
                )
        if now.get(option.name) == text:
            continue
        sets = _merged(sets, row.sets)
        fills = _merged(fills, row.fills)
    return Expansion(sets, fills)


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
    for steps, value in _leaves(expansion.fills):
        if _at(stated, steps) is None and _gone(held_at(obj, result, steps)):
            result = _put(obj, result, steps, value)
            reached.append(_path(place, steps))
    return result, tuple(reached)


def _path(place: Place, steps: Steps) -> Path:
    return Path((*place.path.steps, *(FieldStep(step) for step in steps)))


@dataclass(frozen=True, slots=True)
class Giving:
    picks: Mapping[str, str | bool]
    omit: tuple[Steps, ...]


NOTHING: Final = Giving({}, ())


def _stated_value(text: str) -> str | bool:
    return text == "true" if text in {"true", "false"} else text


def _on_nsd_body(table: Table, obj: Object, body: Value) -> bool:
    dip = held_at(obj, body, table.refused_at)
    return isinstance(dip, str) and dip.startswith(table.refused_prefix)


def _is(value: Value, wanted: Json) -> bool:
    return not isinstance(value, Absent) and same_json(value, wanted)


def _giving(
    place: Place,
    scope: Scope | None,
    body: Value,
    held_now: tuple[Mapping[str, str], Mapping[str, str]],
    left_out: Callable[[Steps, Json], bool],
) -> Giving:
    table = _table(place, scope)
    if table is None or not is_dict(body):
        return NOTHING
    obj = cast("Object", place.node)
    if _on_nsd_body(table, obj, body):
        return NOTHING
    was, now = held_now
    picks: dict[str, str | bool] = {}
    omit: list[Steps] = []
    for option in table.options:
        text = now.get(option.name)
        if text is None or was.get(option.name) == text:
            continue
        if option.needs is not None and not _requires(option.needs, ABSENT, obj, body):
            continue
        picks[option.name] = _stated_value(text)
        row = option.values[text]
        omit.extend(steps for steps, _ in _leaves(row.sets))
        omit.extend(
            steps for steps, fill in _leaves(row.fills) if left_out(steps, fill)
        )
    return Giving(picks, tuple(omit))


def exported(place: Place, scope: Scope | None, stored: Value) -> Giving:
    obj = cast("Object", place.node)
    return _giving(
        place,
        scope,
        stored,
        ({}, held(place, scope, stored, defaults=True)),
        lambda steps, fill: _is(held_at(obj, stored, steps), fill),
    )


def written(place: Place, scope: Scope | None, before: Value, after: Json) -> Giving:
    obj = cast("Object", place.node)
    return _giving(
        place,
        scope,
        after,
        (held(place, scope, before), held(place, scope, after, older=False)),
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


def _exact_at(statement: Statement, steps: Steps) -> Statement:
    match statement:
        case Pin(value=inner):
            return replace(statement, value=_exact_at(inner, steps))
        case Choice(readings=readings):
            return replace(
                statement,
                readings=tuple((node, _exact_at(r, steps)) for node, r in readings),
            )
        case Fields() if not steps:
            return replace(statement, exact=True)
        case Fields(stated=entries):
            return replace(
                statement,
                stated=tuple(
                    replace(entry, value=_exact_at(entry.value, steps[1:]))
                    if isinstance(entry, Stated) and entry.field.wire == steps[0]
                    else entry
                    for entry in entries
                ),
            )
        case _:
            return statement


def exact_at(fields: Fields, emptied: Sequence[Steps]) -> Fields:
    """The fields with the object at each of those paths stated exactly."""
    result: Statement = fields
    for steps in emptied:
        result = _exact_at(result, steps)
    return cast("Fields", result)


def _named_by(entry: Stated | Chosen | Refused, wire: str) -> bool:
    return isinstance(entry, Stated) and entry.field.wire == wire


def without(fields: Fields, omit: Sequence[Steps]) -> Fields:
    result = fields
    for steps in omit:
        kept = _dropped(result, steps)
        result = replace(result, stated=()) if kept is None else cast("Fields", kept)
    return result


def give(fields: Fields, giving: Giving) -> Fields:
    kept = without(fields, giving.omit)
    picked = tuple(
        Chosen(fields.path.child(FieldStep(name)), name, value)
        for name, value in giving.picks.items()
    )
    return replace(kept, stated=(*kept.stated, *picked))


def _row_of(place: Place, scope: Scope | None, chosen: Chosen) -> Row | None:
    table = _table(place, scope)
    option = None if table is None else table.spelled(chosen.name)
    return None if option is None else option.values.get(value_text(chosen.value))


def overrun(
    place: Place, scope: Scope | None, earlier: Fields, later: Fields
) -> tuple[Chosen, Steps] | None:
    """An earlier choice whose row the later fields set a field of, not restating it."""
    restated = {e.name for e in later.stated if isinstance(e, Chosen)}
    for entry in earlier.stated:
        if not isinstance(entry, Chosen) or entry.name in restated:
            continue
        row = _row_of(place, scope, entry)
        for steps, _ in () if row is None else _leaves(row.sets):
            if _at(later, steps) is not None:
                return entry, steps
    return None


def unfilled(
    place: Place, scope: Scope | None, chosen: Chosen, stated: Sequence[Fields]
) -> bool:
    """Whether a path the choice's row fills is stated in none of the fields."""
    row = _row_of(place, scope, chosen)
    return row is not None and any(
        all(_at(fields, steps) is None for fields in stated)
        for steps, _ in _leaves(row.fills)
    )


type Written = tuple[dict[str, Json], tuple[Steps, ...]]


def written_out(
    place: Place,
    scope: Scope | None,
    chosen: Chosen,
    bodies: tuple[dict[str, Json], dict[str, Json]],
) -> tuple[Written, Written]:
    """The two bodies with the choice written out, and the objects its rows empty."""
    obj = cast("Object", place.node)
    table = cast("Table", _table(place, scope))

    def out(body: dict[str, Json], *, own: bool) -> Written:
        result = dict(body)
        emptied: list[Steps] = []
        for key, value in body.items():
            found = recognized(place, scope, key, value)
            if found is None or not isinstance(found[1], Chosen):
                continue
            option = cast("Option", table.spelled(key))
            needs = option.needs is not None and option.needs.choice == chosen.name
            row = _row_of(place, scope, found[1])
            if row is None or not (needs or (own and found[0] == chosen.name)):
                continue
            del result[key]
            for steps, set_value in _leaves(row.sets):
                result = _put(obj, result, steps, set_value)
                if is_dict(set_value):
                    emptied.append(steps)
        return result, tuple(emptied)

    earlier, later = bodies
    return out(earlier, own=True), out(later, own=False)


def _sets(place: Place, scope: Scope | None, chosen: Chosen) -> list[Steps]:
    row = _row_of(place, scope, chosen)
    return [] if row is None else [steps for steps, _ in _leaves(row.sets)]


def cleared(
    place: Place, scope: Scope | None, earlier: Fields, later: Fields
) -> Fields:
    """The earlier fields less those the row of a later choice sets."""
    chosen = (e for e in later.stated if isinstance(e, Chosen))
    return without(earlier, [s for e in chosen for s in _sets(place, scope, e)])


def contends(
    place: Place, scope: Scope | None, first: Fields, then: Fields
) -> tuple[Chosen, ...]:
    """The choices of either fields the other's fields state a field their row sets."""
    return tuple(
        entry
        for mine, theirs in ((first, then), (then, first))
        for entry in mine.stated
        if isinstance(entry, Chosen)
        and any(_at(theirs, steps) is not None for steps in _sets(place, scope, entry))
    )
