import functools
import json
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from importlib.resources import files
from typing import Final, cast

from pyvelo.engine.json import Absent, Json, Value, copy_json, is_dict, same_json
from pyvelo.engine.parsed import (
    Choice,
    Chosen,
    Fields,
    Given,
    Null,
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


def unsupported(place: Place, scope: Scope | None, key: str, value: Json) -> str | None:
    """The unsupported form a mapping value of a choice names, if any."""
    table = _table(place, scope)
    option = None if table is None else table.spelled(key)
    if option is None or not is_dict(value):
        return None
    return next((form for form in option.unsupported if form in value), None)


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


def _contains(obj: Object, stored: Value, patch: Json) -> bool:
    return is_dict(stored) and all(
        _holds_leaf(held_at(obj, stored, steps), wanted)
        for steps, wanted in _leaves(patch)
    )


def _holds(obj: Object, stored: Value, row: Row, *, older: bool) -> bool:
    layouts = (
        (row.sets, *(_merged(row.sets, over) for over in row.holds))
        if older
        else (row.sets,)
    )
    return any(_contains(obj, stored, layout) for layout in layouts) and not any(
        _gone(held_at(obj, stored, steps)) for steps, _ in _leaves(row.fills)
    )


def held(
    place: Place, scope: Scope | None, stored: Value, *, older: bool = True
) -> Mapping[str, str]:
    table = _table(place, scope)
    if table is None or not isinstance(place.node, Object):
        return {}
    obj = place.node
    return {
        option.name: value
        for option in table.options
        for value, row in option.values.items()
        if _holds(obj, stored, row, older=older)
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
    dip = held_at(cast("Object", place.node), stored, table.refused_at)
    return isinstance(dip, str) and dip.startswith(table.refused_prefix)


def _requires(needs: Needs, picked: Mapping[str, str], now: Mapping[str, str]) -> bool:
    return picked.get(needs.choice, now.get(needs.choice)) in needs.values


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
        if option.needs is not None and not _requires(option.needs, texts, now):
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


def _on_nsd_body(table: Table, obj: Object, body: Json) -> bool:
    dip = held_at(obj, body, table.refused_at)
    return isinstance(dip, str) and dip.startswith(table.refused_prefix)


def _supported(option: Option, now: Mapping[str, str]) -> bool:
    return option.needs is None or now.get(option.needs.choice) in option.needs.values


def _is(value: Value, wanted: Json) -> bool:
    return not isinstance(value, Absent) and same_json(value, wanted)


def exported(place: Place, scope: Scope | None, stored: Value) -> Giving:
    table = _table(place, scope)
    if table is None or not is_dict(stored):
        return NOTHING
    obj = cast("Object", place.node)
    if _on_nsd_body(table, obj, stored):
        return NOTHING
    now = held(place, scope, stored)
    picks: dict[str, str | bool] = {}
    omit: list[Steps] = []
    for option in table.options:
        text = now.get(option.name)
        if text is None or not _supported(option, now):
            continue
        row = option.values[text]
        picks[option.name] = _stated_value(text)
        omit.extend(steps for steps, _ in _leaves(row.sets))
        omit.extend(
            steps
            for steps, fill in _leaves(row.fills)
            if _is(held_at(obj, stored, steps), fill)
        )
    return Giving(picks, tuple(omit))


def written(place: Place, scope: Scope | None, before: Value, after: Json) -> Giving:
    table = _table(place, scope)
    if table is None or not is_dict(after):
        return NOTHING
    obj = cast("Object", place.node)
    if _on_nsd_body(table, obj, after):
        return NOTHING
    now = held(place, scope, after, older=False)
    was = held(place, scope, before)
    picks: dict[str, str | bool] = {}
    omit: list[Steps] = []
    for option in table.options:
        text = now.get(option.name)
        if text is None or was.get(option.name) == text or not _supported(option, now):
            continue
        row = option.values[text]
        picks[option.name] = _stated_value(text)
        omit.extend(steps for steps, _ in _leaves(row.sets))
        omit.extend(
            steps
            for steps, fill in _leaves(row.fills)
            if _gone(held_at(obj, before, steps))
            and _is(held_at(obj, after, steps), fill)
        )
    return Giving(picks, tuple(omit))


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


def collides(
    place: Place, scope: Scope | None, chosen: Chosen, fields: Fields
) -> Steps | None:
    row = _row_of(place, scope, chosen)
    if row is None:
        return None
    return next(
        (steps for steps, _ in _leaves(row.sets) if _at(fields, steps) is not None),
        None,
    )


def unfilled(
    place: Place, scope: Scope | None, chosen: Chosen, stated: Sequence[Fields]
) -> bool:
    """Whether a path the choice's row fills is stated in none of the fields."""
    row = _row_of(place, scope, chosen)
    return row is not None and any(
        all(_at(fields, steps) is None for fields in stated)
        for steps, _ in _leaves(row.fills)
    )


def spelled_out(
    place: Place, scope: Scope | None, chosen: Chosen, body: dict[str, Json]
) -> dict[str, Json]:
    """The body with the choice and the choices needing it as their set fields."""
    table = _table(place, scope)
    if table is None:
        return body
    obj = cast("Object", place.node)
    result = dict(body)
    for key, value in body.items():
        option = table.spelled(key)
        if option is None or not isinstance(value, str | bool):
            continue
        needs = option.needs is not None and option.needs.choice == chosen.name
        row = option.values.get(value_text(value))
        if row is None or not (option.name == chosen.name or needs):
            continue
        del result[key]
        for steps, set_value in _leaves(row.sets):
            result = _put(obj, result, steps, set_value)
    return result


def contends(place: Place, scope: Scope | None, chosen: Chosen, fields: Fields) -> bool:
    """Whether fields beside a choice read differently in the two orders."""
    row = _row_of(place, scope, chosen)
    return collides(place, scope, chosen, fields) is not None or (
        row is not None
        and any(_states_null(fields, steps) for steps, _ in _leaves(row.fills))
    )


def cleared(
    place: Place, scope: Scope | None, chosen: Chosen, fields: Fields
) -> Fields:
    row = _row_of(place, scope, chosen)
    if row is None:
        return fields
    nulls = [steps for steps, _ in _leaves(row.fills) if _states_null(fields, steps)]
    return without(fields, [*(steps for steps, _ in _leaves(row.sets)), *nulls])


def _states_null(fields: Fields, steps: Steps) -> bool:
    found = _at(fields, steps)
    while isinstance(found, Pin):
        found = found.value
    return isinstance(found, Null)
