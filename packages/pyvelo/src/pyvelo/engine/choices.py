import functools
import json
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from importlib.resources import files
from typing import Final, cast

from pyvelo.engine.json import Absent, Json, Value, copy_json, is_dict, same_json
from pyvelo.engine.parsed import Choice, Fields, Given, Pin, Stated, Statement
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


def _holds_leaf(found: Value, wanted: Json) -> bool:
    if is_dict(wanted) and not wanted:
        return isinstance(found, Absent) or (is_dict(found) and not found)
    return not isinstance(found, Absent) and same_json(found, wanted)


def _contains(obj: Object, stored: Value, patch: Json) -> bool:
    return is_dict(stored) and all(
        _holds_leaf(held_at(obj, stored, steps), wanted)
        for steps, wanted in _leaves(patch)
    )


def _holds(obj: Object, stored: Value, row: Row) -> bool:
    layouts = (row.sets, *(_merged(row.sets, over) for over in row.holds))
    return any(_contains(obj, stored, layout) for layout in layouts)


def held(place: Place, scope: Scope | None, stored: Value) -> Mapping[str, str]:
    table = _table(place, scope)
    if table is None or not isinstance(place.node, Object):
        return {}
    obj = place.node
    return {
        option.name: value
        for option in table.options
        for value, row in option.values.items()
        if _holds(obj, stored, row)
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
) -> dict[str, Json]:
    obj = cast("Object", place.node)
    result = body
    for steps, value in _leaves(expansion.sets):
        result = _put(obj, result, steps, value)
    for steps, value in _leaves(expansion.fills):
        current = held_at(obj, result, steps)
        if _at(stated, steps) is None and (
            current is None or isinstance(current, Absent)
        ):
            result = _put(obj, result, steps, value)
    return result


def reached(place: Place, expansion: Expansion) -> Sequence[Path]:
    return tuple(
        Path((*place.path.steps, *(FieldStep(step) for step in steps)))
        for part in (expansion.sets, expansion.fills)
        for steps, _ in _leaves(part)
    )
