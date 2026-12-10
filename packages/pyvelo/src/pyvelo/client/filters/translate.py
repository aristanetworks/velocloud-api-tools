"""Split a caller's filter and sort into what the VCO applies and what pyvelo applies.

| part | where it goes | in the report as |
| --- | --- | --- |
| server | the VCO's filter object, encoded by the spec's wire form | ``sent`` |
| params | request fields of the call, each a list of values | ``sent`` |
| client | a predicate tested on each returned item | ``local`` |

A ``local_text_when`` spec sends ``contains`` and ``not_contains`` to the client part
when the filter or sort names one of its fields.

An ``Any_`` with a client child, or one the wire cannot carry, is tested here whole.
Text matches tested here (``contains``, ``starts_with``, ``ends_with`` and their
negations) ignore case, as the VCO's do; ``==``, ``!=``, ``in``, ``not_in`` are exact.
"""

import operator
from collections.abc import Callable, Sequence
from datetime import datetime
from enum import Enum
from typing import Any, Final, Literal, NamedTuple, final, override

from pydantic import MISSING

from pyvelo.client.filters.spec import (
    BoolType,
    Client,
    DateType,
    EnumOf,
    Field,
    FilterError,
    FilterSpec,
    IdOf,
    NumberType,
    Param,
    Server,
    TextType,
    listed,
)
from pyvelo.core.base import IdentityLookup
from pyvelo.core.filters import (
    NULL_OPS,
    All,
    Any_,
    Condition,
    Filter,
    Op,
    Sort,
    SortKey,
    iter_conditions,
)
from pyvelo.core.identity import ResolutionError

type Predicate = Callable[[object], bool]
type SortDir = Literal["ASC", "DESC"]
type SortKeyFn = Callable[[object], tuple[object, ...]]

_PARAM_OPS: Final[frozenset[Op]] = frozenset({"==", "in"})
_DIRS: Final[dict[str, SortDir]] = {"asc": "ASC", "desc": "DESC"}


class FilterReport(NamedTuple):
    """Top-level filter parts and sort keys applied by the VCO, and by pyvelo."""

    sent: tuple[Filter, ...]
    local: tuple[Filter, ...]
    sort_sent: tuple[SortKey, ...] = ()
    sort_local: tuple[SortKey, ...] = ()


class Split(NamedTuple):
    """A filter split into the wire filter, request fields and a client predicate."""

    server: object | None
    params: dict[str, list[object]]
    client: Predicate | None
    report: FilterReport


def _is_number(value: object) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _is_date(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return False
    return parsed.tzinfo is not None


def _expected(field_: Field) -> tuple[str, Callable[[object], bool]]:
    type_ = field_.type
    if isinstance(type_, TextType):
        return "a string", lambda v: isinstance(v, str)
    if isinstance(type_, NumberType):
        return "a number", _is_number
    if isinstance(type_, BoolType):
        return "true or false", lambda v: isinstance(v, bool)
    if isinstance(type_, DateType):
        return (
            "an ISO 8601 time with an offset, such as '2026-12-01T00:00:00Z'",
            _is_date,
        )
    if isinstance(type_, EnumOf):
        values = [member.value for member in type_.enum]
        return f"one of {listed(values)}", lambda v: v in values
    return (
        "an integer pyvelo ID",
        lambda v: isinstance(v, int) and not isinstance(v, bool),
    )


def _check(condition: Condition, spec: FilterSpec) -> None:
    field_ = spec.field(condition.field)
    field_.check_op(condition.op)
    if condition.op in NULL_OPS:
        return
    value = condition.value
    values = value if isinstance(value, list) else [value]
    expected, accepts = _expected(field_)
    for item in values:
        if not accepts(item):
            raise FilterError(
                f"field {field_.name!r} takes {expected}, got {item!r}: a value of "
                f"another type would match nothing or be misread"
            )


def _top(filter: Filter) -> list[Filter]:  # noqa: A002
    if isinstance(filter, All):
        return [part for child in filter.all for part in _top(child)]
    return [filter]


def _with_defaults(filter: Filter | None, spec: FilterSpec) -> list[Filter]:  # noqa: A002
    if filter is None:
        return list(spec.defaults)
    named = {condition.field for condition in iter_conditions(filter)}
    extra = [d for d in spec.defaults if d.field not in named]
    return [*_top(filter), *extra]


def _all_server(node: Filter, spec: FilterSpec) -> bool:
    return all(
        isinstance(spec.field(c.field).where, Server) for c in iter_conditions(node)
    )


def _resolve(
    value: object,
    field_: Field,
    id_type: IdOf,
    spec: FilterSpec,
    ids: IdentityLookup | None,
) -> str | int | float:
    if ids is None:
        raise FilterError(
            f"field {field_.name!r} takes integer pyvelo IDs, which need ids= to find "
            f"the value the VCO filters by: without them the ID would be sent as a "
            f"guess. Pass ids=, or filter on {spec.native(field_).name!r} instead"
        )
    label = id_type.identity.__name__
    try:
        identity = ids.lookup_by(id_type.identity, id_type.by, value)
    except ResolutionError as error:
        raise FilterError(
            f"field {field_.name!r}: no loaded {label} has ID {value!r}, so it is not "
            f"sent: a guessed ID would match another row or none. Use an ID of this "
            f"enterprise, or filter on {spec.native(field_).name!r}"
        ) from error
    resolved = id_type.vco(identity)
    if not isinstance(resolved, str | int | float) or isinstance(resolved, bool):
        raise FilterError(
            f"field {field_.name!r} resolves {label} {value!r} to {resolved!r}: the "
            f"VCO takes a string or number, so declare vco= to give one"
        )
    return resolved


def _values(
    condition: Condition, spec: FilterSpec, ids: IdentityLookup | None
) -> list[object]:
    value = condition.value
    values: list[object] = list(value) if isinstance(value, list) else [value]
    field_ = spec.field(condition.field)
    if isinstance(field_.type, IdOf):
        return [_resolve(v, field_, field_.type, spec, ids) for v in values]
    return values


def _to_vco(node: Filter, spec: FilterSpec, ids: IdentityLookup | None) -> Filter:
    match node:
        case Condition():
            field_ = spec.field(node.field)
            where = field_.where
            if isinstance(field_.type, IdOf):
                resolved = _values(node, spec, ids)
                value = resolved if isinstance(node.value, list) else resolved[0]
                return Condition(
                    field=field_.type.vco_field,
                    op=node.op,
                    value=value,  # pyright: ignore[reportArgumentType]
                )
            if not isinstance(where, Server):
                raise FilterError(f"field {field_.name!r} is not filtered by the VCO")
            return Condition(field=where.vco_name, op=node.op, value=node.value)
        case All():
            return All(all=[_to_vco(child, spec, ids) for child in node.all])
        case Any_():
            return Any_(any=[_to_vco(child, spec, ids) for child in node.any])


class _Parts:
    def __init__(self) -> None:
        self.server: list[Filter] = []
        self.params: dict[str, Condition] = {}
        self.local: list[Filter] = []
        self.sent: list[Filter] = []


def _carried(server: list[Filter], child: Filter, spec: FilterSpec) -> bool:
    return _all_server(child, spec) and spec.wire.carries(All(all=[*server, child]))


_TEXT_OPS: Final[frozenset[Op]] = frozenset({"contains", "not_contains"})


def _text_local(
    children: Sequence[Filter], sort: Sort | None, spec: FilterSpec
) -> bool:
    named = {c.field for child in children for c in iter_conditions(child)}
    named.update(key.field for key in sort or ())
    return not spec.local_text_when.isdisjoint(named)


def _has_text(node: Filter) -> bool:
    return any(c.op in _TEXT_OPS for c in iter_conditions(node))


def _partition(
    children: Sequence[Filter], spec: FilterSpec, *, text_local: bool = False
) -> _Parts:
    parts = _Parts()
    for child in children:
        if text_local and _has_text(child):
            parts.local.append(child)
            continue
        if isinstance(child, Condition):
            where = spec.field(child.field).where
            if (
                isinstance(where, Param)
                and child.op in _PARAM_OPS
                and where.request_field not in parts.params
            ):
                parts.params[where.request_field] = child
                parts.sent.append(child)
                continue
        if _carried(parts.server, child, spec):
            parts.server.append(child)
            parts.sent.append(child)
        else:
            parts.local.append(child)
    return parts


def _server_names(spec: FilterSpec) -> list[str]:
    return [f.name for f in spec.fields if not isinstance(f.where, Client)]


def split(
    filter: Filter | None,  # noqa: A002
    spec: FilterSpec,
    ids: IdentityLookup | None,
    *,
    sort: Sort | None = None,
) -> Split:
    """Check *filter* against *spec* and split it into what the VCO and pyvelo apply.

    Fields the filter does not name take the spec's defaults. Integer IDs resolve
    through *ids*; one that does not resolve is refused, never sent. On a ranked read
    any condition left to pyvelo is refused, as it would run after the VCO's cut.
    When *filter* or *sort* names a ``local_text_when`` field, text conditions go to
    pyvelo, an ``Any_`` holding one whole.
    """
    children = _with_defaults(filter, spec)
    for child in children:
        for condition in iter_conditions(child):
            _check(condition, spec)
    parts = _partition(children, spec, text_local=_text_local(children, sort, spec))
    if spec.ranked and parts.local:
        named = listed(
            dict.fromkeys(
                c.field for node in parts.local for c in iter_conditions(node)
            )
        )
        raise FilterError(
            f"this read is ranked by the VCO, which keeps its top rows before pyvelo "
            f"sees them: a condition on {named} "
            f"would run after that cut and silently drop rows. Filter on fields the "
            f"VCO filters: {listed(_server_names(spec))}"
        )
    params = {
        name: _values(condition, spec, ids) for name, condition in parts.params.items()
    }
    server = (
        spec.wire.encode(All(all=[_to_vco(node, spec, ids) for node in parts.server]))
        if parts.server
        else None
    )
    predicate = _compile(All(all=parts.local), spec, ids) if parts.local else None
    report = FilterReport(tuple(parts.sent), tuple(parts.local))
    return Split(server, params, predicate, report)


def _getter(field_: Field) -> Callable[[object], object]:
    path = field_.item_path.split(".")

    def get(item: object) -> object:
        for name in path:
            item = getattr(item, name, MISSING)
            if item is MISSING:
                return MISSING
        return item

    return get


def _like(actual: object, expected: object) -> object:
    if isinstance(expected, list):
        return [_like(actual, item) for item in expected]  # pyright: ignore[reportUnknownVariableType]
    if isinstance(actual, datetime) and isinstance(expected, str):
        return datetime.fromisoformat(expected)
    return expected


def _text(test: Callable[[str, str], bool]) -> Callable[[Any, Any], bool]:
    def run(actual: object, expected: object) -> bool:
        if not isinstance(actual, str):
            raise TypeError(actual)
        return test(actual.casefold(), str(expected).casefold())

    return run


_TESTS: Final[dict[Op, Callable[[Any, Any], bool]]] = {
    "==": operator.eq,
    "!=": operator.ne,
    ">": operator.gt,
    ">=": operator.ge,
    "<": operator.lt,
    "<=": operator.le,
    "in": lambda actual, expected: actual in expected,
    "not_in": lambda actual, expected: actual not in expected,
    "between": lambda actual, expected: expected[0] <= actual <= expected[1],
    "contains": _text(lambda actual, expected: expected in actual),
    "not_contains": _text(lambda actual, expected: expected not in actual),
    "starts_with": _text(str.startswith),
    "not_starts_with": _text(lambda actual, expected: not actual.startswith(expected)),
    "ends_with": _text(str.endswith),
    "not_ends_with": _text(lambda actual, expected: not actual.endswith(expected)),
}


def _matches(name: str, op: Op, actual: object, expected: object) -> bool:
    if op == "is_null":
        return actual is None
    if op == "is_not_null":
        return actual is not None
    if actual is None:
        return False
    if isinstance(actual, Enum) and not isinstance(actual, str):
        actual = actual.value
    try:
        return bool(_TESTS[op](actual, _like(actual, expected)))
    except TypeError as error:
        raise FilterError(
            f"field {name!r} cannot test {op!r} {expected!r} against the item value "
            f"{actual!r} ({type(actual).__name__}): the field's declared type does "
            f"not match the items, so the result would be wrong"
        ) from error


def _test(
    condition: Condition, spec: FilterSpec, ids: IdentityLookup | None
) -> Predicate:
    field_ = spec.field(condition.field)
    get = _getter(field_)
    op, expected = condition.op, condition.value
    as_id = isinstance(field_.type, IdOf) and op not in NULL_OPS
    if as_id:
        resolved = [str(value) for value in _values(condition, spec, ids)]
        expected = resolved if isinstance(condition.value, list) else resolved[0]

    def test(item: object) -> bool:
        actual = get(item)
        if as_id and actual is not MISSING and actual is not None:
            actual = str(actual)
        return actual is not MISSING and _matches(field_.name, op, actual, expected)

    return test


def _compile(node: Filter, spec: FilterSpec, ids: IdentityLookup | None) -> Predicate:
    match node:
        case Condition():
            return _test(node, spec, ids)
        case All():
            every = [_compile(child, spec, ids) for child in node.all]
            return lambda item: all(test(item) for test in every)
        case Any_():
            some = [_compile(child, spec, ids) for child in node.any]
            return lambda item: any(test(item) for test in some)


@final
class _Ordered:
    """One sort value; missing values come last in either direction."""

    __slots__ = ("descending", "value")

    def __init__(self, value: object, *, descending: bool) -> None:
        self.value = None if value is MISSING else value
        self.descending = descending

    @override
    def __eq__(self, other: object) -> bool:
        return isinstance(other, _Ordered) and bool(self.value == other.value)

    __hash__ = None  # pyright: ignore[reportAssignmentType]

    def __lt__(self, other: "_Ordered") -> bool:
        mine: Any = self.value
        theirs: Any = other.value
        if mine is None or theirs is None:
            return mine is not None and theirs is None
        if self.descending:
            return bool(theirs < mine)
        return bool(mine < theirs)


def _sort_key(keys: Sequence[tuple[SortKey, Field]]) -> SortKeyFn:
    getters = [(_getter(field_), key.dir == "desc") for key, field_ in keys]

    def key(item: object) -> tuple[object, ...]:
        return tuple(_Ordered(get(item), descending=desc) for get, desc in getters)

    return key


def _sortable(key: SortKey, spec: FilterSpec) -> Field:
    field_ = spec.field(key.field)
    if field_.sort is None:
        sortable = [f.name for f in spec.fields if f.sort is not None]
        raise FilterError(
            f"field {key.field!r} is not sortable: the read would ignore the order. "
            f"Sortable fields: {listed(sortable)}"
        )
    return field_


def _vco_sort_name(field_: Field) -> str | None:
    where = field_.where
    return field_.sort_name or (where.vco_name if isinstance(where, Server) else None)


def wire_sort(attributes: Sequence[str], spec: FilterSpec) -> Sort:
    """The sort keys of the VCO sort attributes *attributes*, by the spec's fields."""
    by_name = {
        name: field_.name
        for field_ in spec.fields
        if field_.sort == "server" and (name := _vco_sort_name(field_)) is not None
    }
    return [SortKey(field=by_name[a]) for a in attributes if a in by_name]


def sort_split(
    sort: Sort | None, spec: FilterSpec
) -> tuple[list[tuple[str, SortDir]], SortKeyFn | None, FilterReport]:
    """Split *sort* into the VCO's sort keys and a client key for the rest.

    The VCO takes the leading server-sortable keys, up to the spec's maximum. When any
    key is left, the client key orders by every key, so ties keep the whole order.
    """
    keys = [(key, _sortable(key, spec)) for key in sort or ()]
    sent: list[tuple[str, SortDir]] = []
    for key, field_ in keys:
        vco_name = _vco_sort_name(field_)
        if (
            len(sent) == spec.max_sort_keys
            or field_.sort != "server"
            or vco_name is None
        ):
            break
        sent.append((vco_name, _DIRS[key.dir]))
    report = FilterReport(
        sent=(),
        local=(),
        sort_sent=tuple(key for key, _ in keys[: len(sent)]),
        sort_local=tuple(key for key, _ in keys[len(sent) :]),
    )
    client_key = _sort_key(keys) if report.sort_local else None
    return sent, client_key, report
