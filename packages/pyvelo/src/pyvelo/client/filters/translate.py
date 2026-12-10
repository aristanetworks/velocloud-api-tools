"""Split a caller's filter and sort into what the VCO applies and what pyvelo applies.

| part | where it goes | in the report as |
| --- | --- | --- |
| server | the VCO's filter object, encoded by the spec's wire form | ``sent`` |
| params | request fields of the call, each a list of values | ``sent`` |
| client | a predicate tested on each returned item | ``local`` |

An ``Any_`` with a client child, or one the wire cannot carry, is tested here whole.
"""

import operator
from collections.abc import Callable, Iterable, Sequence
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
)
from pyvelo.core.base import IdentityLookup
from pyvelo.core.filters import (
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
_NULL_OPS: Final[frozenset[Op]] = frozenset({"is_null", "is_not_null"})
_DIRS: Final[dict[str, SortDir]] = {"asc": "ASC", "desc": "DESC"}


class FilterReport(NamedTuple):
    """The conditions and sort keys the VCO applied, and those pyvelo applied."""

    sent: tuple[Condition, ...]
    local: tuple[Condition, ...]
    sort_sent: tuple[SortKey, ...] = ()
    sort_local: tuple[SortKey, ...] = ()


class Split(NamedTuple):
    """A filter split into the wire filter, request fields and a client predicate."""

    server: object | None
    params: dict[str, list[object]]
    client: Predicate | None
    report: FilterReport


def _listed(items: Iterable[object]) -> str:
    return ", ".join(repr(item) for item in items)


def _is_number(value: object) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _is_date(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        _ = datetime.fromisoformat(value)
    except ValueError:
        return False
    return True


def _expected(field_: Field) -> tuple[str, Callable[[object], bool]]:
    type_ = field_.type
    if isinstance(type_, TextType):
        return "a string", lambda v: isinstance(v, str)
    if isinstance(type_, NumberType):
        return "a number", _is_number
    if isinstance(type_, BoolType):
        return "true or false", lambda v: isinstance(v, bool)
    if isinstance(type_, DateType):
        return "an ISO 8601 date or time", _is_date
    if isinstance(type_, EnumOf):
        values = [member.value for member in type_.enum]
        return f"one of {_listed(values)}", lambda v: v in values
    return (
        "an integer pyvelo ID",
        lambda v: isinstance(v, int) and not isinstance(v, bool),
    )


def _check(condition: Condition, spec: FilterSpec) -> None:
    field_ = spec.field(condition.field)
    field_.check_op(condition.op)
    if condition.op in _NULL_OPS:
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


def _native(spec: FilterSpec, id_type: IdOf) -> str:
    for field_ in spec.fields:
        where = field_.where
        if (
            isinstance(where, Server)
            and where.vco_name == id_type.vco_field
            and not isinstance(field_.type, IdOf)
        ):
            return field_.name
    return id_type.vco_field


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
            f"guess. Pass ids=, or filter on {_native(spec, id_type)!r} instead"
        )
    label = id_type.identity.__name__
    try:
        identity = ids.lookup_by(id_type.identity, id_type.by, value)
    except ResolutionError as error:
        raise FilterError(
            f"field {field_.name!r}: no loaded {label} has ID {value!r}, so it is not "
            f"sent: a guessed ID would match another row or none"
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
        self.sent: list[Condition] = []


def _partition(children: Sequence[Filter], spec: FilterSpec) -> _Parts:
    parts = _Parts()
    for child in children:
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
        if _all_server(child, spec) and spec.wire.carries(child):
            parts.server.append(child)
            parts.sent.extend(iter_conditions(child))
        else:
            parts.local.append(child)
    return parts


def _server_names(spec: FilterSpec) -> list[str]:
    return [f.name for f in spec.fields if not isinstance(f.where, Client)]


def split(
    filter: Filter | None,  # noqa: A002
    spec: FilterSpec,
    ids: IdentityLookup | None,
) -> Split:
    """Check *filter* against *spec* and split it into what the VCO and pyvelo apply.

    Fields the filter does not name take the spec's defaults. Integer IDs resolve
    through *ids*; one that does not resolve is refused, never sent. On a ranked read
    any condition left to pyvelo is refused, as it would run after the VCO's cut.
    """
    children = _with_defaults(filter, spec)
    for child in children:
        for condition in iter_conditions(child):
            _check(condition, spec)
    parts = _partition(children, spec)
    local = tuple(c for node in parts.local for c in iter_conditions(node))
    if spec.ranked and local:
        named = _listed(dict.fromkeys(c.field for c in local))
        raise FilterError(
            f"this read is ranked by the VCO, which keeps its top rows before pyvelo "
            f"sees them: a condition on {named} "
            f"would run after that cut and silently drop rows. Filter on fields the "
            f"VCO filters: {_listed(_server_names(spec))}"
        )
    params = {
        name: _values(condition, spec, ids) for name, condition in parts.params.items()
    }
    server = (
        spec.wire.encode(All(all=[_to_vco(node, spec, ids) for node in parts.server]))
        if parts.server
        else None
    )
    predicate = _compile(All(all=parts.local), spec) if parts.local else None
    return Split(server, params, predicate, FilterReport(tuple(parts.sent), local))


def _path(field_: Field) -> list[str]:
    where = field_.where
    return (where.accessor if isinstance(where, Client) else field_.name).split(".")


def _getter(field_: Field) -> Callable[[object], object]:
    path = _path(field_)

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
    return lambda actual, expected: (
        isinstance(actual, str) and test(actual, str(expected))
    )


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


def _matches(op: Op, actual: object, expected: object) -> bool:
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
    except (TypeError, ValueError):
        return False


def _test(condition: Condition, spec: FilterSpec) -> Predicate:
    get = _getter(spec.field(condition.field))
    op, expected = condition.op, condition.value

    def test(item: object) -> bool:
        actual = get(item)
        return actual is not MISSING and _matches(op, actual, expected)

    return test


def _compile(node: Filter, spec: FilterSpec) -> Predicate:
    match node:
        case Condition():
            return _test(node, spec)
        case All():
            every = [_compile(child, spec) for child in node.all]
            return lambda item: all(test(item) for test in every)
        case Any_():
            some = [_compile(child, spec) for child in node.any]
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
            f"Sortable fields: {_listed(sortable)}"
        )
    return field_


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
        where = field_.where
        if (
            len(sent) == spec.max_sort_keys
            or field_.sort != "server"
            or not isinstance(where, Server)
        ):
            break
        sent.append((field_.sort_name or where.vco_name, _DIRS[key.dir]))
    report = FilterReport(
        sent=(),
        local=(),
        sort_sent=tuple(key for key, _ in keys[: len(sent)]),
        sort_local=tuple(key for key, _ in keys[len(sent) :]),
    )
    client_key = _sort_key(keys) if report.sort_local else None
    return sent, client_key, report
