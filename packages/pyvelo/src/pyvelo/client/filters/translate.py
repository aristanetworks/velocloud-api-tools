"""Split a caller's filter and sort into what the VCO applies and what pyvelo applies.

| part | where it goes | in the report as |
| --- | --- | --- |
| server | the VCO's filter object, encoded by the spec's wire form | ``sent`` |
| params | request fields of the call, each a list of values | ``sent`` |
| client | a predicate tested on each returned item | ``local`` |

A ``local_text_when`` spec sends ``contains`` and ``not_contains`` to the client part
when the filter or sort names one of its fields.

An ``Any_`` with a client child, or one the wire cannot carry, is tested here whole;
one the wire merges into a single condition is judged by that condition. An ``Any_``
testing one field alone is a top-level test of it, for ``widen``.
Text matches tested here (``contains``, ``starts_with``, ``ends_with`` and their
negations) ignore case, as the VCO's do; ``==``, ``!=``, ``in``, ``not_in`` are exact
unless the spec sets ``text_equality_ignores_case``, which also makes text sort keys
ignore case. Under ``negation_keeps_null`` the negations keep items whose value is null.
A field's ``negation_keeps_null`` overrides the spec's; a ``missing_is_null`` field's
missing value is tested as null.

| declaration | effect on the split |
| --- | --- |
| ``server_values`` | another value, or a null test, makes a client part |
| ``server_ops`` | another operator makes a client part |
| ``widen`` | ``every`` joins parts lacking a top-level ``field`` test; in ``widened`` |
| ``vco_only`` | a condition or sort key on it left to pyvelo is refused |
| ``default_sort`` | taken for a ``None`` or empty sort; in ``sort_sent`` |
| ``quick_search`` | escaped per ``literal``, sent, reported; refused on a request |
| ``text_retested`` | a sent text condition is also a client part, in both lists |
"""

import operator
from collections.abc import Callable, Iterable, Sequence
from datetime import datetime
from enum import Enum
from typing import (
    TYPE_CHECKING,
    Any,
    Final,
    NamedTuple,
    cast,
    final,
    get_args,
    override,
)
from uuid import UUID

from pydantic import MISSING

from pyvelo.client.filters.report import FilterReport, QuickSearchReport, report_or_none
from pyvelo.client.filters.spec import (
    BoolType,
    Client,
    DateType,
    EnumOf,
    Field,
    FilterError,
    FilterSpec,
    IdOf,
    Param,
    Server,
    SortDir,
    TextType,
    accepted_values,
    listed,
    walk_item_path,
)
from pyvelo.core.base import IdentityLookup, VcoModel, aware_time, wire_name
from pyvelo.core.filters import (
    EQUALITY_OPS,
    LIST_OPS,
    NEGATIONS,
    NULL_OPS,
    PATTERN_OPS,
    All,
    Any_,
    Condition,
    Filter,
    Op,
    Scalar,
    Sort,
    SortKey,
    iter_conditions,
    scalars,
)
from pyvelo.core.identity import ResolutionError

if TYPE_CHECKING:
    from pyvelo.client.paged import Paged

type Predicate = Callable[[object], bool]
type SortKeyFn = Callable[[object], tuple[object, ...]]
type _Value = Scalar | datetime
type _Expected = _Value | Sequence[_Value] | frozenset[_Value] | None

_PARAM_OPS: Final[frozenset[Op]] = frozenset({"==", "in"})
_DIRS: Final[dict[str, SortDir]] = {"asc": "ASC", "desc": "DESC"}


def _enum_in(annotation: object) -> type[Enum] | None:
    if isinstance(annotation, type) and issubclass(annotation, Enum):
        return annotation
    return next(
        (found for arg in get_args(annotation) if (found := _enum_in(arg))), None
    )


def _metric_named(request: VcoModel, metric: str) -> Enum | None:
    enum = _enum_in(type(request).model_fields["metrics"].annotation)
    if enum is None:
        raise TypeError(
            f"{type(request).__name__}.metrics names no enum of metrics, so pyvelo "
            f"cannot tell whether the VCO would take rank {metric!r} in it"
        )
    return next((member for member in enum if member.value == metric), None)


def _ranked_as(request: VcoModel, rank: str) -> object:
    field = type(request).model_fields.get("sort")
    enum = None if field is None else _enum_in(field.annotation)
    return rank if enum is None else enum(rank)


class Split[W](NamedTuple):
    """What the VCO filters and sorts on a paged read, and what pyvelo does after."""

    server: W | None
    params: dict[str, list[Scalar]]
    client: Predicate | None
    sort_by: list[VcoModel]
    sort_key: SortKeyFn | None
    report: FilterReport
    rank: str | None = None
    quick_search: str | None = None
    searchable: bool = False

    def request[R: VcoModel](self, request: R) -> R:
        """*request* carrying the VCO's filter, request fields and sort keys."""
        update: dict[str, object] = {
            **self.params,
            **(
                {} if self.quick_search is None else {"quick_search": self.quick_search}
            ),
        }
        if self.server is not None:
            update["filters"] = self.server
        if self.sort_by:
            update["sort_by"] = self.sort_by
        if self.rank is not None:
            update["sort"] = _ranked_as(request, self.rank)
            metrics: object = getattr(request, "metrics", MISSING)
            # The VCO returns no rows when it ranks by a metric it was not asked for.
            if (
                isinstance(metrics, list)
                and self.rank not in metrics
                and (member := _metric_named(request, self.rank)) is not None
            ):
                update["metrics"] = [*cast("list[object]", metrics), member]
        fields = type(request).model_fields
        for name in update:
            if name not in fields:
                raise FilterError(
                    f"the filter or sort fills request field {name!r}, which "
                    f"{type(request).__name__} does not have: it would be reported "
                    f"as sent but silently dropped. Request fields: "
                    f"{', '.join(map(repr, fields))}"
                )
        self._refuse_set_quick_search(request)
        for name in self.params:
            if getattr(request, name) is not MISSING:
                raise FilterError(
                    f"the request already sets {name!r}, and the filter's {name!r} "
                    f"condition would silently replace it: set it in one place, "
                    f"the filter"
                )
        if self.params:
            checked = type(request).model_validate({**dict(request), **self.params})
            update.update({name: getattr(checked, name) for name in self.params})
        return request.model_copy(update=update) if update else request

    def _refuse_set_quick_search(self, request: VcoModel) -> None:
        if getattr(request, "quick_search", MISSING) is not MISSING:
            how = (
                "pass the quick_search= keyword instead"
                if self.searchable
                else "this read has no quick search"
            )
            raise FilterError(
                f"the request sets 'quick_search', which the read owns so it can "
                f"escape and report it: {how}"
            )

    def apply[T](self, paged: "Paged[T]") -> "Paged[T]":
        """*paged* filtered and sorted by pyvelo's part, recording the report if any."""
        if self.client is not None:
            paged = paged.filter(self.client)
        if self.sort_key is not None:
            paged = paged.sorted(self.sort_key)
        report = report_or_none(self.report)
        if report is not None:
            paged = paged.reported(report)
        return paged


def _check(condition: Condition, spec: FilterSpec[Any]) -> None:
    field_ = spec.field(condition.field)
    field_.check_op(condition.op)
    if condition.op in NULL_OPS:
        return
    value = condition.value
    values = value if isinstance(value, list) else [value]
    expected, accepts = accepted_values(field_.type)
    enum = (
        field_.type if isinstance(field_.type, EnumOf) and field_.type.by_name else None
    )
    for item in values:
        if not accepts(item):
            hint = ""
            if enum is not None and enum.by_name and not isinstance(item, str):
                member = next(iter(enum.enum))
                hint = (
                    f"; an enum member can arrive as its number, so pass its name, "
                    f"such as {enum.enum.__name__}.{member.name}.name"
                )
            raise FilterError(
                f"field {field_.name!r} takes {expected}, got {item!r}: a value of "
                f"another type would match nothing or be misread{hint}"
            )


def _top(filter: Filter) -> list[Filter]:  # noqa: A002
    if isinstance(filter, All):
        return [part for child in filter.all for part in _top(child)]
    return [filter]


def _with_defaults(filter: Filter | None, spec: FilterSpec[Any]) -> list[Filter]:  # noqa: A002
    if filter is None:
        return list(spec.defaults)
    named = {condition.field for condition in iter_conditions(filter)}
    extra = [d for d in spec.defaults if d.field not in named]
    return [*_top(filter), *extra]


def _vco_conditions(node: Filter, spec: FilterSpec[Any]) -> list[Condition]:
    try:
        return spec.wire.conditions(node)
    except FilterError:
        return list(iter_conditions(node))


def _all_server(node: Filter, spec: FilterSpec[Any]) -> bool:
    return all(spec.field(c.field).vco_filters(c) for c in _vco_conditions(node, spec))


def _resolve(
    value: object,
    field_: Field,
    id_type: IdOf[Any],
    spec: FilterSpec[Any],
    ids: IdentityLookup | None,
) -> str:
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
    return id_type.vco(identity)


def _values(
    condition: Condition, spec: FilterSpec[Any], ids: IdentityLookup | None
) -> list[Scalar]:
    values = scalars(condition)
    field_ = spec.field(condition.field)
    if isinstance(field_.type, IdOf):
        return [_resolve(v, field_, field_.type, spec, ids) for v in values]
    return values


def _to_vco(node: Filter, spec: FilterSpec[Any], ids: IdentityLookup | None) -> Filter:
    match node:
        case Condition():
            field_ = spec.field(node.field)
            if isinstance(field_.type, IdOf):
                resolved = _values(node, spec, ids)
                value = resolved if isinstance(node.value, list) else resolved[0]
                return Condition(
                    field=field_.type.vco_field,
                    op=node.op,
                    value=value,
                )
            if field_.vco_name is None:
                raise FilterError(f"field {field_.name!r} is not filtered by the VCO")
            return Condition(field=field_.vco_name, op=node.op, value=node.value)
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


def _renamed(node: Filter, spec: FilterSpec[Any]) -> Filter:
    match node:
        case Condition():
            field_ = spec.field(node.field)
            id_type = field_.type
            name = id_type.vco_field if isinstance(id_type, IdOf) else field_.vco_name
            return node if name is None else node.model_copy(update={"field": name})
        case All():
            return All(all=[_renamed(child, spec) for child in node.all])
        case Any_():
            return Any_(any=[_renamed(child, spec) for child in node.any])


def _carried(server: list[Filter], child: Filter, spec: FilterSpec[Any]) -> bool:
    """Whether the wire holds *child* beside *server*, judged by the VCO's names."""
    return _all_server(child, spec) and spec.wire.carries(
        _renamed(All(all=[*server, child]), spec)
    )


_TEXT_OPS: Final[frozenset[Op]] = frozenset({"contains", "not_contains"})


def _text_local(
    children: Sequence[Filter], sort: Sort | None, spec: FilterSpec[Any]
) -> bool:
    named = {c.field for child in children for c in iter_conditions(child)}
    named.update(key.field for key in sort or ())
    return not spec.local_text_when.isdisjoint(named)


def _has_text(node: Filter) -> bool:
    return any(c.op in _TEXT_OPS for c in iter_conditions(node))


def _partition(
    children: Sequence[Filter], spec: FilterSpec[Any], *, text_local: bool = False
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


def _sample(field_: Field) -> Scalar:
    if field_.server_values:
        return min(field_.server_values)
    match field_.type:
        case EnumOf() as enum_of:
            return enum_of.values[0]
        case TextType():
            return "x"
        case DateType():
            return "2026-01-01T00:00:00Z"
        case BoolType():
            return True
        case _:
            return 1


def in_reaches_vco(spec: FilterSpec[Any], name: str) -> bool:
    """Whether an ``in`` on *name*, beside the spec's defaults, is sent to the VCO."""
    condition = Condition(field=name, op="in", value=[_sample(spec.field(name))])
    return condition in _partition(_with_defaults(condition, spec), spec).sent


def _server_names(spec: FilterSpec[Any]) -> list[str]:
    return [f.name for f in spec.fields if not isinstance(f.where, Client)]


def _wire_reason(
    node: Filter, spec: FilterSpec[Any], beside: Sequence[Filter] = ()
) -> str | None:
    for condition in _vco_conditions(node, spec):
        field_ = spec.field(condition.field)
        if isinstance(field_.where, Server):
            reason = field_.vco_refusal(condition)
            if reason is not None:
                return reason
    try:
        _ = spec.wire.encode(_renamed(All(all=[*beside, node]), spec))
    except FilterError as error:
        return str(error)
    except ValueError:
        pass
    return None


def _refuse_untestable(
    parts: _Parts, sorts: "SortSplit", spec: FilterSpec[Any]
) -> None:
    if parts.local:
        fields = dict.fromkeys(
            c.field for node in parts.local for c in iter_conditions(node)
        )
        if not any(isinstance(spec.field(name).where, Client) for name in fields):
            reasons = [_wire_reason(node, spec) for node in parts.local]
            why = "; ".join(r for r in reasons if r) or (
                "the VCO's filter cannot hold it together with the others"
            )
            raise FilterError(
                f"pyvelo cannot test the items of this read, so it cannot apply "
                f"{listed(fields)} after reading, and the VCO cannot take it as "
                f"written ({why}). It would be dropped, not applied: change the "
                f"condition, such as dropping a wildcard or using another operator"
            )
        raise FilterError(
            f"pyvelo cannot test the items of this read, so a condition on "
            f"{listed(fields)} would be dropped, not applied. Filter on fields the "
            f"VCO filters: {listed(_server_names(spec))}. The request's own fields, "
            f"such as 'interval' for time, bound the read"
        )
    if sorts.local:
        sent = {key.field for key in sorts.sent}
        named = listed(
            dict.fromkeys(key.field for key in sorts.local if key.field not in sent)
        )
        raise FilterError(
            f"pyvelo cannot sort the items of this read, so a sort on {named} would "
            f"be ignored, not applied. {_vco_sort_advice(spec)}"
        )


def _vco_sort_advice(spec: FilterSpec[Any]) -> str:
    n = spec.max_sort_keys
    tie = spec.tie_key
    if tie is None:
        return f"Sort by at most {_keys(n)}, on fields the VCO sorts"
    return (
        f"The VCO sorts by up to {_keys(n)} on fields it sorts, ending on "
        f"{tie.field!r} so its pages neither repeat nor skip rows: sort by at "
        f"most {_keys(n - 1)} besides {tie.field!r}, or name {tie.field!r} "
        f"among the first {_keys(n)}"
    )


def _top_level_fields(server: Iterable[Filter]) -> set[str]:
    named: set[str] = set()
    for node in server:
        if isinstance(node, Condition):
            named.add(node.field)
        elif isinstance(node, All):
            named |= _top_level_fields(node.all)
        elif len(fields := {c.field for c in iter_conditions(node)}) == 1:
            named |= fields
    return named


def _widenings(server: list[Filter], spec: FilterSpec[Any]) -> list[Filter]:
    if not server:
        return []
    named = _top_level_fields(server)
    widenings: list[Filter] = []
    for widen in spec.widen:
        if widen.field in named:
            continue
        widenings.append(widen.every)
        if not spec.wire.carries(All(all=[*server, *widenings])):
            raise FilterError(
                f"the VCO's filter cannot hold this filter beside the widening of "
                f"{widen.field!r}, which reads past rows the VCO drops when a filter "
                f"names no {widen.field!r}: sent without it, those rows would be "
                f"silently missing. Use fewer nested groups, or name {widen.field!r} "
                f"outside any group"
            )
    return widenings


def _refuse_nested_root_only(server: Sequence[Filter], spec: FilterSpec[Any]) -> None:
    for node in server:
        if isinstance(node, Condition):
            continue
        for condition in iter_conditions(node):
            if spec.field(condition.field).root_only:
                raise FilterError(
                    f"the VCO reads {condition.field!r} only at the top level of its "
                    f"filter and refuses the call when it is inside a group. Test "
                    f"{condition.field!r} at the top level, outside any group"
                )


def _refuse_vco_only(
    local: Sequence[Filter], server: Sequence[Filter], spec: FilterSpec[Any]
) -> None:
    for node in local:
        for condition in iter_conditions(node):
            field_ = spec.field(condition.field)
            if not field_.vco_only:
                continue
            why = _wire_reason(node, spec, server) or (
                "its filter cannot hold it together with the others"
            )
            raise FilterError(
                f"pyvelo cannot test {field_.name!r} on the rows, and the VCO cannot "
                f"take this condition as written ({why}), so it would be dropped, not "
                f"applied. Test {field_.name!r} with "
                f"{listed(field_.effective_ops)}, outside any group with another field"
            )


def _refuse_after_cut(
    local: Sequence[Filter], server: Sequence[Filter], spec: FilterSpec[Any]
) -> None:
    fields = (c.field for node in local for c in iter_conditions(node))
    named = listed(dict.fromkeys(fields))
    reasons = [
        r for node in local if (r := _wire_reason(node, spec, server)) is not None
    ]
    why = f" ({'; '.join(reasons)})" if reasons else ""
    raise FilterError(
        f"this read is ranked by the VCO, which keeps its top rows before pyvelo "
        f"sees them, so a condition on {named} cannot be applied after that cut"
        f"{why}. Filter on fields the VCO filters, as it takes them: "
        f"{listed(_server_names(spec))}"
    )


def _refuse_ranked_sort(spec: FilterSpec[Any]) -> None:
    raise FilterError(
        f"this read is ranked by the VCO, which keeps its top rows before pyvelo "
        f"sees them, so they can only be ranked by one of {listed(spec.ranks)}, "
        f"descending: an ascending or second key would order rows the VCO already "
        f"chose. Rank by one key, descending"
    )


def _refuse_bare_sort_key(sort: object, spec: FilterSpec[Any]) -> None:
    if isinstance(sort, str) and spec.ranks:
        raise FilterError(
            f"sort is a rank, not the VCO metric name {sort!r}: give "
            f"[S.<rank>.desc()]; ranks: {', '.join(spec.ranks)}"
        )
    if isinstance(sort, str):
        raise FilterError(
            f"sort takes a list of keys, not the text {sort!r}: give "
            f"[S.<field>.asc()] or [S.<field>.desc()]"
        )
    if isinstance(sort, SortKey):
        raise FilterError(
            "sort takes a list of keys, even for one: give "
            f"[S.{sort.field}.{sort.dir}()], not S.{sort.field}.{sort.dir}()"
        )


def _keys(n: int) -> str:
    return f"{n} key" if n == 1 else f"{n} keys"


def split[W](
    filter: Filter | None,  # noqa: A002
    spec: FilterSpec[W],
    ids: IdentityLookup | None,
    *,
    sort: Sort | None = None,
    quick_search: str | None = None,
) -> Split[W]:
    """Check *filter* and *sort* against *spec*; split them into the VCO's and pyvelo's.

    Fields the filter does not name take the spec's defaults. Integer IDs resolve
    through *ids*; one that does not resolve is refused, never sent. On a ranked read
    any condition left to pyvelo is refused, as it would run after the VCO's cut. A
    spec with no ``item_type`` cannot test or sort items, so any condition or sort key
    left to pyvelo is refused there too.
    When *filter* or *sort* names a ``local_text_when`` field, text conditions go to
    pyvelo, an ``Any_`` holding one whole.
    """
    _refuse_bare_sort_key(sort, spec)
    sent_text, quick_report = _quick_text(quick_search, spec) or (None, None)
    sort = sort or list(spec.default_sort)
    children = _checked_children(filter, spec)
    parts = _partition(children, spec, text_local=_text_local(children, sort, spec))
    _refuse_vco_only(parts.local, parts.server, spec)
    if spec.ranked and parts.local:
        _refuse_after_cut(parts.local, parts.server, spec)
    sorts = sort_split(sort, spec)
    _refuse_vco_only_sort(sort, sorts, spec)
    if spec.item_type is None:
        _refuse_untestable(parts, sorts, spec)
    params = {
        name: _values(condition, spec, ids) for name, condition in parts.params.items()
    }
    _refuse_nested_root_only(parts.server, spec)
    widenings = _widenings(parts.server, spec)
    sent_server = [*parts.server, *widenings]
    server = (
        spec.wire.encode(All(all=[_to_vco(node, spec, ids) for node in sent_server]))
        if sent_server
        else None
    )
    local = [*parts.local, *_retested(parts.server, spec)]
    predicate = _compile(All(all=local), spec, ids) if local else None
    report = FilterReport(
        tuple(parts.sent),
        tuple(local),
        sorts.sent,
        sorts.local,
        tuple(widenings),
        quick_report,
    )
    sort_by = (
        [spec.sort_item(name, direction) for name, direction in sorts.keys]
        if spec.sort_item is not None
        else []
    )
    return Split(
        server,
        params,
        predicate,
        sort_by,
        sorts.client_key,
        report,
        sorts.rank,
        sent_text,
        spec.quick_search is not None,
    )


def _checked_children(
    filter: Filter | None,  # noqa: A002
    spec: FilterSpec[Any],
) -> list[Filter]:
    children = _with_defaults(filter, spec)
    for child in children:
        for condition in iter_conditions(child):
            _check(condition, spec)
    return children


def item_test[W](
    filter: Filter | None,  # noqa: A002
    spec: FilterSpec[W],
    ids: IdentityLookup | None,
) -> Predicate | None:
    """*filter*, with the spec's defaults, as one test pyvelo runs on each item.

    For a read that sends none of the filter to the VCO; None when there is nothing to
    test. A condition pyvelo cannot test is refused.
    """
    children = _checked_children(filter, spec)
    if not children:
        return None
    _refuse_vco_only(children, [], spec)
    return _compile(All(all=children), spec, ids)


def _retested(server: Iterable[Filter], spec: FilterSpec[Any]) -> list[Filter]:
    if not spec.text_retested:
        return []
    return [
        node
        for node in server
        if any(
            isinstance(spec.field(c.field).type, TextType)
            for c in iter_conditions(node)
        )
    ]


def _quick_text(
    text: str | None, spec: FilterSpec[Any]
) -> tuple[str, QuickSearchReport] | None:
    if text is None:
        return None
    declared = spec.quick_search
    if declared is None:
        raise FilterError(
            "this read has no quick search: the text would be dropped, not searched"
        )
    if not isinstance(text, str):  # pyright: ignore[reportUnnecessaryIsInstance]  # untyped callers
        raise FilterError(  # pyright: ignore[reportUnreachable]  # untyped callers
            f"quick_search must be text, not {type(text).__name__}"
        )
    if not text.strip():
        raise FilterError("quick_search is blank, which would match every row")
    sent = text
    if declared.literal == "escape":
        sent = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    if declared.max_length is not None and len(sent) > declared.max_length:
        raise FilterError(
            f"quick_search is {len(sent)} characters as sent; the VCO takes at most "
            f"{declared.max_length}, and would cut or refuse the rest"
        )
    return sent, QuickSearchReport(text, declared.fields)


def _getter(field_: Field) -> Callable[[object], object]:
    path = field_.item_path.split(".")
    enum = field_.type if isinstance(field_.type, EnumOf) else None
    text = isinstance(field_.type, TextType)

    def get(item: object) -> object:
        for name in path:
            item = getattr(item, name, MISSING)
            if item is MISSING:
                return MISSING
        if enum is not None and isinstance(item, Enum):
            return enum.wire(item)
        if text and isinstance(item, UUID):
            return str(item)
        return item

    return get


def item_keys(
    names: Iterable[str], spec: FilterSpec[Any], model: type[VcoModel]
) -> list[str]:
    """The VCO keys of *model*'s attributes that the declared fields *names* read."""
    keys: dict[str, None] = {}
    for name in names:
        for owner, segment, _ in walk_item_path(
            name, spec.item_type, spec.field(name).item_path
        ):
            if owner is model:
                keys[wire_name(model, segment)] = None
    return list(keys)


def local_names(report: FilterReport) -> list[str]:
    """The fields pyvelo reads: its conditions, and every sort key if it sorts."""
    names = [c.field for node in report.local for c in iter_conditions(node)]
    if report.sort_local:
        names.extend(key.field for key in (*report.sort_sent, *report.sort_local))
    return list(dict.fromkeys(names))


def _prepared(
    field_: Field, op: Op, expected: Scalar | list[Scalar] | None
) -> _Value | Sequence[_Value] | None:
    if isinstance(field_.type, DateType):
        if isinstance(expected, list):
            return [aware_time(item) or item for item in expected]
        return aware_time(expected) or expected
    if op in PATTERN_OPS:
        return str(expected)
    return expected


def _text(test: Callable[[str, str], bool]) -> Callable[[Any, Any], bool]:
    def run(actual: object, expected: object) -> bool:
        if not isinstance(actual, str):
            raise TypeError(actual)
        return test(actual, str(expected))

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


def _casefolded(expected: Scalar | list[Scalar]) -> Scalar | list[Scalar]:
    if isinstance(expected, list):
        return [item.casefold() if isinstance(item, str) else item for item in expected]
    return expected.casefold() if isinstance(expected, str) else expected


def _matches(
    name: str, op: Op, actual: object, expected: object, *, null_passes: bool
) -> bool:
    if op == "is_null":
        return actual is None
    if op == "is_not_null":
        return actual is not None
    if actual is None:
        return null_passes
    try:
        return bool(_TESTS[op](actual, expected))
    except TypeError as error:
        raise FilterError(
            f"field {name!r} cannot test {op!r} {expected!r} against the item value "
            f"{actual!r} ({type(actual).__name__}): the field's declared type does "
            f"not match the items, so the result would be wrong"
        ) from error


def _test(
    condition: Condition, spec: FilterSpec[Any], ids: IdentityLookup | None
) -> Predicate:
    field_ = spec.field(condition.field)
    get = _getter(field_)
    op, value = condition.op, condition.value
    as_id = isinstance(field_.type, IdOf) and op not in NULL_OPS
    fold = isinstance(field_.type, TextType) and (
        (op in EQUALITY_OPS and _equality_ignores_case(field_, spec))
        or (op in PATTERN_OPS and spec.text_match_ignores_case)
    )
    keeps_null = (
        spec.negation_keeps_null
        if field_.negation_keeps_null is None
        else field_.negation_keeps_null
    )
    null_passes = keeps_null and op in NEGATIONS
    missing_is_null = field_.missing_is_null
    expected: _Expected = None
    if as_id:
        resolved = [str(item) for item in _values(condition, spec, ids)]
        expected = resolved if isinstance(value, list) else resolved[0]
    elif fold and value is not None:
        expected = _casefolded(value)
    elif op not in NULL_OPS:
        expected = _prepared(field_, op, value)
    if op in LIST_OPS and isinstance(expected, list):
        expected = frozenset(expected)

    def test(item: object) -> bool:
        actual = get(item)
        if missing_is_null and actual is MISSING:
            actual = None
        if as_id and actual is not MISSING and actual is not None:
            actual = str(actual)
        if fold and isinstance(actual, str):
            actual = actual.casefold()
        return actual is not MISSING and _matches(
            field_.name, op, actual, expected, null_passes=null_passes
        )

    return test


def _equality_ignores_case(field_: Field, spec: FilterSpec[Any]) -> bool:
    if field_.equality_ignores_case is None:
        return spec.text_equality_ignores_case
    return field_.equality_ignores_case


def _compile(
    node: Filter, spec: FilterSpec[Any], ids: IdentityLookup | None
) -> Predicate:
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


def _folded(get: Callable[[object], object]) -> Callable[[object], object]:
    def fold(item: object) -> object:
        value = get(item)
        # The VCO's case-insensitive collation orders text by its upper-case form.
        return value.upper() if isinstance(value, str) else value

    return fold


def _sort_key(keys: Sequence[tuple[SortKey, Field]], *, ignore_case: bool) -> SortKeyFn:
    getters = [
        (
            _folded(_getter(field_))
            if ignore_case and isinstance(field_.type, TextType)
            else _getter(field_),
            key.dir == "desc",
        )
        for key, field_ in keys
    ]

    def key(item: object) -> tuple[object, ...]:
        return tuple(_Ordered(get(item), descending=desc) for get, desc in getters)

    return key


def _sortable(key: SortKey, spec: FilterSpec[Any]) -> Field:
    field_ = spec.field(key.field)
    if field_.sort is None:
        sortable = [f.name for f in spec.fields if f.sort is not None]
        raise FilterError(
            f"field {key.field!r} is not sortable: the read would ignore the order. "
            f"Sortable fields: {listed(sortable)}"
        )
    return field_


def _server_sort_name(field_: Field) -> str:
    """The VCO's sort attribute of a server-sorted field, which ``Field`` requires."""
    return field_.sort_name or cast("Server", field_.where).vco_name


class SortSplit(NamedTuple):
    """A sort split into the VCO's sort keys and a client key for the rest."""

    keys: list[tuple[str, SortDir]]
    client_key: SortKeyFn | None
    sent: tuple[SortKey, ...]
    local: tuple[SortKey, ...]
    rank: str | None = None


def _refuse_vco_only_sort(sort: Sort, sorts: SortSplit, spec: FilterSpec[Any]) -> None:
    if not sorts.local:
        return
    named = [key.field for key in sort if spec.field(key.field).vco_only]
    if not named:
        return
    raise FilterError(
        f"pyvelo would sort by {listed(dict.fromkeys(k.field for k in sorts.local))} "
        f"itself, re-sorting by every key, and cannot reproduce the VCO's order on "
        f"{listed(dict.fromkeys(named))}: the order would be wrong, not applied. "
        f"{_vco_sort_advice(spec)}"
    )


def sort_split(sort: Sort | None, spec: FilterSpec[Any]) -> SortSplit:
    """Split *sort* into VCO keys (a tie key takes the last slot) and a client key.

    A first key naming one of the spec's ``ranks``, descending, is the VCO's rank and
    takes its only slot.
    """
    if (
        spec.ranked
        and spec.ranks
        and sort
        and (len(sort) > 1 or sort[0].field not in spec.ranks or sort[0].dir != "desc")
    ):
        _refuse_ranked_sort(spec)
    if sort and sort[0].field in spec.ranks and sort[0].dir == "desc":
        local = tuple(sort[1:])
        client_key = (
            _sort_key(
                [(key, _sortable(key, spec)) for key in sort],
                ignore_case=spec.text_equality_ignores_case,
            )
            if local
            else None
        )
        return SortSplit(
            keys=[],
            client_key=client_key,
            sent=(sort[0],),
            local=local,
            rank=spec.ranks[sort[0].field],
        )
    keys = [(key, _sortable(key, spec)) for key in sort or ()]
    wire: list[tuple[str, SortDir]] = []
    for key, field_ in keys:
        if len(wire) == spec.max_sort_keys or field_.sort != "server":
            break
        wire.append((_server_sort_name(field_), _DIRS[key.dir]))
    sent = tuple(key for key, _ in keys[: len(wire)])
    tie = spec.tie_key
    appended: tuple[SortKey, ...] = ()
    if tie is not None and all(key.field != tie.field for key in sent):
        if len(wire) == spec.max_sort_keys:
            wire, sent = wire[:-1], sent[:-1]
        named = next((key for key, _ in keys if key.field == tie.field), tie)
        wire.append((_server_sort_name(spec.field(tie.field)), _DIRS[named.dir]))
        appended = (named,)
    local = tuple(key for key, _ in keys[len(sent) :])
    sent = (*sent, *appended)
    client_key = (
        _sort_key(keys, ignore_case=spec.text_equality_ignores_case) if local else None
    )
    return SortSplit(keys=wire, client_key=client_key, sent=sent, local=local)
