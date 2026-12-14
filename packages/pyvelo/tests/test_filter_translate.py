import dataclasses
import json
import uuid
from collections.abc import Callable, Collection
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import IntEnum, StrEnum
from types import SimpleNamespace
from typing import final, override

import pytest
from pydantic import MISSING, BaseModel, ValidationError
from pyvelo.client import FilterError
from pyvelo.client.filters import translate as translate_module
from pyvelo.client.filters.report import FilterReport, report_or_none
from pyvelo.client.filters.spec import (
    Date,
    EnumOf,
    Field,
    FilterSpec,
    IdOf,
    Integer,
    Number,
    QuickSearch,
    Text,
    Widen,
    client,
    param,
    server,
)
from pyvelo.client.filters.translate import (
    Split,
    item_keys,
    local_names,
    sort_split,
    split,
)
from pyvelo.client.filters.wire import (
    EDGES_WIRE,
    LINK_INSIGHTS_WIRE,
    SortItem,
    TreeWire,
)
from pyvelo.client.paged import Paged
from pyvelo.client.schemas.edge_filter_spec import EdgeSortItem
from pyvelo.client.schemas.enterprise import (
    EDGE_LINK_FILTERS,
    GetEnterpriseEdgeList,
    GetEnterpriseEdges,
    GetEnterpriseEdgesItem,
)
from pyvelo.client.schemas.event import GetEnterpriseAlertsList, GetEnterpriseEvents
from pyvelo.client.schemas.route_table_filter_spec import ROUTE_TABLE_WIRE
from pyvelo.core.base import ApiFilterTree, PaginatedVcoModel, VcoModel
from pyvelo.core.filters import EQUALITY_OPS, Condition, F, Filter, S, SortKey
from pyvelo.core.identity import ResolutionError


class Color(StrEnum):
    RED = "RED"
    BLUE = "BLUE"


@dataclass(frozen=True)
class _Edge:
    id: int
    logical_id: str


class _Ids:
    def __init__(self, *edges: _Edge) -> None:
        self._edges: tuple[_Edge, ...] = edges

    def lookup_by[T](
        self, identity_type: type[T], accessor: Callable[[T], object], value: object, /
    ) -> T:
        for identity in self.identities(identity_type):
            if accessor(identity) == value:
                return identity
        raise ResolutionError(
            name=str(value), identity_type=identity_type, candidates=[]
        )

    def identities[T](self, identity_type: type[T], /) -> Collection[T]:
        return [edge for edge in self._edges if isinstance(edge, identity_type)]


_IDS = _Ids(_Edge(1, "L1"), _Edge(2, "L2"))


class _SortItem(SortItem):
    attribute: str


class _Stats(BaseModel):
    score: int


class _SpecItem(BaseModel):
    name: str
    isp: str
    edge_logical_id: str
    state: str
    link_id: int
    stats: _Stats
    seen: datetime
    label: str


def _spec(
    *,
    ranked: bool = False,
    defaults: tuple[Condition, ...] = (),
    max_sort_keys: int = 1,
) -> FilterSpec[ApiFilterTree]:
    return FilterSpec(
        fields=(
            Field("name", Text, server("edgeName"), sort="server"),
            Field("isp", Text, server("isp"), sort="server"),
            Field(
                "edge_id",
                IdOf(_Edge, lambda e: e.id, lambda e: e.logical_id, "edgeLogicalId"),
                server("edgeLogicalId"),
                item="edge_logical_id",
            ),
            Field("edge_logical_id", Text, server("edgeLogicalId")),
            Field("state", EnumOf(Color), server("state")),
            Field("link_id", Number, param("linkIds")),
            Field("score", Number, client("stats.score"), sort="client"),
            Field("seen", Date, server("seen")),
            Field("label", Text, client("label")),
        ),
        wire=LINK_INSIGHTS_WIRE,
        ranked=ranked,
        defaults=defaults,
        max_sort_keys=max_sort_keys,
        sort_item=_SortItem.of,
        item_type=_SpecItem,
    )


def _sent(result: Split[ApiFilterTree]) -> object:
    return None if result.server is None else result.server.model_dump(by_alias=True)


def _item(**values: object) -> SimpleNamespace:
    score = values.pop("score", MISSING)
    return SimpleNamespace(**values, stats=SimpleNamespace(score=score))


def test_all_splits_server_and_client() -> None:
    result = split((F.name == "a") & (F.score > 5), _spec(), None)
    assert _sent(result) == {"field": "edgeName", "operator": "is", "value": "a"}
    assert result.params == {}
    assert result.client is not None
    assert result.client(_item(name="a", score=6))
    assert not result.client(_item(name="a", score=4))


def test_any_with_client_child_goes_client_whole() -> None:
    result = split((F.name == "a") | (F.score > 5), _spec(), None)
    assert result.server is None
    assert result.client is not None
    assert result.client(_item(name="b", score=6))
    assert result.client(_item(name="a", score=1))
    assert not result.client(_item(name="b", score=1))
    assert result.report.sent == ()
    assert result.report.local == ((F.name == "a") | (F.score > 5),)


def test_server_any_is_sent_whole() -> None:
    result = split((F.name == "a") | (F.isp == "b"), _spec(), None)
    assert _sent(result) == {
        "or": [
            {"field": "edgeName", "operator": "is", "value": "a"},
            {"field": "isp", "operator": "is", "value": "b"},
        ]
    }
    assert result.client is None
    assert result.report.sent == ((F.name == "a") | (F.isp == "b"),)


def test_int_id_resolves_to_vco_value() -> None:
    result = split(F.edge_id.in_([1, 2]), _spec(), _IDS)
    assert _sent(result) == {
        "field": "edgeLogicalId",
        "operator": "in",
        "value": ["L1", "L2"],
    }
    assert result.report.sent == (F.edge_id.in_([1, 2]),)


def test_int_id_without_ids_refused_naming_vco_field() -> None:
    with pytest.raises(FilterError, match="edge_logical_id"):
        _ = split(F.edge_id == 1, _spec(), None)


def test_unknown_id_refused() -> None:
    with pytest.raises(FilterError, match="99"):
        _ = split(F.edge_id.in_([1, 99]), _spec(), _IDS)


def test_ranked_refuses_client_conditions() -> None:
    with pytest.raises(FilterError, match=r"score.*'name'.*'link_id'"):
        _ = split((F.name == "a") & (F.score > 5), _spec(ranked=True), None)


def test_ranked_takes_server_conditions() -> None:
    result = split(F.name == "a", _spec(ranked=True), None)
    assert result.client is None


def test_default_applies_unless_field_named() -> None:
    spec = _spec(defaults=(Condition(field="state", op="==", value="RED"),))
    assert _sent(split(None, spec, None)) == {
        "field": "state",
        "operator": "is",
        "value": "RED",
    }
    assert _sent(split(F.state.in_(["BLUE"]), spec, None)) == {
        "field": "state",
        "operator": "in",
        "value": ["BLUE"],
    }
    nested = (F.name == "a") | (F.state == "BLUE")
    assert split(nested, spec, None).report.sent == (nested,)
    assert _sent(split(F.name == "a", spec, None)) == {
        "and": [
            {"field": "edgeName", "operator": "is", "value": "a"},
            {"field": "state", "operator": "is", "value": "RED"},
        ]
    }


def test_param_in_sets_request_field() -> None:
    result = split(F.link_id.in_([3, 4]) & (F.name == "a"), _spec(), None)
    assert result.params == {"linkIds": [3, 4]}
    assert _sent(result) == {"field": "edgeName", "operator": "is", "value": "a"}
    assert result.client is None
    assert split(F.link_id == 3, _spec(), None).params == {"linkIds": [3]}


def test_param_not_in_falls_back_client() -> None:
    result = split(F.link_id.not_in([3]), _spec(), None)
    assert result.params == {}
    assert result.client is not None
    assert result.client(SimpleNamespace(link_id=4))
    assert not result.client(SimpleNamespace(link_id=3))
    assert not result.client(SimpleNamespace())


def _client_match(filter: object, **values: object) -> bool:  # noqa: A002
    result = split(filter, _spec(), None)  # pyright: ignore[reportArgumentType]
    assert result.client is not None
    return result.client(_item(**values))


@pytest.mark.parametrize(
    ("filter", "name", "expected"),
    [
        (F.label.contains("ISP"), "My isp Co", True),
        (F.label.not_contains("ISP"), "My isp Co", False),
        (F.label.starts_with("MY"), "my isp", True),
        (F.label.not_starts_with("MY"), "my isp", False),
        (F.label.ends_with("CO"), "my isp co", True),
        (F.label.not_ends_with("CO"), "my isp co", False),
        (F.label == "ISP", "isp", False),
        (F.label != "ISP", "isp", True),
        (F.label.in_(["ISP"]), "isp", False),
        (F.label.not_in(["ISP"]), "isp", True),
    ],
)
def test_client_text_tests_ignore_case_and_equality_stays_exact(
    filter: object,  # noqa: A002
    name: str,
    expected: bool,  # noqa: FBT001
) -> None:
    assert _client_match(filter, label=name) is expected


@pytest.mark.parametrize(
    ("filter", "name", "expected"),
    [
        (F.label == "ISP", "isp", True),
        (F.label != "ISP", "isp", False),
        (F.label.in_(["ISP"]), "isp", True),
        (F.label.not_in(["ISP"]), "isp", False),
    ],
)
def test_a_case_blind_spec_casefolds_text_equality(
    filter: Filter,  # noqa: A002
    name: str,
    expected: bool,  # noqa: FBT001
) -> None:
    spec = dataclasses.replace(_spec(), text_equality_ignores_case=True)
    result = split(filter, spec, None)
    assert result.client is not None
    assert result.client(_item(label=name)) is expected


def test_report_lists_sent_and_local() -> None:
    result = split(F.link_id.in_([3]) & (F.name == "a") & (F.score > 5), _spec(), None)
    assert result.report == FilterReport(
        sent=(F.link_id.in_([3]), F.name == "a"),
        local=(F.score > 5,),
    )


def test_missing_value_is_no_match() -> None:
    result = split(F.score.is_null(), _spec(), None)
    assert result.client is not None
    assert not result.client(_item())
    assert result.client(_item(score=None))


def test_value_type_refused_naming_expected() -> None:
    with pytest.raises(FilterError, match="number"):
        _ = split(F.score > "5", _spec(), None)
    with pytest.raises(FilterError, match="integer"):
        _ = split(F.edge_id == True, _spec(), _IDS)  # noqa: E712
    with pytest.raises(FilterError, match="'RED', 'BLUE'"):
        _ = split(F.state == "GREEN", _spec(), None)


def test_undeclared_field_refused() -> None:
    with pytest.raises(FilterError, match="'nope'"):
        _ = split(F.nope == 1, _spec(), None)


def test_sort_split_server_and_client_keys() -> None:
    sorts = sort_split([S.name.asc(), S.score.desc()], _spec())
    assert sorts.keys == [("edgeName", "ASC")]
    key = sorts.client_key
    assert key is not None
    items = [
        _item(name="b", score=1),
        _item(name="a", score=1),
        _item(name="a", score=2),
    ]
    ordered = sorted(items, key=key)
    assert [(i.name, i.stats.score) for i in ordered] == [("a", 2), ("a", 1), ("b", 1)]
    assert sorts.sent == (S.name.asc(),)
    assert sorts.local == (S.score.desc(),)


def test_sort_over_max_keys_spills_to_client() -> None:
    sorts = sort_split([S.name.asc(), S.isp.desc()], _spec())
    assert sorts.keys == [("edgeName", "ASC")]
    assert sorts.client_key is not None
    assert sorts.local == (S.isp.desc(),)
    sorts = sort_split([S.name.asc(), S.isp.desc()], _spec(max_sort_keys=2))
    assert sorts.keys == [("edgeName", "ASC"), ("isp", "DESC")]
    assert sorts.client_key is None


def test_sort_unsortable_field_refused() -> None:
    with pytest.raises(FilterError, match=r"'edge_id'.*'name', 'isp', 'score'"):
        _ = sort_split([S.edge_id.asc()], _spec())


def test_any_mixing_id_and_client_field_resolves_id() -> None:
    result = split((F.edge_id == 1) | (F.score > 5), _spec(), _IDS)
    assert result.server is None
    assert result.client is not None
    assert result.client(_item(edge_logical_id="L1", score=0))
    assert not result.client(_item(edge_logical_id="L2", score=0))
    assert result.client(_item(edge_logical_id="L2", score=6))


def test_client_side_id_without_ids_refused() -> None:
    with pytest.raises(FilterError, match="edge_logical_id"):
        _ = split((F.edge_id == 1) | (F.score > 5), _spec(), None)


def test_client_side_unknown_id_refused() -> None:
    with pytest.raises(FilterError, match=r"99.*edge_logical_id"):
        _ = split((F.edge_id == 99) | (F.score > 5), _spec(), _IDS)


class _Row(BaseModel):
    edge_logical_id: str
    stats: dict[str, int]


def test_item_type_refuses_missing_item_path() -> None:
    with pytest.raises(FilterError, match=r"'isp'.*'edge_logical_id', 'stats'"):
        _ = FilterSpec(
            fields=(Field("isp", Text, server("isp")),),
            wire=LINK_INSIGHTS_WIRE,
            item_type=_Row,
        )
    with pytest.raises(FilterError, match="'stats'"):
        _ = FilterSpec(
            fields=(Field("score", Number, client("stats.score")),),
            wire=LINK_INSIGHTS_WIRE,
            item_type=_Row,
        )


def test_id_field_without_native_text_field_refused() -> None:
    edge_id = Field(
        "edge_id",
        IdOf(_Edge, lambda e: e.id, lambda e: e.logical_id, "edgeLogicalId"),
        server("edgeLogicalId"),
    )
    with pytest.raises(FilterError, match=r"'edge_id'.*no text field"):
        _ = FilterSpec(fields=(edge_id,), wire=LINK_INSIGHTS_WIRE)


def test_id_field_sent_under_other_name_refused() -> None:
    edge_id = Field(
        "edge_id",
        IdOf(_Edge, lambda e: e.id, lambda e: e.logical_id, "edgeLogicalId"),
        server("edgeId"),
    )
    native = Field("edge_logical_id", Text, server("edgeLogicalId"))
    with pytest.raises(FilterError, match=r"'edgeId'.*'edgeLogicalId'"):
        _ = FilterSpec(fields=(edge_id, native), wire=LINK_INSIGHTS_WIRE)


def test_date_without_offset_refused() -> None:
    with pytest.raises(FilterError, match="2026-12-01T00:00:00Z"):
        _ = split(F.seen > "2026-12-01T00:00:00", _spec(), None)
    result = split(F.seen > "2026-12-01T00:00:00Z", _spec(), None)
    assert _sent(result) == {
        "field": "seen",
        "operator": "greaterThan",
        "value": "2026-12-01T00:00:00Z",
    }


def test_declared_type_mismatch_raises() -> None:
    result = split(F.score > 5, _spec(), None)
    assert result.client is not None
    with pytest.raises(FilterError, match=r"'score'.*str"):
        _ = result.client(_item(score="high"))


def test_carries_checked_on_whole_server_tree() -> None:
    spec = dataclasses.replace(
        _spec(), wire=TreeWire(LINK_INSIGHTS_WIRE.ops, max_depth=2)
    )
    first = (F.name == "a") | (F.name == "b")
    second = (F.isp == "c") | (F.isp == "d")
    result = split(first & second, spec, None)
    assert _sent(result) == {
        "or": [
            {"field": "edgeName", "operator": "is", "value": "a"},
            {"field": "edgeName", "operator": "is", "value": "b"},
        ]
    }
    assert result.report.sent == (first,)
    assert result.report.local == (second,)


def test_by_name_enum_refusal_says_to_pass_the_member_name() -> None:
    class Kind(IntEnum):
        VOICE = 0

    spec = FilterSpec(
        fields=(Field("kind", EnumOf(Kind, by_name=True), server("kind")),),
        wire=LINK_INSIGHTS_WIRE,
    )
    with pytest.raises(FilterError, match=r"Kind\.VOICE\.name"):
        _ = split(F.kind == Kind.VOICE, spec, None)


class _Updated(BaseModel):
    updated: datetime


def test_date_condition_parses_its_value_once(monkeypatch: pytest.MonkeyPatch) -> None:
    spec = FilterSpec(
        fields=(Field("updated", Date, client("updated")),),
        wire=LINK_INSIGHTS_WIRE,
        item_type=_Updated,
    )
    parts = split(F.updated >= "2026-12-01T00:00:00Z", spec, None)
    assert parts.client is not None
    calls: list[object] = []
    original = translate_module.aware_time  # pyright: ignore[reportPrivateImportUsage]

    def counting(value: object) -> object:
        calls.append(value)
        return original(value)

    monkeypatch.setattr(translate_module, "aware_time", counting)
    for _ in range(5):
        assert parts.client(SimpleNamespace(updated=datetime(2026, 12, 2, tzinfo=UTC)))
    assert calls == []


def test_client_text_match_ignores_case_of_value_and_item() -> None:
    assert _client_match(F.label.contains("COM"), label="comcast")
    assert _client_match(F.label.contains("COM"), label="Comcast")


class _UuidItem(VcoModel):
    logical_id: uuid.UUID
    service_state: str


_UUID_SPEC = FilterSpec(
    fields=(
        Field("edge_logical_id", Text, client("logical_id")),
        Field("service_state", Text, client("service_state")),
    ),
    wire=LINK_INSIGHTS_WIRE,
    item_type=_UuidItem,
    defaults=(F.service_state != "x",),
)


def test_a_text_condition_matches_a_uuid_item_value() -> None:
    uid = uuid.uuid4()
    parts = split(F.edge_logical_id == str(uid), _UUID_SPEC, None)
    assert parts.client is not None
    assert parts.client(_UuidItem(logical_id=uid, service_state="IN_SERVICE"))


def test_item_keys_are_the_vco_keys_of_the_item_attributes() -> None:
    assert item_keys(["service_state"], _UUID_SPEC, _UuidItem) == ["serviceState"]


def test_item_keys_of_an_aliased_attribute_are_its_vco_key() -> None:
    assert item_keys(["edge_id"], _EDGE_SPEC, GetEnterpriseEdgesItem) == ["id"]


def test_item_keys_refuse_an_undeclared_field() -> None:
    with pytest.raises(FilterError, match="no filter field 'undeclared'"):
        _ = item_keys(["undeclared"], _UUID_SPEC, _UuidItem)


def test_item_keys_are_empty_without_an_item_type() -> None:
    assert (
        item_keys(["name"], dataclasses.replace(_spec(), item_type=None), _UuidItem)
        == []
    )


def test_item_keys_reads_keys_of_the_given_model() -> None:
    assert item_keys(
        ["edge_name", "isp", "service_state"], EDGE_LINK_FILTERS, GetEnterpriseEdgesItem
    ) == ["name", "serviceState"]


def test_local_names_list_conditions_and_sort_keys_once() -> None:
    report = FilterReport(
        sent=(), local=(F.service_state == "a",), sort_local=(S.service_state.asc(),)
    )
    assert local_names(report) == ["service_state"]


_EDGE_SPEC = GetEnterpriseEdges.filterable
_MIXED_NAMES = ["beta", "Alpha", "alpha2", "Charlie"]


def _mixed_sorted(spec: FilterSpec[ApiFilterTree]) -> list[str]:
    key = sort_split([S.edge_name.asc(), S.service_state.asc()], spec).client_key
    assert key is not None
    items = [SimpleNamespace(name=n, service_state="IN_SERVICE") for n in _MIXED_NAMES]
    return [item.name for item in sorted(items, key=key)]


def test_mixed_sort_orders_text_ignoring_case() -> None:
    assert _mixed_sorted(_EDGE_SPEC) == ["Alpha", "alpha2", "beta", "Charlie"]


def test_mixed_sort_on_exact_spec_keeps_case_order() -> None:
    spec = dataclasses.replace(_EDGE_SPEC, text_equality_ignores_case=False)
    assert _mixed_sorted(spec) == ["Alpha", "Charlie", "alpha2", "beta"]


def test_local_not_equal_keeps_null_when_spec_says_so() -> None:
    filter_ = (F.service_state == "IN_SERVICE") | (F.edge_state != "NEVER_ACTIVATED")
    item = SimpleNamespace(edge_state=None, service_state="OUT_OF_SERVICE")
    keeps = split(filter_, _EDGE_SPEC, None).client
    assert keeps is not None
    assert keeps(item)
    exact = dataclasses.replace(_EDGE_SPEC, negation_keeps_null=False)
    drops = split(filter_, exact, None).client
    assert drops is not None
    assert not drops(item)


def test_a_field_negation_setting_overrides_the_spec() -> None:
    fields = tuple(
        dataclasses.replace(f, negation_keeps_null=False)
        if f.name == "edge_state"
        else f
        for f in _EDGE_SPEC.fields
    )
    spec = dataclasses.replace(_EDGE_SPEC, fields=fields)
    assert spec.negation_keeps_null
    filter_ = (F.service_state == "IN_SERVICE") | (F.edge_state != "NEVER_ACTIVATED")
    item = SimpleNamespace(edge_state=None, service_state="OUT_OF_SERVICE")
    drops = split(filter_, spec, None).client
    assert drops is not None
    assert not drops(item)


def test_split_merges_sort_into_report() -> None:
    plan = split(
        F.service_state == "IN_SERVICE",
        _EDGE_SPEC,
        None,
        sort=[
            SortKey(field="edge_name", dir="asc"),
            SortKey(field="service_state", dir="asc"),
        ],
    )
    assert plan.report.local == (F.service_state == "IN_SERVICE",)
    assert plan.report.sort_sent == (SortKey(field="edge_name", dir="asc"),)
    assert plan.report.sort_local == (SortKey(field="service_state", dir="asc"),)
    assert plan.sort_by == [EdgeSortItem.of("name", "ASC")]
    assert plan.client is not None
    assert plan.sort_key is not None


def test_split_apply_leaves_an_unfiltered_read_unreported() -> None:
    plan = split(None, _spec(), None, sort=None)
    paged = Paged.from_pages([[1, 2]])
    assert plan.apply(paged) is paged
    assert plan.apply(paged).filter_report is None


class _SortedRequest(VcoModel):
    sort_by: list[_SortItem] | None = None


class _LinkRequest(VcoModel):
    link_ids: list[int] | None = None
    filters: ApiFilterTree | None = None


def test_request_carries_the_server_part() -> None:
    plan = split(F.isp == "x", _spec(), None)
    assert plan.request(_LinkRequest()).filters == plan.server


def test_request_carries_the_sort_items() -> None:
    plan = split(None, _spec(), None, sort=[SortKey(field="name", dir="desc")])
    request = _SortedRequest()
    assert plan.request(request).sort_by == [_SortItem.of("edgeName", "DESC")]


def test_request_without_a_split_is_the_request() -> None:
    request = _LinkRequest()
    assert split(None, _spec(), None).request(request) is request


def test_request_refuses_a_request_field_the_request_lacks() -> None:
    plan = split(F.link_id == 7, _spec(), None)
    with pytest.raises(FilterError, match="'linkIds', which _LinkRequest does not"):
        _ = plan.request(_LinkRequest())


def test_request_refuses_a_sort_the_request_cannot_carry() -> None:
    plan = split(None, _spec(), None, sort=[SortKey(field="name", dir="asc")])
    with pytest.raises(FilterError, match="'sort_by', which _LinkRequest does not"):
        _ = plan.request(_LinkRequest())


class _ParamRequest(PaginatedVcoModel):
    edge_id: list[int] | MISSING = MISSING
    filters: ApiFilterTree | MISSING = MISSING


_PARAM_SPEC = FilterSpec(
    (Field("edge_id", Number, param("edge_id"), ops=EQUALITY_OPS),), EDGES_WIRE
)


def test_a_param_condition_fills_the_request_field() -> None:
    plan = split(F.edge_id.in_([1, 2]), _PARAM_SPEC, None)
    assert plan.request(_ParamRequest()).edge_id == [1, 2]


def test_a_param_condition_refuses_a_field_the_caller_set() -> None:
    plan = split(F.edge_id == 3, _PARAM_SPEC, None)
    with pytest.raises(FilterError, match="already sets 'edge_id'"):
        _ = plan.request(_ParamRequest(edge_id=[1]))


def test_a_param_condition_refuses_a_field_the_caller_set_to_the_same_value() -> None:
    plan = split(F.edge_id == 3, _PARAM_SPEC, None)
    with pytest.raises(FilterError, match="already sets 'edge_id'"):
        _ = plan.request(_ParamRequest(edge_id=[3]))


def test_a_second_param_condition_on_an_untestable_read_keeps_the_wire_reason() -> None:
    with pytest.raises(FilterError, match="cannot hold it together") as error:
        _ = split(F.edge_id.in_([1]) & F.edge_id.in_([2]), _PARAM_SPEC, None)
    assert "not by the VCO" not in str(error.value)


class _PagedParamRequest(_ParamRequest):
    limit: int = 200


def test_a_param_condition_leaves_unset_request_defaults_unset() -> None:
    plan = split(F.edge_id.in_([1, 2]), _PARAM_SPEC, None)
    request = plan.request(_PagedParamRequest())
    assert request.edge_id == [1, 2]
    assert "limit" not in request.model_fields_set


def test_a_param_value_of_the_wrong_type_is_refused() -> None:
    plan = split(F.edge_id.in_([1.5]), _PARAM_SPEC, None)
    with pytest.raises(ValidationError):
        _ = plan.request(_ParamRequest())


def test_a_tie_key_must_be_a_server_sort_field() -> None:
    with pytest.raises(FilterError, match="'score' is not a field the VCO sorts"):
        _ = dataclasses.replace(_spec(max_sort_keys=2), tie_key=S.score.asc())


def test_a_tie_key_must_be_a_declared_field() -> None:
    with pytest.raises(FilterError, match="'nope'"):
        _ = dataclasses.replace(_spec(max_sort_keys=2), tie_key=S.nope.asc())


def test_a_tie_key_follows_the_callers_keys_it_does_not_name() -> None:
    spec = dataclasses.replace(_spec(max_sort_keys=2), tie_key=S.isp.desc())
    sorts = sort_split([S.name.asc()], spec)
    assert sorts.keys == [("edgeName", "ASC"), ("isp", "DESC")]
    assert sorts.sent == (S.name.asc(), S.isp.desc())
    assert sorts.client_key is None
    named = sort_split([S.isp.asc(), S.name.asc()], spec)
    assert named.keys == [("isp", "ASC"), ("edgeName", "ASC")]
    assert named.sent == (S.isp.asc(), S.name.asc())
    unsorted = sort_split(None, spec)
    assert unsorted.keys == [("isp", "DESC")]
    assert unsorted.sent == (S.isp.desc(),)
    assert unsorted.local == ()


def test_a_tie_field_named_past_the_wire_is_sent_in_the_callers_direction() -> None:
    spec = dataclasses.replace(_spec(max_sort_keys=2), tie_key=S.isp.desc())
    sorts = sort_split([S.name.asc(), S.score.desc(), S.isp.asc()], spec)
    assert sorts.keys == [("edgeName", "ASC"), ("isp", "ASC")]
    assert sorts.sent == (S.name.asc(), S.isp.asc())
    assert sorts.local == (S.score.desc(), S.isp.asc())


def test_a_tie_key_needs_a_wire_slot_besides_its_own() -> None:
    with pytest.raises(FilterError, match="max_sort_keys is 1"):
        _ = dataclasses.replace(_spec(max_sort_keys=1), tie_key=S.isp.desc())


@pytest.mark.parametrize(
    "sort",
    [
        [],
        [S.name.asc()],
        [S.isp.asc()],
        [S.name.asc(), S.isp.asc()],
        [S.isp.asc(), S.name.asc()],
        [S.name.asc(), S.score.desc(), S.isp.asc()],
    ],
)
@pytest.mark.parametrize("max_sort_keys", [2, 3])
def test_the_wire_never_exceeds_max_sort_keys(
    sort: list[SortKey], max_sort_keys: int
) -> None:
    spec = dataclasses.replace(_spec(max_sort_keys=max_sort_keys), tie_key=S.isp.desc())
    sorts = sort_split(sort, spec)
    assert len(sorts.keys) <= max_sort_keys
    assert "isp" in [k.field for k in sorts.sent]


def test_a_full_wire_gives_its_last_key_to_pyvelo_for_the_tie_key() -> None:
    base = _spec(max_sort_keys=2)
    fields = tuple(
        dataclasses.replace(f, sort="server") if f.name == "seen" else f
        for f in base.fields
    )
    spec = dataclasses.replace(base, fields=fields, tie_key=S.isp.desc())
    sorts = sort_split([S.name.asc(), S.seen.asc()], spec)
    assert sorts.keys == [("edgeName", "ASC"), ("isp", "DESC")]
    assert sorts.sent == (S.name.asc(), S.isp.desc())
    assert sorts.local == (S.seen.asc(),)
    assert sorts.client_key is not None


def test_server_sort_without_sort_item_refused() -> None:
    with pytest.raises(FilterError, match="declares no sort_item"):
        _ = dataclasses.replace(_spec(), sort_item=None)


@final
class _Counted(str):
    __slots__ = ()
    calls = 0

    @override
    def __eq__(self, other: object) -> bool:
        type(self).calls += 1
        return str.__eq__(self, other)

    @override
    def __hash__(self) -> int:
        return str.__hash__(self)


def test_local_in_tests_set_membership() -> None:
    values = [_Counted(f"v{n}") for n in range(1000)]
    condition = Condition.model_construct(field="label", op="in", value=values)
    result = split(condition, _spec(), None)
    assert result.client is not None
    _Counted.calls = 0
    for n in range(100):
        _ = result.client(_item(label=f"x{n}"))
    assert _Counted.calls < 1000


@pytest.mark.parametrize("value", [1.5, True])
def test_an_id_field_refuses_a_value_that_is_not_an_integer(value: object) -> None:
    with pytest.raises(FilterError, match="an integer"):
        _ = split(F.edge_id == value, GetEnterpriseEvents.filterable, None)


def test_an_integer_field_is_an_integer_in_the_schema() -> None:
    spec = FilterSpec((Field("n", Integer, server("n")),), EDGES_WIRE)
    assert '"integer"' in json.dumps(spec.json_schema())


class _WideItem(BaseModel):
    kind: str
    state: str
    config: int | None
    local_field: int
    trigger_time: datetime


def _wide_spec(
    *,
    widen: tuple[Widen, ...] = (),
    default_sort: tuple[SortKey, ...] = (),
    item_type: type[BaseModel] | None = _WideItem,
) -> FilterSpec[ApiFilterTree]:
    return FilterSpec(
        fields=(
            Field("kind", Text, server("kind"), server_values=frozenset({"a", "b"})),
            Field("state", Text, server("state"), sort="server"),
            Field("config", Integer, server("configId")),
            Field("local_field", Integer, client("local_field")),
            Field("trigger_time", Date, server("triggerTime"), sort="server"),
        ),
        wire=EDGES_WIRE,
        widen=widen,
        default_sort=default_sort,
        max_sort_keys=2,
        sort_item=_SortItem.of,
        item_type=item_type,
    )


_EVERY_CONFIG = Widen("config", F.config.is_null() | F.config.is_not_null())
SPEC_WITH_SERVER_VALUES = _wide_spec()
SPEC_WITH_WIDEN = _wide_spec(widen=(_EVERY_CONFIG,))
SPEC_WITH_DEFAULT_SORT = _wide_spec(default_sort=(S.trigger_time.desc(),))
STATE_LEAF = {"field": "state", "operator": "is", "value": "x"}
CONFIG_NOT_NULL_LEAF = {"field": "configId", "operator": "isNotNull"}
EVERY_CONFIG_OR = {
    "or": [{"field": "configId", "operator": "isNull"}, CONFIG_NOT_NULL_LEAF]
}


def test_a_value_outside_server_values_is_applied_here() -> None:
    plan = split(F.kind == "custom", SPEC_WITH_SERVER_VALUES, None)
    assert plan.server is None
    assert plan.report.local == (F.kind == "custom",)
    assert plan.client is not None
    assert plan.client(_WideItem.model_construct(kind="custom"))


def test_a_list_with_one_value_outside_server_values_is_applied_here_whole() -> None:
    plan = split(F.kind.in_(["a", "custom"]), SPEC_WITH_SERVER_VALUES, None)
    assert plan.server is None
    assert plan.report.local == (F.kind.in_(["a", "custom"]),)


def test_values_inside_server_values_are_sent() -> None:
    plan = split(F.kind.in_(["a", "b"]), SPEC_WITH_SERVER_VALUES, None)
    assert plan.report.sent == (F.kind.in_(["a", "b"]),)
    assert _sent(plan) == {"field": "kind", "operator": "in", "value": ["a", "b"]}


def test_a_null_test_on_a_server_values_field_is_applied_here() -> None:
    plan = split(F.kind.is_null(), SPEC_WITH_SERVER_VALUES, None)
    assert plan.server is None
    assert plan.report.local == (F.kind.is_null(),)


def test_an_any_with_a_value_outside_server_values_is_applied_here_whole() -> None:
    either = (F.kind == "custom") | (F.state == "x")
    plan = split(either, SPEC_WITH_SERVER_VALUES, None)
    assert plan.server is None
    assert plan.report.local == (either,)


def test_a_value_outside_server_values_is_refused_on_untested_items() -> None:
    with pytest.raises(FilterError, match=r"'kind'.*'a', 'b'"):
        _ = split(F.kind == "custom", _wide_spec(item_type=None), None)


def test_widen_is_sent_beside_a_filter_and_reported() -> None:
    plan = split(F.state == "x", SPEC_WITH_WIDEN, None)
    assert _sent(plan) == {"and": [STATE_LEAF, EVERY_CONFIG_OR]}
    assert plan.report.sent == (F.state == "x",)
    assert plan.report.widened == (_EVERY_CONFIG.every,)


def test_widen_is_not_sent_when_the_filter_names_its_field() -> None:
    plan = split(F.config.is_not_null(), SPEC_WITH_WIDEN, None)
    assert _sent(plan) == CONFIG_NOT_NULL_LEAF
    assert plan.report.widened == ()


def test_widen_is_not_reported_when_nothing_is_sent() -> None:
    plan = split(F.local_field == 1, SPEC_WITH_WIDEN, None)
    assert (plan.server, plan.report.widened) == (None, ())


def test_widen_is_sent_when_the_field_is_named_only_inside_an_any() -> None:
    either = F.config.is_not_null() | (F.state == "x")
    plan = split(either, SPEC_WITH_WIDEN, None)
    sent = _sent(plan)
    assert isinstance(sent, dict)
    assert sent["and"][-1] == EVERY_CONFIG_OR
    assert len(sent["and"]) == 2


def test_widen_is_not_sent_when_the_field_is_named_beside_an_any() -> None:
    both = F.config.is_not_null() & ((F.state == "x") | (F.state == "y"))
    plan = split(both, SPEC_WITH_WIDEN, None)
    sent = _sent(plan)
    assert isinstance(sent, dict)
    assert EVERY_CONFIG_OR not in sent["and"]


def test_widen_is_not_sent_without_a_server_filter() -> None:
    assert split(None, SPEC_WITH_WIDEN, None).server is None
    assert split(F.local_field == 1, SPEC_WITH_WIDEN, None).server is None


def test_widen_the_wire_cannot_carry_beside_the_filter_is_refused() -> None:
    spec = dataclasses.replace(
        SPEC_WITH_WIDEN, wire=TreeWire(EDGES_WIRE.ops, max_depth=2)
    )
    with pytest.raises(FilterError, match="'config'"):
        _ = split((F.state == "x") | (F.state == "y"), spec, None)


def test_default_sort_is_sent_and_reported_without_a_caller_sort() -> None:
    plan = split(None, SPEC_WITH_DEFAULT_SORT, None)
    assert [(item.attribute, item.type_) for item in _sort_items(plan)] == [
        ("triggerTime", "DESC")
    ]
    assert plan.report.sort_sent == (S.trigger_time.desc(),)


def test_a_caller_sort_replaces_the_default_sort() -> None:
    plan = split(None, SPEC_WITH_DEFAULT_SORT, None, sort=[S.state.asc()])
    assert [item.attribute for item in _sort_items(plan)] == ["state"]
    assert plan.report.sort_sent == (S.state.asc(),)


def test_an_empty_caller_sort_takes_the_default_sort() -> None:
    plan = split(None, SPEC_WITH_DEFAULT_SORT, None, sort=[])
    assert plan.report.sort_sent == (S.trigger_time.desc(),)


def _sort_items(plan: Split[ApiFilterTree]) -> list[_SortItem]:
    return [item for item in plan.sort_by if isinstance(item, _SortItem)]


class _NamedItem(BaseModel):
    name: str | None
    state: str


def _named_spec(
    *, item_type: type[BaseModel] | None = _NamedItem, ranked: bool = False
) -> FilterSpec[ApiFilterTree]:
    return FilterSpec(
        fields=(
            Field(
                "name",
                Text,
                server("name"),
                server_ops=frozenset({"contains", "not_contains"}),
                negation_keeps_null=True,
            ),
            Field("state", Text, server("state")),
        ),
        wire=EDGES_WIRE,
        item_type=item_type,
        ranked=ranked,
        text_equality_ignores_case=True,
    )


SPEC_WITH_SERVER_OPS = _named_spec()


def test_an_operator_in_server_ops_is_sent() -> None:
    plan = split(F.name.contains("ab"), SPEC_WITH_SERVER_OPS, None)
    assert _sent(plan) == {"field": "name", "operator": "contains", "value": "ab"}
    assert plan.report.sent == (F.name.contains("ab"),)
    assert plan.client is None


@pytest.mark.parametrize(
    ("condition", "matches"),
    [
        (F.name == "ABC", True),
        (F.name != "abc", False),
        (F.name.in_(["x", "Abc"]), True),
        (F.name.is_null(), False),
        (F.name.is_not_null(), True),
    ],
    ids=["eq", "ne", "in", "is_null", "is_not_null"],
)
def test_an_operator_outside_server_ops_is_applied_here(
    condition: Condition,
    matches: bool,  # noqa: FBT001 (a parameter of the test)
) -> None:
    plan = split(condition, SPEC_WITH_SERVER_OPS, None)
    assert plan.server is None
    assert plan.report.local == (condition,)
    assert plan.client is not None
    assert plan.client(_NamedItem(name="abc", state="s")) is matches


def test_a_null_test_outside_server_ops_matches_a_null_item() -> None:
    plan = split(F.name.is_null(), SPEC_WITH_SERVER_OPS, None)
    assert plan.client is not None
    assert plan.client(_NamedItem(name=None, state="s"))


def test_an_any_with_an_operator_outside_server_ops_is_applied_here_whole() -> None:
    either = (F.name == "abc") | (F.state == "s")
    plan = split(either & (F.state == "t"), SPEC_WITH_SERVER_OPS, None)
    assert plan.report.local == (either,)
    assert plan.report.sent == (F.state == "t",)


def test_an_operator_outside_server_ops_is_refused_on_untested_items() -> None:
    with pytest.raises(FilterError, match=r"'name'.*'contains', 'not_contains'"):
        _ = split(F.name == "abc", _named_spec(item_type=None), None)


def test_an_operator_outside_server_ops_is_refused_on_a_ranked_read() -> None:
    with pytest.raises(FilterError, match="ranked"):
        _ = split(F.name == "abc", _named_spec(ranked=True), None)


_FLAT_SPEC = FilterSpec(
    fields=(
        Field("name", Text, server("name"), server_ops=frozenset({"==", "contains"})),
        Field("state", Text, server("state"), ops=frozenset({"=="})),
    ),
    wire=ROUTE_TABLE_WIRE,
    item_type=_NamedItem,
)


@pytest.mark.parametrize("field", ["name", "state"])
def test_an_any_merged_into_an_in_the_vco_does_not_take_is_applied_here(
    field: str,
) -> None:
    either = Condition(field=field, op="==", value="a") | Condition(
        field=field, op="==", value="b"
    )
    plan = split(either, _FLAT_SPEC, None)
    assert (plan.server, plan.report.local) == (None, (either,))
    assert plan.client is not None
    assert plan.client(_NamedItem(name="b", state="b"))


def test_a_sort_given_as_one_key_is_refused_with_its_list_form() -> None:
    with pytest.raises(FilterError, match=r"sort takes a list of keys.*\[S\.score"):
        _ = split(None, _spec(), None, sort=S.score.desc())  # pyright: ignore[reportArgumentType]


def test_a_sort_given_as_text_is_refused_with_the_list_form() -> None:
    with pytest.raises(FilterError, match=r"not the text 'score': give \[S\.<field>"):
        _ = split(None, _spec(), None, sort="score")  # pyright: ignore[reportArgumentType]  # text, not keys


_QUICK_SPEC = dataclasses.replace(
    GetEnterpriseEdges.filterable,
    quick_search=QuickSearch(("name", "serial_number"), "escape"),
)


def test_quick_search_is_escaped_and_reported() -> None:
    plan = split(None, _QUICK_SPEC, None, quick_search="50%_off\\x")
    assert plan.quick_search == "50\\%\\_off\\\\x"
    assert plan.report.quick_search == ("50%_off\\x", ("name", "serial_number"))
    assert report_or_none(plan.report) is not None


def test_quick_search_reaches_the_request() -> None:
    plan = split(None, _QUICK_SPEC, None, quick_search="edge")
    assert plan.request(GetEnterpriseEdges(enterprise_id=1)).quick_search == "edge"


@pytest.mark.parametrize("text", ["", "   "])
def test_blank_quick_search_is_refused(text: str) -> None:
    with pytest.raises(FilterError, match="quick_search"):
        _ = split(None, _QUICK_SPEC, None, quick_search=text)


def test_quick_search_on_a_read_without_it_is_refused() -> None:
    with pytest.raises(FilterError, match="no quick search"):
        _ = split(None, GetEnterpriseAlertsList.filterable, None, quick_search="x")


def test_refuse_literal_refuses_wildcards() -> None:
    spec = dataclasses.replace(
        _QUICK_SPEC, quick_search=QuickSearch(("name",), "refuse")
    )
    with pytest.raises(FilterError, match="wildcard"):
        _ = split(None, spec, None, quick_search="a_b")
    with pytest.raises(FilterError, match="escape"):
        _ = split(None, spec, None, quick_search="a\\b")
    assert split(None, spec, None, quick_search="ab").quick_search == "ab"


def test_native_literal_is_sent_as_given_and_capped() -> None:
    spec = dataclasses.replace(
        _QUICK_SPEC, quick_search=QuickSearch(("name",), "native", max_length=255)
    )
    assert split(None, spec, None, quick_search="a_b").quick_search == "a_b"
    with pytest.raises(FilterError, match="255"):
        _ = split(None, spec, None, quick_search="x" * 256)


def test_a_request_that_sets_quick_search_is_refused() -> None:
    plan = split(None, _QUICK_SPEC, None, quick_search="edge")
    with pytest.raises(FilterError, match="quick_search"):
        _ = plan.request(GetEnterpriseEdges(enterprise_id=1, quick_search="other"))


def test_a_request_that_sets_quick_search_on_a_read_without_it_is_refused() -> None:
    spec = dataclasses.replace(_QUICK_SPEC, quick_search=None)
    plan = split(None, spec, None)
    with pytest.raises(FilterError, match="no quick search"):
        _ = plan.request(GetEnterpriseEdges(enterprise_id=1, quick_search="x"))


def test_a_quick_search_that_is_not_text_is_refused() -> None:
    with pytest.raises(FilterError, match="quick_search"):
        _ = split(None, _QUICK_SPEC, None, quick_search=5)  # pyright: ignore[reportArgumentType]  # not text


def test_quick_search_has_its_own_schema_and_leaves_the_filter_schema_alone() -> None:
    spec = dataclasses.replace(
        _QUICK_SPEC, quick_search=QuickSearch(("name", "serial_number"), "native", 255)
    )
    assert GetEnterpriseAlertsList.filterable.quick_search_schema() is None
    assert spec.quick_search_schema() == {
        "type": "string",
        "minLength": 1,
        "description": "Text to find in name, serial_number",
        "maxLength": 255,
    }
    assert spec.json_schema() == GetEnterpriseEdges.filterable.json_schema()


def test_escaped_quick_search_is_capped_as_sent() -> None:
    spec = dataclasses.replace(
        _QUICK_SPEC, quick_search=QuickSearch(("name",), "escape", max_length=5)
    )
    assert split(None, spec, None, quick_search="abc").quick_search == "abc"
    with pytest.raises(FilterError, match="as sent"):
        _ = split(None, spec, None, quick_search="abc__")


class _RootOnlyItem(BaseModel):
    profile: str = ""
    name: str = ""
    note: str = ""


_ROOT_ONLY_SPEC = FilterSpec(
    (
        Field("profile", Text, server("profile"), root_only=True, item="profile"),
        Field("name", Text, server("name"), item="name"),
        Field("note", Text, client("note")),
    ),
    EDGES_WIRE,
    item_type=_RootOnlyItem,
)


def test_root_only_field_at_the_root_is_sent() -> None:
    plan = split((F.profile == "p") & (F.name == "e"), _ROOT_ONLY_SPEC, None)
    assert plan.server is not None


def test_root_only_field_alone_is_sent() -> None:
    assert split(F.profile == "p", _ROOT_ONLY_SPEC, None).server is not None


def test_root_only_field_in_a_nested_group_is_refused() -> None:
    with pytest.raises(FilterError, match=r"profile.*top level") as error:
        _ = split((F.profile == "p") | (F.name == "e"), _ROOT_ONLY_SPEC, None)
    assert "refuses the call" in str(error.value)


def test_root_only_field_in_a_group_under_the_root_is_refused() -> None:
    nested = (F.name == "e") & ((F.profile == "p") | (F.name == "f"))
    with pytest.raises(FilterError, match=r"profile.*top level"):
        _ = split(nested, _ROOT_ONLY_SPEC, None)


def test_root_only_field_in_a_nested_all_is_flattened_to_the_root() -> None:
    nested = (F.name == "e") & ((F.profile == "p") & (F.name == "f"))
    plan = split(nested, _ROOT_ONLY_SPEC, None)
    assert plan.report.sent == (F.name == "e", F.profile == "p", F.name == "f")
    assert plan.request(GetEnterpriseEdgeList()).model_dump(by_alias=True)[
        "filters"
    ] == {
        "and": [
            {"field": "name", "operator": "is", "value": "e"},
            {"field": "profile", "operator": "is", "value": "p"},
            {"field": "name", "operator": "is", "value": "f"},
        ]
    }


def test_root_only_field_in_a_group_left_to_pyvelo_is_not_refused() -> None:
    group = (F.profile == "p") | (F.note == "n")
    plan = split(group, _ROOT_ONLY_SPEC, None)
    assert plan.server is None
    assert plan.client is not None
