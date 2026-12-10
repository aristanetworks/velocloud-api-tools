from collections.abc import Callable, Collection
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import IntEnum, StrEnum
from types import SimpleNamespace

import pytest
from pydantic import MISSING, BaseModel
from pyvelo.client import FilterError
from pyvelo.client.filters import translate as translate_module
from pyvelo.client.filters.spec import (
    Date,
    EnumOf,
    Field,
    FilterSpec,
    IdOf,
    Number,
    Text,
    client,
    param,
    server,
)
from pyvelo.client.filters.translate import FilterReport, Split, sort_split, split
from pyvelo.client.filters.wire import LINK_INSIGHTS_WIRE, TreeWire
from pyvelo.core.base import ApiFilterTree
from pyvelo.core.filters import Condition, F, S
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
    keys, key, report = sort_split([S.name.asc(), S.score.desc()], _spec())
    assert keys == [("edgeName", "ASC")]
    assert key is not None
    items = [
        _item(name="b", score=1),
        _item(name="a", score=1),
        _item(name="a", score=2),
    ]
    ordered = sorted(items, key=key)
    assert [(i.name, i.stats.score) for i in ordered] == [("a", 2), ("a", 1), ("b", 1)]
    assert report.sort_sent == (S.name.asc(),)
    assert report.sort_local == (S.score.desc(),)


def test_sort_over_max_keys_spills_to_client() -> None:
    keys, key, report = sort_split([S.name.asc(), S.isp.desc()], _spec())
    assert keys == [("edgeName", "ASC")]
    assert key is not None
    assert report.sort_local == (S.isp.desc(),)
    keys, key, _ = sort_split([S.name.asc(), S.isp.desc()], _spec(max_sort_keys=2))
    assert keys == [("edgeName", "ASC"), ("isp", "DESC")]
    assert key is None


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
    spec = FilterSpec(
        fields=(Field("score", Number, client("stats.score")),),
        wire=LINK_INSIGHTS_WIRE,
        item_type=_Row,
    )
    assert spec.field("score").item_path == "stats.score"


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
    spec = FilterSpec(
        fields=_spec().fields,
        wire=TreeWire(LINK_INSIGHTS_WIRE.ops, max_depth=2),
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


def test_date_condition_parses_its_value_once(monkeypatch: pytest.MonkeyPatch) -> None:
    spec = FilterSpec(
        fields=(Field("updated", Date, client("updated")),), wire=LINK_INSIGHTS_WIRE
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
