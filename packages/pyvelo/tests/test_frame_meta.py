import json
from datetime import UTC, datetime, timedelta, timezone

import polars as pl
import pytest
from pydantic import BaseModel, ValidationError
from pyvelo.client.enums.metrics import BasicMetricViewBy
from pyvelo.core import ApiInterval
from pyvelo.core.filters import F, S
from pyvelo.frames import (
    FRAME_FORMAT,
    ColumnMeta,
    Display,
    Facets,
    FrameMeta,
    Source,
    Vantage,
    id_columns,
    source_params,
)
from pyvelo.frames._firewall import NAME as FIREWALL_NAME
from pyvelo.frames._inventory import SITE_ID
from pyvelo.frames.meta import (
    ENTITY_KEYS,
    IRREGULAR,
    PEER_KINDS,
    PRUNED,
    AppliedFilter,
)

T0 = datetime(2026, 1, 1, tzinfo=UTC)
T1 = datetime(2026, 1, 2, tzinfo=UTC)
SOURCE = Source(method="monitoring/getX", params={"a": 1})


def _col(name: str, role: str = "attribute", **kw: object) -> ColumnMeta:
    return ColumnMeta.model_validate({"name": name, "role": role, **kw})


def _meta(**kw: object) -> FrameMeta:
    base: dict[str, object] = {
        "kind": "snapshot",
        "entity": "edge",
        "grain": ["edge_id"],
        "as_of": T1,
        "source": SOURCE,
        "columns": [_col("edge_id", "id", agg="none")],
    }
    return FrameMeta.model_validate(base | kw)


def _series(**kw: object) -> FrameMeta:
    base: dict[str, object] = {
        "kind": "series",
        "grain": ["edge_id", "ts"],
        "as_of": None,
        "interval_start": T0,
        "interval_end": T1,
        "bucket_s": 300,
        "columns": [_col("edge_id", "id"), _col("ts", "time")],
    }
    return _meta(**(base | kw))


def test_plain_measure_metric_defaults_to_its_name() -> None:
    c = ColumnMeta(name="bytes_rx", role="measure", unit="bytes", agg="sum")
    assert c.metric == "bytes_rx"
    assert c.facets.model_dump() == {}


def test_rate_cannot_sum() -> None:
    with pytest.raises(ValidationError):
        ColumnMeta(name="latency_ms", role="measure", unit="ms", agg="sum")


def test_duration_may_sum() -> None:
    assert ColumnMeta(name="up_s", role="measure", unit="s", agg="sum").agg == "sum"


def test_p95_cannot_roll_up() -> None:
    with pytest.raises(ValidationError):
        ColumnMeta(name="q", role="measure", stat="p95", agg="mean")


def test_vantage_needs_exactly_one_of_id_and_column() -> None:
    with pytest.raises(ValidationError):
        Vantage(entity="edge", id=5, column="edge_id")
    with pytest.raises(ValidationError):
        Vantage(entity="edge")
    assert Vantage(entity="edge", id=5).id == 5


def test_snapshot_kind_rules() -> None:
    assert _meta().kind == "snapshot"
    with pytest.raises(ValidationError):
        _meta(interval_start=T0, interval_end=T1)
    with pytest.raises(ValidationError):
        _meta(as_of=None)
    with pytest.raises(ValidationError):
        _meta(
            grain=["edge_id", "ts"],
            columns=[_col("edge_id", "id"), _col("ts", "time")],
        )


def test_series_kind_rules() -> None:
    assert _series().bucket_s == 300
    with pytest.raises(ValidationError):
        _series(grain=["edge_id"])
    with pytest.raises(ValidationError):
        _series(bucket_s=None)
    assert _series(bucket_s=None, warnings=["irregular"]).bucket_s is None


def test_totals_and_events_kind_rules() -> None:
    totals = _meta(
        kind="totals", as_of=None, interval_start=T0, interval_end=T1, grain=["edge_id"]
    )
    assert totals.kind == "totals"
    with pytest.raises(ValidationError):
        _meta(kind="totals", as_of=None, interval_start=T0, interval_end=T1, bucket_s=5)
    events = _meta(
        kind="events",
        entity="event",
        as_of=None,
        interval_start=T0,
        interval_end=T1,
        grain=["event_logical_id"],
        columns=[_col("event_logical_id", "label"), _col("ts", "time")],
    )
    assert events.grain == ["event_logical_id"]
    with pytest.raises(ValidationError):
        _meta(
            kind="events",
            as_of=None,
            interval_start=T0,
            interval_end=T1,
            grain=["edge_id"],
            columns=[_col("edge_id", "id"), _col("ts", "time")],
        )


def test_directed_column_requires_vantage() -> None:
    directed = _col(
        "bytes_rx", "measure", unit="bytes", agg="sum", facets={"direction": "rx"}
    )
    columns = [_col("edge_id", "id"), directed]
    with pytest.raises(ValidationError):
        _meta(columns=columns)
    assert _meta(columns=columns, vantage=Vantage(entity="edge", id=1)).vantage


def test_vantage_column_must_name_a_column() -> None:
    with pytest.raises(ValidationError):
        _meta(vantage=Vantage(entity="edge", column="nope"))
    assert _meta(vantage=Vantage(entity="edge", column="edge_id")).vantage


def test_grain_must_name_columns() -> None:
    with pytest.raises(ValidationError):
        _meta(grain=["edge_id", "missing"])


def test_column_names_unique() -> None:
    with pytest.raises(ValidationError):
        _meta(columns=[_col("edge_id", "id"), _col("edge_id", "id")])


def test_datetimes_become_utc() -> None:
    m = _meta(as_of=datetime(2026, 1, 1, 5, tzinfo=timezone(timedelta(hours=5))))
    assert m.as_of == datetime(2026, 1, 1, 0, tzinfo=UTC)
    assert m.as_of is not None
    assert m.as_of.tzinfo == UTC


def test_json_round_trip() -> None:
    m = _series(
        entity="link",
        vantage=Vantage(entity="edge", id=7, name="e7"),
        others={"avg": 1.5, "n": [1, None]},
        warnings=["w"],
        columns=[
            _col("edge_id", "id"),
            _col("ts", "time"),
            _col(
                "loss_pct_rx",
                "measure",
                unit="pct",
                agg="mean",
                weight_by="packets_rx",
                metric="loss_pct",
                facets=Facets(direction="rx", stage="after"),
                defined_at=["edge_id"],
                description="d",
            ),
        ],
    )
    text = m.model_dump_json()
    assert json.loads(text)["format"] == "pyvelo.frame/1" == FRAME_FORMAT
    assert FrameMeta.model_validate_json(text) == m


def test_column_lookup() -> None:
    assert _meta().column("edge_id").role == "id"
    with pytest.raises(KeyError):
        _meta().column("nope")


def test_pruned_drops_grain_and_keeps_order() -> None:
    m = _meta(
        grain=["enterprise_id", "edge_id"],
        columns=[
            _col("enterprise_id", "id"),
            _col("edge_id", "id"),
            _col("edge_name", "label"),
        ],
    )
    p = m.pruned(["edge_name", "edge_id"])
    assert [c.name for c in p.columns] == ["edge_name", "edge_id"]
    assert p.grain == []
    assert any(w.startswith("grain dropped") for w in p.warnings)
    assert p.warnings.count("pruned") == 1
    assert p.pruned(["edge_id"]).warnings.count("pruned") == 1
    assert FrameMeta.model_validate_json(p.model_dump_json()) == p


def test_pruned_series_without_ts_round_trips() -> None:
    p = _series().pruned(["edge_id"])
    assert p.grain == []
    assert FrameMeta.model_validate_json(p.model_dump_json()) == p


def test_pruned_drops_defined_at_and_vantage() -> None:
    m = _meta(
        grain=["edge_id"],
        vantage=Vantage(entity="edge", column="edge_id"),
        columns=[
            _col("edge_id", "id"),
            _col("up", "measure", defined_at=["edge_id"]),
            _col("other", "attribute"),
        ],
    )
    p = m.pruned(["up", "other"])
    assert p.column("up").defined_at is None
    assert p.vantage is None
    assert FrameMeta.model_validate_json(p.model_dump_json()) == p


def test_source_params_are_json() -> None:
    params = source_params(
        interval=ApiInterval(start=T0),
        view_by=BasicMetricViewBy.APPLICATION,
        edge_ids=None,
    )
    assert isinstance(params["interval"], dict)
    assert isinstance(params["interval"]["start"], str)
    assert isinstance(params["view_by"], str)
    assert params["edge_ids"] is None
    json.dumps(params)


def test_interval_kinds_need_both_ends() -> None:
    with pytest.raises(ValidationError):
        _series(interval_end=None)
    with pytest.raises(ValidationError):
        _meta(kind="totals", as_of=None, interval_start=T0, interval_end=None)
    with pytest.raises(ValidationError):
        _meta(interval_end=T1)


def test_pruned_refuses_duplicate_names() -> None:
    with pytest.raises(ValueError, match="unique"):
        _series().pruned(["edge_id", "edge_id"])


def test_irregular_warning_matches_by_equality() -> None:
    assert _series(bucket_s=None, warnings=[IRREGULAR]).bucket_s is None
    with pytest.raises(ValidationError):
        _series(bucket_s=None, warnings=["not irregular at all"])


def test_pruned_constant_marks_pruned_frames() -> None:
    assert _series().pruned(["edge_id"]).warnings == [
        "grain dropped: ts",
        PRUNED,
    ]


def test_column_meta_is_hashable_and_its_facets_frozen() -> None:
    c = _col("bytes_rx", "measure", unit="bytes", facets={"direction": "rx"})
    assert hash(c) == hash(c.model_copy())
    with pytest.raises(ValidationError):
        c.facets.direction = "tx"  # pyright: ignore[reportAttributeAccessIssue]  # frozen on purpose
    assert c.facets.direction == "rx"


@pytest.mark.parametrize(
    "model", [FrameMeta, ColumnMeta, Display, Vantage, Source, Facets, AppliedFilter]
)
def test_every_field_is_described(model: type[BaseModel]) -> None:
    undescribed = [n for n, f in model.model_fields.items() if not f.description]
    assert undescribed == []
    schema = model.model_json_schema()
    assert all(p.get("description") for p in schema["properties"].values())


IDS = [
    id_columns.ENTERPRISE_ID,
    id_columns.EDGE_ID,
    id_columns.GATEWAY_ID,
    id_columns.LINK_ID,
    id_columns.SEGMENT_ID,
    id_columns.APP_ID,
    id_columns.EVENT_ID,
    id_columns.APP_CATEGORY_ID,
]
LABELS = [
    id_columns.ENTERPRISE_NAME,
    id_columns.EDGE_NAME,
    id_columns.EDGE_LOGICAL_ID,
    id_columns.EVENT_LOGICAL_ID,
    id_columns.LINK_NAME,
    id_columns.LINK_LOGICAL_ID,
    id_columns.INTERFACE,
    id_columns.INTERFACE_NAME,
    id_columns.ISP,
    id_columns.SEGMENT_NAME,
    id_columns.GATEWAY_LOGICAL_ID,
    id_columns.SEGMENT_LOGICAL_ID,
    id_columns.APP_NAME,
    id_columns.APP_CATEGORY,
    id_columns.PEER_NAME,
    id_columns.PEER_LOGICAL_ID,
    id_columns.SRC_LINK_LOGICAL_ID,
    id_columns.SRC_LINK_NAME,
    id_columns.SRC_INTERFACE_NAME,
    id_columns.DST_LINK_LOGICAL_ID,
    id_columns.DST_LINK_NAME,
    id_columns.DST_INTERFACE_NAME,
    id_columns.NSD_LOGICAL_ID,
    id_columns.NSD_PUBLIC_IP,
    id_columns.GATEWAY_IP,
    id_columns.EDGE_IP,
    id_columns.SOURCE_IP,
    id_columns.SOURCE_MAC,
    id_columns.DEST_IP,
    id_columns.DEST_FQDN,
    id_columns.DEST_DOMAIN,
]


def test_identity_columns_have_spec_types_and_roles() -> None:
    for col in IDS:
        assert col.dtype == pl.Int64
        assert col.meta.role == "id"
        assert col.meta.agg == "none"
    for col in LABELS:
        assert col.dtype == pl.Utf8
        assert col.meta.role == "label"
        assert col.meta.agg == "none"
    for col in [*IDS, *LABELS]:
        assert col.meta.description


def test_entity_keys_name_declared_identity_columns() -> None:
    names = {
        c.name for c in [*IDS, *LABELS, id_columns.DEST_PORT, SITE_ID, FIREWALL_NAME]
    } | {"profile_id"}
    assert id_columns.DEST_PORT.dtype == pl.Int64
    assert id_columns.DEST_PORT.meta.role == "dimension"
    assert ENTITY_KEYS["path"] == (
        "enterprise_id",
        "edge_id",
        "peer_logical_id",
        "src_link_logical_id",
        "dst_link_logical_id",
    )
    assert ENTITY_KEYS["event"] == ("event_logical_id",)
    for keys in ENTITY_KEYS.values():
        assert set(keys) <= names


def test_applied_filter_records_sort_placement() -> None:
    applied = AppliedFilter(
        sent=[], sort_sent=[S.isp.desc()], sort_local=[S.current_state.asc()]
    )

    dumped = applied.model_dump(mode="json")

    assert dumped["sort_sent"] == [{"field": "isp", "dir": "desc"}]
    assert dumped["sort_local"] == [{"field": "current_state", "dir": "asc"}]
    assert AppliedFilter.model_validate_json(applied.model_dump_json()) == applied


def test_applied_filter_carries_the_widenings_sent() -> None:
    widened = AppliedFilter(
        sent=[F.subnet == "10.0.0.0/24"], widened=[F.ip_version.in_(["IPv4", "IPv6"])]
    )
    exact = AppliedFilter(sent=[F.ip_version == "IPv6"])
    assert widened.model_dump(mode="json")["widened"] == [
        {"field": "ip_version", "op": "in", "value": ["IPv4", "IPv6"]}
    ]
    assert AppliedFilter.model_validate_json(widened.model_dump_json()) == widened
    assert "widened" not in exact.model_dump(mode="json")


def test_column_display_round_trips_through_json() -> None:
    column = ColumnMeta(name="edge_id", role="id", display=Display(name="Edge ID"))
    assert ColumnMeta.model_validate_json(column.model_dump_json()) == column


def test_column_json_without_display_parses() -> None:
    column = ColumnMeta.model_validate_json('{"name": "edge_id", "role": "id"}')
    assert column.display is None


def test_column_refers_to_round_trips_through_json() -> None:
    column = ColumnMeta(name="site_id", role="id", refers_to="site")
    dumped = column.model_dump(mode="json")
    assert dumped["refers_to"] == "site"
    assert ColumnMeta.model_validate_json(column.model_dump_json()) == column


def test_column_without_refers_to_dumps_null_and_parses_without_it() -> None:
    column = ColumnMeta.model_validate_json('{"name": "edge_id", "role": "id"}')
    assert column.refers_to is None
    assert column.model_dump(mode="json")["refers_to"] is None


def test_column_refers_to_refuses_an_unknown_entity() -> None:
    with pytest.raises(ValidationError):
        ColumnMeta.model_validate(
            {"name": "edge_id", "role": "id", "refers_to": "router"}
        )


def test_frame_entity_refuses_an_unknown_entity() -> None:
    with pytest.raises(ValidationError):
        _meta(entity="firewall log entry")


def test_every_entity_has_keys_and_peer_kinds_are_entities() -> None:
    assert ENTITY_KEYS["profile"] == ("enterprise_id", "profile_id")
    assert ENTITY_KEYS["site"] == ("enterprise_id", "site_id")
    assert ENTITY_KEYS["nsd"] == ("enterprise_id", "nsd_logical_id")
    assert PEER_KINDS == {"peer": ("edge", "gateway")}
    for kinds in PEER_KINDS.values():
        assert set(kinds) <= ENTITY_KEYS.keys()
