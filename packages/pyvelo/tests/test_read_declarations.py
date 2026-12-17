import inspect
import typing
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from typing import get_args

import pytest
from pydantic import BaseModel
from pyvelo.client.filters.spec import Field, FilterSpec, IdOf, Number, client
from pyvelo.client.filters.wire import LINK_INSIGHTS_WIRE
from pyvelo.client.method_classes import READ_METHODS
from pyvelo.client.schemas.firewall_log import FIREWALL_LOG_RESOURCE
from pyvelo.frames.columns import Col, Output, declared_frame
from pyvelo.frames.declarations import (
    AnyReadDecl,
    ByPresence,
    ByValue,
    Calls,
    EntityFilter,
    FrameDeclarationError,
    ReadDecl,
    declaration_of,
    declared,
    entity_filters,
)
from pyvelo.frames.frame import Frame
from pyvelo.frames.id_columns import EDGE_ID, ENTERPRISE_ID
from pyvelo.frames.meta import Source
from pyvelo.frames.reader import READS, FrameReader

UNDECLARED = {
    "collect_configurations": "its frame has no metadata; it stays undeclared",
}
PUBLIC_READS = sorted(
    name
    for name, _ in inspect.getmembers(FrameReader, inspect.isfunction)
    if not name.startswith("_")
)
DECLARED_READS = [name for name in PUBLIC_READS if name not in UNDECLARED]


def _parameters(name: str) -> dict[str, inspect.Parameter]:
    return dict(inspect.signature(getattr(FrameReader, name)).parameters)


def _enum_of(name: str, argument: str) -> type[StrEnum]:
    hints = typing.get_type_hints(getattr(FrameReader, name))
    annotation = hints[argument]
    members = [annotation, *get_args(annotation)]
    return next(m for m in members if isinstance(m, type) and issubclass(m, StrEnum))


def test_every_public_read_but_the_listed_ones_is_declared() -> None:
    declared_names = {
        name for name in PUBLIC_READS if declaration_of(getattr(FrameReader, name))
    }
    assert declared_names == set(DECLARED_READS)
    assert set(UNDECLARED) <= set(PUBLIC_READS)


def test_reads_lists_every_declared_read() -> None:
    assert sorted(READS) == DECLARED_READS
    for name in DECLARED_READS:
        assert READS[name] is declaration_of(getattr(FrameReader, name))


def test_declaring_keeps_the_signature() -> None:
    method = FrameReader.get_edge_flow_metrics
    assert list(inspect.signature(method).parameters)[:4] == [
        "self",
        "edge_id",
        "interval",
        "group_by",
    ]
    assert "return" in typing.get_type_hints(method)


@pytest.mark.parametrize("name", DECLARED_READS)
def test_every_declared_call_is_a_vco_read(name: str) -> None:
    search = f"search/{FIREWALL_LOG_RESOURCE}"
    for method in READS[name].calls.methods:
        assert method in READ_METHODS or method == search, method


@pytest.mark.parametrize("name", DECLARED_READS)
def test_the_arguments_a_declaration_names_are_parameters(name: str) -> None:
    decl = READS[name]
    parameters = _parameters(name)
    assert set(decl.picked_by) <= set(parameters)
    if decl.variants_by is not None:
        assert decl.variants_by.argument in parameters


@pytest.mark.parametrize(
    "name",
    [n for n in DECLARED_READS if isinstance(READS[n].variants_by, ByValue)],
)
def test_a_variant_per_member_of_the_argument_enum(name: str) -> None:
    decl = READS[name]
    assert isinstance(decl.variants_by, ByValue)
    enum = _enum_of(name, decl.variants_by.argument)
    assert set(decl.variants) == set(enum)


def test_the_nsd_read_varies_with_whether_an_edge_is_given() -> None:
    decl = READS["get_nsd_tunnel_metrics"]
    assert decl.variants_by == ByPresence("edge_id")
    arguments = {"edge_id": 7}
    given = decl.output_for(arguments)
    absent = decl.output_for({"edge_id": None})
    assert "edge_id" in {c.name for c in given.columns}
    assert "edge_id" not in {c.name for c in absent.columns}


def _filter(name: str, field: str) -> list[EntityFilter]:
    return [f for f in entity_filters(READS[name]) if f.field == field]


def test_an_event_edge_filter_sends_its_in_to_the_vco() -> None:
    assert _filter("collect_events", "edge_id") == [
        EntityFilter("edge_id", "edge", "vco", None)
    ]


def test_an_enterprise_flow_edge_filter_names_the_edge() -> None:
    assert _filter("get_enterprise_flow_metrics", "edge_id") == [
        EntityFilter("edge_id", "edge", "vco", None)
    ]
    assert _filter("get_enterprise_flow_metrics", "app_id") == [
        EntityFilter("app_id", "app", "vco", None)
    ]


@pytest.mark.parametrize(
    "name",
    [
        "get_link_insights_overview",
        "get_link_degradation_summary",
        "get_link_flap_series",
        "collect_link_degradation_details",
    ],
)
def test_link_insights_reads_filter_by_edge_and_link(name: str) -> None:
    assert _filter(name, "edge_id") == [EntityFilter("edge_id", "edge", "vco", None)]
    assert _filter(name, "link_id") == [EntityFilter("link_id", "link", "vco", None)]


def test_a_firewall_log_edge_filter_is_tested_here_in_either_reply_form() -> None:
    assert _filter("collect_firewall_logs", "edge_logical_id") == [
        EntityFilter("edge_logical_id", "edge", "pyvelo", "hit"),
        EntityFilter("edge_logical_id", "edge", "pyvelo", "row"),
    ]


def _id_filtered_variants(decl: AnyReadDecl) -> set[object]:
    filters = decl.filters
    if filters is None:
        return set()
    specs = filters.items() if isinstance(filters, Mapping) else [(None, filters)]
    return {
        key for key, spec in specs if any(isinstance(f.type, IdOf) for f in spec.fields)
    }


def _id_filter_lookup_variants(decl: AnyReadDecl) -> set[object]:
    found: set[object] = set()
    for lookup in decl.lookups:
        if lookup.when == "id_filter":
            found |= {None} if lookup.variants is None else set(lookup.variants)
    return found


@pytest.mark.parametrize(
    "name",
    [n for n in DECLARED_READS if READS[n].filters is not None],
)
def test_an_id_filter_lookup_is_listed_where_a_filter_takes_ids(name: str) -> None:
    decl = READS[name]
    loads_always = any(
        lookup.names == "edges_links"
        and lookup.when == "always"
        and not lookup.variants
        for lookup in decl.lookups
    )
    expected = set() if loads_always else _id_filtered_variants(decl)
    assert _id_filter_lookup_variants(decl) == expected


def test_a_read_without_filters_has_no_entity_filters() -> None:
    assert entity_filters(READS["get_edge_link_metrics"]) == ()


EDGES = Output("edge", (ENTERPRISE_ID, EDGE_ID))
UNNAMED_EDGE_ID = Col(
    EDGE_ID.meta.model_copy(update={"refers_to": None}), EDGE_ID.dtype
)


class _EdgeItem(BaseModel):
    edge_id: int


@pytest.mark.parametrize(
    "spec",
    [
        FilterSpec(
            fields=(Field("edge_id", Number, client("edge_id")),),
            wire=LINK_INSIGHTS_WIRE,
        ),
        FilterSpec(
            fields=(Field("edge_id", Number, client("edge_id")),),
            wire=LINK_INSIGHTS_WIRE,
            item_type=_EdgeItem,
            ranked=True,
        ),
    ],
    ids=["no_item_type", "ranked"],
)
def test_an_in_that_pyvelo_would_test_is_refused_where_split_refuses_it(
    spec: FilterSpec[object],
) -> None:
    decl = ReadDecl(kind="snapshot", output=EDGES, filters=spec, calls=Calls((), "one"))
    assert entity_filters(decl) == (EntityFilter("edge_id", "edge", "refused", None),)


def _snapshot() -> Frame:
    return declared_frame(
        [{"enterprise_id": 1, "edge_id": 2}],
        EDGES.columns,
        kind="snapshot",
        entity="edge",
        grain=["enterprise_id", "edge_id"],
        as_of=datetime(2026, 1, 1, tzinfo=UTC),
        source=Source(method="read", params={}),
    )


def _decl(output: Output, *, kind: typing.Literal["snapshot", "totals"]) -> ReadDecl:
    return ReadDecl(kind=kind, output=output, calls=Calls((), "one"))


async def _read(decl: ReadDecl) -> Frame:
    @declared(decl)
    async def read() -> Frame:
        return _snapshot()

    return await read()


async def test_a_frame_that_fits_its_declaration_is_returned() -> None:
    frame = await _read(_decl(EDGES, kind="snapshot"))
    assert frame.columns == ["enterprise_id", "edge_id"]


@pytest.mark.parametrize(
    ("decl", "problem"),
    [
        (_decl(EDGES, kind="totals"), "kind snapshot, declared totals"),
        (_decl(Output("link", EDGES.columns), kind="snapshot"), "entity edge"),
        (_decl(Output("edge", (ENTERPRISE_ID,)), kind="snapshot"), "not declared"),
        (
            _decl(Output("edge", (ENTERPRISE_ID, UNNAMED_EDGE_ID)), kind="snapshot"),
            "column edge_id refers to edge, declared None",
        ),
    ],
)
async def test_a_frame_that_breaks_its_declaration_raises(
    decl: ReadDecl, problem: str
) -> None:
    with pytest.raises(FrameDeclarationError, match=f"read: .*{problem}"):
        _ = await _read(decl)


class _Pick(StrEnum):
    EDGE = "edge"
    ENTERPRISE = "enterprise"


def test_a_variant_is_picked_by_value_or_default() -> None:
    decl = ReadDecl(
        kind="snapshot",
        variants_by=ByValue("view", when_none=_Pick.EDGE),
        output={_Pick.EDGE: EDGES, _Pick.ENTERPRISE: Output("enterprise", ())},
        calls=Calls((), "one"),
    )
    assert decl.variant({"view": "enterprise"}) is _Pick.ENTERPRISE
    assert decl.variant({"view": None}) is _Pick.EDGE
    with pytest.raises(FrameDeclarationError, match="not a variant"):
        _ = decl.variant({"view": "gateway"})


def test_a_declaration_whose_variants_do_not_fit_is_refused() -> None:
    with pytest.raises(ValueError, match="do not fit"):
        _ = ReadDecl(
            kind="snapshot",
            variants_by=ByValue("view"),
            output=EDGES,
            calls=Calls((), "one"),
        )


def test_a_declaration_picking_an_undeclared_column_is_refused() -> None:
    with pytest.raises(ValueError, match="picks undeclared columns"):
        _ = ReadDecl(
            kind="snapshot",
            output=Output("edge", (ENTERPRISE_ID,)),
            picked_by={"metrics": (EDGE_ID,)},
            calls=Calls((), "one"),
        )
