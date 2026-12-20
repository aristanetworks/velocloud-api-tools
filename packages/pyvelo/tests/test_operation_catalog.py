from collections.abc import Sequence
from dataclasses import replace
from typing import get_origin

import pytest
from pyvelo.client import Paged
from pyvelo.client.catalog import catalog, find
from pyvelo.client.groups.enterprise import EnterpriseGroup
from pyvelo.client.groups.monitoring import MonitoringGroup
from pyvelo.client.schemas.enterprise import EnterpriseServiceBase
from pyvelo.core.entities import relationship
from pyvelo.core.versions import VcoVersionError


def test_edge_reads_describe_their_own_rows_and_capabilities() -> None:
    edges, links, listing = (
        catalog()[f"enterprise.get_enterprise_{name}"]
        for name in ("edges", "edge_links", "edge_list")
    )
    assert edges.method == links.method == "enterprise/getEnterpriseEdges"
    assert edges.attributes.entity == listing.attributes.entity == "edge"
    assert links.attributes.entity == "link"
    assert all(
        read.anchor == "enterprise" and read.capabilities.paged
        for read in (edges, links, listing)
    )
    assert not edges.capabilities.countable
    assert not links.capabilities.countable
    assert listing.capabilities.countable
    assert links.capabilities.expanded
    assert not edges.capabilities.expanded
    assert edges.attributes.audience is None
    assert edges.attributes.idempotent is None
    assert catalog()["edge.get_edge"].anchor == "edge"


def test_shared_endpoints_agree_on_effect_and_availability(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    read = EnterpriseGroup.get_enterprise_edges
    for conflicting, error in (
        (
            replace(read, attributes=replace(read.attributes, effect="delete")),
            ValueError,
        ),
        (
            replace(
                read,
                availability=MonitoringGroup.get_link_degradation_details.availability,
            ),
            VcoVersionError,
        ),
    ):
        monkeypatch.setattr(EnterpriseGroup, "get_enterprise_edges", conflicting)
        with pytest.raises(error):
            _ = catalog.__wrapped__()


def test_verified_entity_relationships() -> None:
    assert relationship("css_site").origin == "derived"
    assert relationship("css_site").parents == ("cloud_security_service", "edge")
    assert relationship("network_service").origin is None
    assert relationship("network_service").parents is None


def test_all_group_members_are_classified() -> None:
    entries = catalog()
    assert len(entries) > 100
    for name, entry in entries.items():
        assert entry.name == name
        assert entry.attributes.topics
        if entry.method is not None:
            assert entry.availability is not None
            assert entry.method.count("/") == 1
            assert entry.method.split("/")[0].isalpha()
            assert entry.method.split("/")[1][0].islower()


def test_helper_metadata_comes_from_the_operation_it_shapes() -> None:
    route = catalog()["enterprise.get_enterprise_route_table"]
    assert route.anchor == "enterprise"
    assert route.layer == "shaped"
    assert route.tags == {"pm_health"}
    assert route.capabilities.filterable
    assert route.capabilities.reported
    rows = catalog()["configuration.get_configuration_rows"]
    assert rows.attributes.entity == "module"
    assert rows.cardinality == "many"
    assert rows.layer == "shaped"
    assert rows.anchor == "profile"
    logs = catalog()["firewall.get_firewall_logs"]
    assert logs.mode == "lazy"
    assert logs.capabilities.paged
    assert logs.capabilities.filterable
    assert not logs.capabilities.resumable
    assert logs.cardinality == "many"
    assert catalog()["event.stream_events"].mode == "streaming"


def test_scope_and_subject_are_independent() -> None:
    entries = catalog()
    assert entries["edge.enable_edge_hub"].anchor == "edge"
    assert entries["monitoring.get_enterprise_edge_link_status"].anchor == "enterprise"
    assert entries["metrics.get_edge_app_link_metrics"].anchor == "edge"
    assert entries[
        "enterprise_proxy.get_enterprise_proxy_gateways"
    ].attributes.topics == {"partner", "platform"}
    assert entries["edge.delete_edge"].attributes.destructive
    assert entries["configuration.write_module"].attributes.effect == "update"
    assert entries["execute_vco_api"].attributes.effect == "dynamic"


def test_filters_select_independent_semantic_and_derived_fields() -> None:
    reads = find(entity="edge", effect="read", paged=True, public=True)
    assert catalog()["enterprise.get_enterprise_edges"] in reads
    assert catalog()["edge.get_edge"] not in reads
    assert catalog()["enterprise.get_enterprise_edge_links"] not in reads
    counted = find(countable=True)
    assert catalog()["enterprise.get_enterprise_edge_list"] in counted
    assert all(entry.capabilities.countable for entry in counted)


@pytest.mark.parametrize("layer", ["edge", "profile"])
def test_a_module_list_has_many_rows(layer: str) -> None:
    assert (
        catalog()[f"configuration.get_{layer}_configuration_modules"].cardinality
        == "many"
    )


def test_catalog_resolves_helper_result_types() -> None:
    assert get_origin(catalog()["firewall.get_firewall_logs"].result) is Paged
    assert (
        get_origin(catalog()["diagnostic_bundle.get_diagnostic_bundles"].result)
        is Sequence
    )
    assert catalog()["edge.get_edge"].relationship.origin is None


@pytest.mark.parametrize(
    "name",
    [
        "get_link_insights_overview",
        "get_link_flap_summary",
        "get_link_degradation_summary",
    ],
)
def test_link_summaries_report_filters_on_a_single_answer(name: str) -> None:
    operation = catalog()["monitoring." + name]
    assert operation.cardinality == "summary"
    assert operation.capabilities.filterable
    assert operation.capabilities.reported
    assert not operation.capabilities.sortable
    assert not operation.capabilities.paged


def test_handled_calls_describe_the_result_the_caller_receives() -> None:
    assert catalog()["edge.disable_edge_hub"].result is type(None)
    assert catalog()["edge.delete_edge"].result is type(None)


def test_nullable_service_calls_include_the_empty_answer() -> None:
    assert catalog()["edge.disable_edge_backhaul"].result == (
        EnterpriseServiceBase | None
    )


def test_find_distinguishes_summary_results_from_reported_rows() -> None:
    overview = catalog()["monitoring.get_link_insights_overview"]
    summaries = find(
        shape="reported", cardinality="summary", mode="awaited", layer="shaped"
    )
    assert overview in summaries
    assert catalog()["metrics.get_edge_app_metrics"] not in summaries
    assert catalog()["event.stream_events"] in find(
        mode="streaming", layer="composite", cardinality="many"
    )
    assert overview not in find(layer="wire")
    assert overview not in find(shape="list")
    assert overview not in find(mode="lazy")
    route = catalog()["enterprise.get_enterprise_route_table"]
    assert route in find(tag="pm_health", time="now")
    assert route not in find(time="bucketed")
    assert route not in find(tag="security")
