from typing import Final

from pyvelo.client.engine_save import hub_service_facts, hub_services_by_id
from pyvelo.client.hub_services import HubServiceTable
from pyvelo.engine.derive import RowKey, new_row
from pyvelo.engine.facts import Facts, HubServiceFact, SegmentFact
from pyvelo.engine.findings import Finding

BACKHAUL: Final = "deviceSettings:backHaulEdge"
EDGE: Final = "e0e0e0e0-0000-4000-8000-000000000001"
WRAPPER: Final = "f0f0f0f0-0000-4000-8000-000000000002"
CLUSTER: Final = "c0c0c0c0-0000-4000-8000-000000000003"
REFS: Final = {
    "deviceSettings:vpn:edgeHub": [
        {
            "logicalId": WRAPPER.upper(),
            "enterpriseObjectId": 801,
            "segmentObjectId": 501,
            "name": "hub-edge",
            "data": {"logicalId": EDGE},
        }
    ],
    "deviceSettings:vpn:edgeHubCluster": [
        {
            "logicalId": CLUSTER,
            "enterpriseObjectId": 802,
            "segmentObjectId": 501,
            "name": "hub-cluster",
        }
    ],
}


def facts() -> Facts:
    return Facts(
        segments={0: SegmentFact(501, "Global Segment")},
        hub_services=hub_service_facts(HubServiceTable.from_refs(REFS)),
    )


def test_an_edge_hub_row_is_matched_by_the_edges_id_and_a_cluster_row_by_the_clusters():  # noqa: ANN201 (the name pins the identity rule)
    found = facts()
    assert found.hub_services == {
        (501, EDGE): HubServiceFact(801, WRAPPER, "edge", "hub-edge"),
        (501, CLUSTER): HubServiceFact(802, CLUSTER, "cluster", "hub-cluster"),
    }
    assert found.hub_service(0, EDGE.upper()) == WRAPPER
    assert found.hub_service(0, WRAPPER) is None
    assert found.hub_service(0, CLUSTER) == CLUSTER
    assert found.hub_service(3, EDGE) is None


def test_a_backhaul_row_names_the_service_the_entry_holds() -> None:
    found = facts()
    row = new_row(RowKey(BACKHAUL, WRAPPER, 0), 100, 10, found)
    assert row == {
        "configurationId": 100,
        "moduleId": 10,
        "enterpriseObjectId": 801,
        "ref": BACKHAUL,
        "segmentObjectId": 501,
    }
    cluster = new_row(RowKey(BACKHAUL, CLUSTER, 0), 100, 10, found)
    assert isinstance(cluster, dict)
    assert cluster["enterpriseObjectId"] == 802
    edge = new_row(RowKey(BACKHAUL, EDGE, 0), 100, 10, found)
    assert isinstance(edge, Finding)
    assert (edge.rule, edge.data) == (
        "hub_service_missing",
        {"hub": EDGE, "segment": "Global Segment"},
    )


def test_an_edge_hub_row_with_no_data_still_serves_a_backhaul_rule() -> None:
    refs = {
        "deviceSettings:vpn:edgeHub": [
            {"logicalId": WRAPPER, "enterpriseObjectId": 803, "segmentObjectId": 501},
            {"logicalId": WRAPPER, "enterpriseObjectId": 804, "segmentObjectId": 501},
        ]
    }
    table = HubServiceTable.from_refs(refs)
    found = Facts(
        segments={0: SegmentFact(501, "Global Segment")},
        hub_services=hub_service_facts(table),
        hub_services_by_id=hub_services_by_id(table),
    )
    row = new_row(RowKey(BACKHAUL, WRAPPER, 0), 100, 10, found)
    assert isinstance(row, dict)
    assert row["enterpriseObjectId"] == 803
