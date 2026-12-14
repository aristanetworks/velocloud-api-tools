from pyvelo.client.schemas.enterprise import GetEnterpriseEdges
from pyvelo.client.schemas.metrics import GetEdgeFlowVisibilityMetrics


class TestPageSize:
    def test_page_no_larger_than_the_cap_or_the_method_allows(self) -> None:
        assert GetEnterpriseEdges.page_size_for(7) == 7
        assert GetEnterpriseEdges.page_size_for(10_000) == 2000
        assert GetEnterpriseEdges.page_size_for(None) == 2000
        assert GetEnterpriseEdges.page_size_for(0) == 1

    def test_flow_visibility_serves_larger_pages(self) -> None:
        assert GetEdgeFlowVisibilityMetrics.page_size_for(None) == 60_000
