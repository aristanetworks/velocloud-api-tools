"""Tests for edge filter auto-wrapping and typed validation on GetEnterpriseEdges.

The VCO /portal/ backend rejects bare single-filter payloads with
``filters.and is not iterable`` — it requires a top-level and/or group.
EdgeGroupFilters auto-wraps bare filters via a BeforeValidator so callers
can stay concise without leaking the backend's wire requirement.
"""

from pydantic import MISSING
from pyvelo.client.enums.edge import (
    ActivationState,
    EdgeServiceState,
    EdgeState,
    HaState,
)
from pyvelo.client.schemas.edge_filters import (
    EdgeActivationStateFilter,
    EdgeFiltersAnd,
    EdgeFiltersOr,
    EdgeHaStateFilter,
    EdgeStateFilter,
    EdgeStringValueFilter,
    edge_filters,
    service_state_in,
)
from pyvelo.client.schemas.enterprise import (
    GetEnterpriseEdgeList,
    GetEnterpriseEdges,
    GetEnterpriseEdgesItem,
)
from pyvelo.client.schemas.metrics import GetEdgeFlowVisibilityMetrics

from ._type_support import require_present


class TestEdgeGroupFiltersBareWrap:
    def test_bare_dict_is_wrapped_into_and(self) -> None:
        req = GetEnterpriseEdges.model_validate(
            {"filters": {"field": "edgeState", "operator": "is", "value": "CONNECTED"}}
        )
        assert isinstance(req.filters, EdgeFiltersAnd)
        assert len(req.filters.and_) == 1
        assert isinstance(req.filters.and_[0], EdgeStateFilter)
        assert req.filters.and_[0].field == "edgeState"
        assert req.filters.and_[0].operator == "is"
        assert req.filters.and_[0].value == "CONNECTED"

    def test_bare_dict_with_field_alias_is_wrapped(self) -> None:
        req = GetEnterpriseEdges.model_validate(
            {"filters": {"fieldName": "edgeState", "op": "is", "value": "CONNECTED"}}
        )
        assert isinstance(req.filters, EdgeFiltersAnd)
        assert isinstance(req.filters.and_[0], EdgeStateFilter)
        assert req.filters.and_[0].field == "edgeState"

    def test_bare_filter_instance_is_wrapped(self) -> None:
        req = GetEnterpriseEdges.model_validate(
            {
                "filters": EdgeStateFilter.model_validate(
                    {"field": "edgeState", "operator": "is", "value": "CONNECTED"}
                )
            }
        )
        assert isinstance(req.filters, EdgeFiltersAnd)
        assert isinstance(req.filters.and_[0], EdgeStateFilter)
        assert req.filters.and_[0].field == "edgeState"

    def test_and_group_passes_through(self) -> None:
        req = GetEnterpriseEdges.model_validate(
            {
                "filters": {
                    "and": [
                        {"field": "edgeState", "operator": "is", "value": "CONNECTED"}
                    ]
                }
            }
        )
        assert isinstance(req.filters, EdgeFiltersAnd)
        assert isinstance(req.filters.and_[0], EdgeStateFilter)
        assert req.filters.and_[0].field == "edgeState"

    def test_or_group_passes_through(self) -> None:
        req = GetEnterpriseEdges.model_validate(
            {
                "filters": {
                    "or": [
                        {"field": "edgeState", "operator": "is", "value": "CONNECTED"},
                        {"field": "edgeState", "operator": "is", "value": "DEGRADED"},
                    ]
                }
            }
        )
        assert isinstance(req.filters, EdgeFiltersOr)
        assert len(req.filters.or_) == 2

    def test_missing_filters_stays_missing(self) -> None:
        req = GetEnterpriseEdges.model_validate({})
        assert req.filters is MISSING

    def test_wrapped_serializes_with_and_key(self) -> None:
        req = GetEnterpriseEdges.model_validate(
            {"filters": {"field": "edgeState", "operator": "is", "value": "CONNECTED"}}
        )
        dumped = req.model_dump(by_alias=True, exclude_unset=False)
        assert "and" in dumped["filters"]
        assert dumped["filters"]["and"][0]["field"] == "edgeState"


class TestEdgeFilterFieldDiscrimination:
    def test_activation_state_filter(self) -> None:
        req = GetEnterpriseEdges.model_validate(
            {
                "filters": {
                    "and": [
                        {
                            "field": "activationState",
                            "operator": "in",
                            "value": ["ACTIVATED", "PENDING"],
                        }
                    ]
                }
            }
        )
        filters = require_present(req.filters)
        assert isinstance(filters, EdgeFiltersAnd)
        f = filters.and_[0]
        assert isinstance(f, EdgeActivationStateFilter)
        assert f.field == "activationState"

    def test_string_field_filter(self) -> None:
        req = GetEnterpriseEdges.model_validate(
            {
                "filters": {
                    "and": [
                        {
                            "field": "name",
                            "operator": "contains",
                            "value": "branch",
                        }
                    ]
                }
            }
        )
        filters = require_present(req.filters)
        assert isinstance(filters, EdgeFiltersAnd)
        f = filters.and_[0]
        assert isinstance(f, EdgeStringValueFilter)
        assert f.field == "name"
        assert f.operator == "contains"

    def test_ha_state_filter(self) -> None:
        req = GetEnterpriseEdges.model_validate(
            {
                "filters": {
                    "and": [
                        {
                            "field": "haState",
                            "operator": "is",
                            "value": "FAILED",
                        }
                    ]
                }
            }
        )
        filters = require_present(req.filters)
        assert isinstance(filters, EdgeFiltersAnd)
        f = filters.and_[0]
        assert isinstance(f, EdgeHaStateFilter)
        assert f.field == "haState"
        assert f.value == "FAILED"

    def test_ha_state_filter_in_operator(self) -> None:
        req = GetEnterpriseEdges.model_validate(
            {
                "filters": {
                    "and": [
                        {
                            "field": "haState",
                            "operator": "in",
                            "value": ["READY", "FAILED"],
                        }
                    ]
                }
            }
        )
        filters = require_present(req.filters)
        assert isinstance(filters, EdgeFiltersAnd)
        f = filters.and_[0]
        assert isinstance(f, EdgeHaStateFilter)
        assert f.operator == "in"
        assert f.value == ["READY", "FAILED"]

    def test_ha_state_filter_on_edge_list(self) -> None:
        """Reproduce the exact input from the reported bug."""
        req = GetEnterpriseEdgeList.model_validate(
            {
                "limit": 20,
                "enterpriseId": 2653,
                "filters": {
                    "and_": [
                        {
                            "value": "FAILED",
                            "operator": "is",
                            "field": "haState",
                        }
                    ]
                },
            }
        )
        assert isinstance(req.filters, EdgeFiltersAnd)
        filters = require_present(req.filters)
        assert isinstance(filters, EdgeFiltersAnd)
        f = filters.and_[0]
        assert isinstance(f, EdgeHaStateFilter)
        assert f.value == "FAILED"

    def test_mixed_fields_in_and_group(self) -> None:
        req = GetEnterpriseEdges.model_validate(
            {
                "filters": {
                    "and": [
                        {"field": "edgeState", "operator": "is", "value": "CONNECTED"},
                        {"field": "name", "operator": "startsWith", "value": "dc-"},
                        {
                            "field": "activationState",
                            "operator": "is",
                            "value": "ACTIVATED",
                        },
                    ]
                }
            }
        )
        filters = require_present(req.filters)
        assert isinstance(filters, EdgeFiltersAnd)
        assert isinstance(filters.and_[0], EdgeStateFilter)
        assert isinstance(filters.and_[1], EdgeStringValueFilter)
        assert isinstance(filters.and_[2], EdgeActivationStateFilter)


class TestEdgeFilters:
    def test_none_given_is_missing(self) -> None:
        assert edge_filters() is MISSING

    def test_each_field_in_order(self) -> None:
        group = edge_filters(
            edge_state=[EdgeState.CONNECTED],
            activation_state=(ActivationState.ACTIVATED,),
            ha_state=[HaState.READY],
            model_number=["edge840"],
            name="e1",
        )
        assert isinstance(group, EdgeFiltersAnd)
        assert [type(f) for f in group.and_] == [
            EdgeStateFilter,
            EdgeActivationStateFilter,
            EdgeHaStateFilter,
            EdgeStringValueFilter,
            EdgeStringValueFilter,
        ]
        activation, name = group.and_[1], group.and_[4]
        assert isinstance(activation, EdgeActivationStateFilter)
        assert activation.value == [ActivationState.ACTIVATED]
        assert isinstance(name, EdgeStringValueFilter)
        assert (name.operator, name.value) == ("is", "e1")

    def test_service_state_is_a_local_test(self) -> None:
        assert service_state_in(None) is None
        assert service_state_in([]) is None
        keep = service_state_in([EdgeServiceState.OUT_OF_SERVICE])
        assert keep is not None
        out = GetEnterpriseEdgesItem.model_validate({"serviceState": "OUT_OF_SERVICE"})
        inside = GetEnterpriseEdgesItem.model_validate({"serviceState": "IN_SERVICE"})
        assert (keep(out), keep(inside)) == (True, False)


class TestPageSize:
    def test_page_no_larger_than_the_cap_or_the_method_allows(self) -> None:
        assert GetEnterpriseEdges.page_size_for(7) == 7
        assert GetEnterpriseEdges.page_size_for(10_000) == 2000
        assert GetEnterpriseEdges.page_size_for(None) == 2000
        assert GetEnterpriseEdges.page_size_for(0) == 1

    def test_flow_visibility_serves_larger_pages(self) -> None:
        assert GetEdgeFlowVisibilityMetrics.page_size_for(None) == 60_000
