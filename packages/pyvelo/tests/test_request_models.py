import json
from collections.abc import Mapping
from uuid import UUID

import pytest
from pydantic import MISSING, ValidationError
from pyvelo import VcoRequest
from pyvelo.client.enums.edge import ModelNumber
from pyvelo.client.models.enterprise import NetworkSegmentData, NewNetworkSegmentData
from pyvelo.client.schemas.edge import (
    CreateEdge,
    GetEdge,
    GetEdgeConfigurationModules,
    NewSite,
    Site,
)
from pyvelo.client.schemas.enterprise import InsertEnterpriseNetworkSegment
from pyvelo.client.schemas.firewall import GetEnterpriseFirewallRules
from pyvelo.client.schemas.generic import GenericRequest
from pyvelo.core import Tinyint

from .support.operation_models import operation_models, pyvelo_subclasses

_EDGE: Mapping[str, object] = {
    "configurationId": 3,
    "name": "branch-1",
    "modelNumber": "virtual",
}
_SEGMENT: Mapping[str, object] = {"name": "guest", "type": "REGULAR"}
_SEGMENT_DATA: Mapping[str, object] = {
    "segmentId": 4,
    "delegateToEnterprise": True,
    "delegateToEnterpriseProxy": False,
    "serviceVlan": None,
}
_ALSO_NEEDED: Mapping[type[VcoRequest], Mapping[str, object]] = {
    GetEdgeConfigurationModules: {"edge_id": 7},
    GetEnterpriseFirewallRules: {"rule_names": ["web"]},
}
_NOT_NEW_SITES = [
    Site(name="Main"),
    {"id": 5},
    {"logicalId": "00000000-0000-4000-8000-000000000001"},
    {"created": "2026-01-01T00:00:00Z"},
    {"modified": "2026-01-01T00:00:00Z"},
]


def test_every_request_refuses_a_field_it_does_not_have() -> None:
    requests = operation_models().requests
    assert len(requests) > 200
    lenient = {
        model
        for model in requests | {GenericRequest}
        if not issubclass(model, VcoRequest)
        or model.model_config.get("extra") != "forbid"
    }
    assert lenient == {GenericRequest}


def test_every_request_takes_none_for_its_enterprise() -> None:
    _ = operation_models()
    requests = [
        r for r in pyvelo_subclasses(VcoRequest) if "enterprise_id" in r.model_fields
    ]
    assert len(requests) > 150
    for model in requests:
        for given, held in ((None, MISSING), (7, 7)):
            request = model.model_construct(None, **_ALSO_NEEDED.get(model, {}))
            _ = model.__pydantic_validator__.validate_assignment(
                request, "enterprise_id", given
            )
            assert vars(request)["enterprise_id"] is held, model.__name__


def test_no_model_is_both_sent_and_answered() -> None:
    requests, results = operation_models()
    assert len(results) > 200
    assert not requests & results


@pytest.mark.parametrize(
    "fields",
    [{"licence_id": 7}, {"licenceId": 7}, {"site": {"name": "Main", "zip": "1"}}],
)
def test_an_unknown_field_of_a_new_edge_is_refused(
    fields: Mapping[str, object],
) -> None:
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        _ = CreateEdge.model_validate({**_EDGE, **fields})


def test_a_request_takes_the_json_names_and_the_python_names() -> None:
    by_json_name = GetEdge.model_validate({"enterpriseId": 1, "id": 7})
    assert by_json_name == GetEdge(enterprise_id=1, id_=7)


def test_the_generic_request_keeps_every_field() -> None:
    assert GenericRequest.model_validate({"any": 1}).model_dump() == {"any": 1}


@pytest.mark.parametrize("site", _NOT_NEW_SITES)
def test_a_stored_site_is_refused_for_a_new_edge(site: object) -> None:
    with pytest.raises(ValidationError, match="site"):
        _ = CreateEdge.model_validate({**_EDGE, "site": site})


def test_a_new_site_is_sent_under_the_names_the_vco_reads() -> None:
    edge = CreateEdge(
        configuration_id=3,
        name="branch-1",
        model_number=ModelNumber("virtual"),
        site=NewSite(
            name="Main",
            contact_email="a@example.com",
            street_address2=None,
            postal_code="00000",
            lat=1.5,
            lon=2.5,
            shipping_same_as_location=Tinyint.ONE,
        ),
    )
    assert edge.model_dump_json() == json.dumps(
        {
            **_EDGE,
            "site": {
                "name": "Main",
                "contactEmail": "a@example.com",
                "streetAddress2": None,
                "postalCode": "00000",
                "lat": 1.5,
                "lon": 2.5,
                "shippingSameAsLocation": 1,
            },
        },
        separators=(",", ":"),
    )


def test_a_site_keeps_its_ids_and_times() -> None:
    logical_id = UUID("00000000-0000-4000-8000-000000000001")
    site = Site.model_validate({"id": 5, "logicalId": str(logical_id), "name": "Main"})
    assert (site.id_, site.logical_id, site.name) == (5, logical_id, "Main")


@pytest.mark.parametrize(
    "data",
    [
        NetworkSegmentData(
            segment_id=4,
            delegate_to_enterprise=True,
            delegate_to_enterprise_proxy=False,
        ),
        {**_SEGMENT_DATA, "id": 5},
    ],
)
def test_the_data_of_a_stored_segment_is_refused_for_a_new_one(data: object) -> None:
    with pytest.raises(ValidationError, match="data"):
        _ = InsertEnterpriseNetworkSegment.model_validate({**_SEGMENT, "data": data})


def test_a_new_segment_is_sent_under_the_names_the_vco_reads() -> None:
    segment = InsertEnterpriseNetworkSegment.model_validate(
        {
            **_SEGMENT,
            "data": NewNetworkSegmentData(
                segment_id=4,
                delegate_to_enterprise=True,
                delegate_to_enterprise_proxy=False,
            ),
        }
    )
    assert segment.model_dump_json() == json.dumps(
        {**_SEGMENT, "data": _SEGMENT_DATA}, separators=(",", ":")
    )
