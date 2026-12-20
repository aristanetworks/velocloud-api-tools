from dataclasses import replace

import pytest
from pyvelo.client.catalog import catalog, validate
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


def test_shared_endpoints_agree_on_effect_and_availability() -> None:
    read = catalog()["enterprise.get_enterprise_edges"]
    with pytest.raises(ValueError, match="effect"):
        validate(
            [read, replace(read, attributes=replace(read.attributes, effect="delete"))]
        )
    with pytest.raises(VcoVersionError):
        validate(
            [
                read,
                replace(
                    read,
                    availability=catalog()[
                        "monitoring.get_link_degradation_details"
                    ].availability,
                ),
            ]
        )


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
