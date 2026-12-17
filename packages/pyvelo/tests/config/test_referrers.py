from dataclasses import replace

import pytest
from lab_stages import renamed_in_vco, snapshot
from pyvelo.config.model import ResourceKey
from pyvelo.config.operations.delete import DeleteEdge
from pyvelo.config.read import read_snapshot
from pyvelo.config.referrers import (
    Configuration,
    UnplacedListing,
    foreign_references,
)
from pyvelo.config.snapshot import Snapshot
from pyvelo.config.steps import Call
from schedule_documents import DEFAULTED
from schedule_helpers import (
    GROUP,
    HUB,
    HUB_1,
    SPOKE,
    SPOKE_1,
    SPOKE_2,
    planned,
    refused_steps,
)

HUB_AND_SPOKE_KEYS = (GROUP, HUB, SPOKE, HUB_1, SPOKE_1, SPOKE_2)
LONG_SERVICE = "ut1-hub-1_11817_59096_26614_11874_59434"


def test_foreign_references_of_a_stage() -> None:
    managed = [k for k in HUB_AND_SPOKE_KEYS if k != SPOKE_2]
    assert foreign_references(snapshot("17-spoke-edges"), managed) == {
        SPOKE_2: frozenset({SPOKE})
    }


def test_foreign_references_of_a_hub_listing() -> None:
    found = foreign_references(snapshot("08-hub-designated"), {HUB, HUB_1})
    assert found == {SPOKE: frozenset({HUB_1})}
    stage = snapshot("26-delete-address-group")
    foreign = foreign_references(stage, HUB_AND_SPOKE_KEYS)
    assert foreign == {UnplacedListing(LONG_SERVICE): frozenset({HUB_1})}
    seen = read_snapshot(stage)
    docs = DEFAULTED.without((HUB_1,))
    error = refused_steps(
        [Call(DeleteEdge(HUB_1))], planned(docs, seen), docs, seen, foreign
    )
    assert (error.step, error.problems) == (
        1,
        (
            (
                "Edge ut1-hub-1 is still used in the VCO by a profile listing it"
                f" through service {LONG_SERVICE!r}, which these files do not manage"
            ),
        ),
    )


def listed_by_unread_profile(hub: str, service: str) -> Snapshot:
    found = renamed_in_vco(snapshot("08-hub-designated"), HUB_1, hub)
    services = tuple(
        row | {"name": service} if row.get("type") == "edgeHub" else row
        for row in found.services
    )
    unread = {k: v for k, v in found.profiles.items() if k != SPOKE.name}
    return replace(found, profiles=unread, services=services)


@pytest.mark.parametrize(
    ("hub", "service", "listing"),
    [
        ("ut1-core-1", "ut1-hub-1_11871_59415_26614", Configuration(11871)),
        ("ut1-hub-1", "ut1-hub-1_11871_59415_26614", Configuration(11871)),
        ("core", "dc_01_02_11871_59415_26614", None),
        ("site", "site_1_11871_59415_26614", None),
    ],
)
def test_a_listing_is_placed_only_when_its_service_name_is_unambiguous(
    hub: str, service: str, listing: Configuration | None
) -> None:
    edge = ResourceKey("Edge", hub)
    found = foreign_references(listed_by_unread_profile(hub, service), {HUB, edge})
    assert found == {listing or UnplacedListing(service): frozenset({edge})}
