from dataclasses import replace

from lab_stages import snapshot
from pyvelo.config.model import ResourceKey
from pyvelo.config.operations.delete import DeleteEdge
from pyvelo.config.read import read_snapshot
from pyvelo.config.referrers import Configuration, foreign_references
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
    assert foreign == {Configuration(11817): frozenset({HUB_1})}
    seen = read_snapshot(stage)
    docs = DEFAULTED.without((HUB_1,))
    error = refused_steps(
        [Call(DeleteEdge(HUB_1))], planned(docs, seen), docs, seen, foreign
    )
    assert (error.step, error.problems) == (
        1,
        (
            (
                "Edge ut1-hub-1 is still used in the VCO by configuration 11817,"
                " which these files do not manage"
            ),
        ),
    )


CORE_1 = ResourceKey("Edge", "ut1-core-1")


def hub_renamed(stage: str) -> Snapshot:
    found = snapshot(stage)
    wire = found.edges[HUB_1.name]
    edges = {k: v for k, v in found.edges.items() if k != HUB_1.name}
    record = {**wire.record, "name": CORE_1.name}
    return replace(found, edges={**edges, CORE_1.name: replace(wire, record=record)})


def test_a_renamed_hubs_listing_is_still_found() -> None:
    listed = hub_renamed("08-hub-designated")
    unread = {k: v for k, v in listed.profiles.items() if k != SPOKE.name}
    found = foreign_references(replace(listed, profiles=unread), {HUB, CORE_1})
    assert found == {Configuration(11871): frozenset({CORE_1})}
    managed = (GROUP, HUB, SPOKE, CORE_1, SPOKE_1, SPOKE_2)
    found = foreign_references(hub_renamed("26-delete-address-group"), managed)
    assert found == {Configuration(11817): frozenset({CORE_1})}
