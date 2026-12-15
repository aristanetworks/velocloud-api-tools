from lab_stages import snapshot
from pyvelo.config.model import ResourceKey
from pyvelo.config.operations import DeleteEdge
from pyvelo.config.read import read_snapshot
from pyvelo.config.referrers import foreign_references
from pyvelo.config.steps import Call
from schedule_documents import (
    DEFAULTED,
    GROUP,
    HUB,
    HUB_1,
    SPOKE,
    SPOKE_1,
    SPOKE_2,
    without,
)
from schedule_helpers import planned, refused_steps

HUB_AND_SPOKE_KEYS = (GROUP, HUB, SPOKE, HUB_1, SPOKE_1, SPOKE_2)


def test_foreign_references_of_a_stage() -> None:
    managed = [k for k in HUB_AND_SPOKE_KEYS if k != SPOKE_2]
    assert foreign_references(snapshot("17-spoke-edges"), managed) == {
        SPOKE_2: frozenset({SPOKE})
    }


def test_foreign_references_of_a_hub_listing() -> None:
    found = foreign_references(snapshot("08-hub-designated"), {HUB, HUB_1})
    assert HUB_1 in found[SPOKE]
    stage = snapshot("26-delete-address-group")
    foreign = foreign_references(stage, HUB_AND_SPOKE_KEYS)
    listing = ResourceKey("Profile", "configuration 11817")
    assert foreign == {listing: frozenset({HUB_1})}
    seen = read_snapshot(stage)
    docs = without(DEFAULTED, HUB_1)
    error = refused_steps(
        [Call(DeleteEdge(HUB_1))], planned(docs, seen), docs, seen, foreign
    )
    assert (error.step, error.problems) == (
        1,
        (
            (
                "Edge ut1-hub-1 is still used in the VCO by Profile configuration"
                " 11817, which these files do not manage"
            ),
        ),
    )
