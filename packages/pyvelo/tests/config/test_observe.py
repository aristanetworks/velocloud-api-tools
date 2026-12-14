from collections.abc import Mapping
from dataclasses import replace
from typing import Final

import pytest
from lab_stages import snapshot
from lab_vco import ENTERPRISE, LabVco, catalogue_classes
from pyvelo.config.model import ResourceKey
from pyvelo.config.observe import ObserveError, observe
from pyvelo.config.ownership import Kind
from pyvelo.config.read import read_snapshot
from pyvelo.config.snapshot import Snapshot

STAGE: Final = "17-spoke-edges"
STACK: Final = "edge/getEdgeConfigurationStack"
EVERYTHING: Final[Mapping[Kind, frozenset[str]]] = {
    "Profile": frozenset({"ut1-hub", "ut1-spoke"}),
    "Edge": frozenset({"ut1-hub-1", "ut1-spoke-1", "ut1-spoke-2"}),
    "AddressGroup": frozenset({"ut1-dc-servers"}),
}


def as_observed(found: Snapshot) -> Snapshot:
    services = tuple(s for s in found.services if s["type"] == "edgeHub")
    categories = dict(enumerate(catalogue_classes()))
    assert categories.items() >= found.categories.items()
    return replace(found, services=services, categories=categories)


async def test_observe_reads_what_the_fixtures_hold() -> None:
    vco = LabVco(STAGE)
    found = await observe(vco.client(), enterprise=ENTERPRISE, names=EVERYTHING, ids={})
    assert found == as_observed(snapshot(STAGE))
    assert vco.count(STACK) == 3
    assert vco.count("configuration/getConfiguration") == 2


async def test_observe_reads_only_the_named_edges_stacks() -> None:
    vco = LabVco(STAGE)
    names: Mapping[Kind, frozenset[str]] = {"Edge": frozenset({"ut1-spoke-1"})}
    found = await observe(vco.client(), enterprise=ENTERPRISE, names=names, ids={})
    expected = snapshot(STAGE)
    assert found.profiles == {}
    assert found.address_groups == {}
    assert found.edges == {"ut1-spoke-1": expected.edges["ut1-spoke-1"]}
    assert vco.count(STACK) == 1
    assert vco.count("configuration/getConfiguration") == 0


async def test_a_subset_reads_as_the_whole_stage_reads_it() -> None:
    vco = LabVco(STAGE)
    names: Mapping[Kind, frozenset[str]] = {
        "Profile": frozenset({"ut1-spoke"}),
        "Edge": frozenset({"ut1-spoke-1"}),
    }
    found = await observe(vco.client(), enterprise=ENTERPRISE, names=names, ids={})
    whole = read_snapshot(snapshot(STAGE))
    keys = {ResourceKey("Profile", "ut1-spoke"), ResourceKey("Edge", "ut1-spoke-1")}
    assert read_snapshot(found) == {key: whole[key] for key in keys}


async def test_observe_finds_a_recorded_id_under_its_new_name() -> None:
    vco = LabVco(STAGE)
    old = ResourceKey("Edge", "ut1-spoke-1-old")
    names: Mapping[Kind, frozenset[str]] = {"Edge": frozenset({old.name})}
    found = await observe(
        vco.client(), enterprise=ENTERPRISE, names=names, ids={old: 7591}
    )
    assert set(found.edges) == {"ut1-spoke-1"}
    assert vco.count(STACK) == 1


async def test_observe_refuses_another_enterprise() -> None:
    vco = LabVco(STAGE, enterprise="another")
    with pytest.raises(ObserveError, match="'another', not 'example'"):
        _ = await observe(vco.client(), enterprise=ENTERPRISE, names=EVERYTHING, ids={})
    assert [method for method, _ in vco.calls] == ["enterprise/getEnterprise"]


async def test_observe_stops_on_a_failed_read() -> None:
    vco = LabVco(STAGE)
    vco.failing.add((STACK, 7591))
    with pytest.raises(ObserveError, match="edge 'ut1-spoke-1'") as raised:
        _ = await observe(vco.client(), enterprise=ENTERPRISE, names=EVERYTHING, ids={})
    assert "ut1-hub-1" not in str(raised.value)


async def test_observe_stops_on_a_failed_list_page() -> None:
    vco = LabVco(STAGE)
    vco.failing.add(("enterprise/getEnterpriseEdgeList", None))
    with pytest.raises(ObserveError, match="the edge list"):
        _ = await observe(vco.client(), enterprise=ENTERPRISE, names=EVERYTHING, ids={})
    assert vco.count(STACK) == 0


async def test_observe_stops_on_an_edge_without_device_settings() -> None:
    vco = LabVco(STAGE)
    modules = vco.edges["ut1-hub-1"]["modules"]
    assert isinstance(modules, dict)
    del modules["deviceSettings"]
    with pytest.raises(
        ObserveError,
        match=(
            r"^cannot read edge 'ut1-hub-1':"
            r" its configuration lacks module deviceSettings$"
        ),
    ):
        _ = await observe(vco.client(), enterprise=ENTERPRISE, names=EVERYTHING, ids={})


async def test_observe_stops_on_a_profile_without_firewall() -> None:
    vco = LabVco(STAGE)
    modules = vco.profiles["ut1-spoke"]["modules"]
    assert isinstance(modules, dict)
    del modules["firewall"]
    with pytest.raises(ObserveError) as raised:
        _ = await observe(vco.client(), enterprise=ENTERPRISE, names=EVERYTHING, ids={})
    assert str(raised.value) == (
        "cannot read profile 'ut1-spoke': its configuration lacks module firewall\n"
        "cannot read edge 'ut1-spoke-1': its configuration lacks module firewall\n"
        "cannot read edge 'ut1-spoke-2': its configuration lacks module firewall"
    )
