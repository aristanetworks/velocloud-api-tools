import dataclasses
from typing import Any, Final

from lab_stages import edited, snapshot
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.read import read_edge, read_profile, read_snapshot

STAGE: Final = "19-spoke1-activated"
FIREWALL: Final = ("segments", "Global Segment", "firewall")
LEGACY: Final = "pyvelo does not manage profiles where edge1000 edges exist"
OVERRIDDEN: Final = "edge overrides firewall; edge overrides are not supported yet"


def match_dscp(modules: Any) -> None:
    rule = modules["firewall"]["data"]["segments"][0]["outbound"][0]
    rule["match"]["dscp"] = 46


def override_firewall(modules: Any) -> None:
    modules["firewall"]["metadata"]["override"] = True


def test_a_profile_held_for_its_enterprise_keeps_the_firewall_reason() -> None:
    found = snapshot(STAGE)
    families = {**found.edge_families, "store-9": "edge1000"}
    names = Names.of(dataclasses.replace(found, edge_families=families))
    seen = read_profile(edited(found.profiles["ut1-spoke"], match_dscp), names)
    assert list(seen.held) == [()]
    assert LEGACY in seen.held[()]
    assert list(seen.details) == [FIREWALL]
    assert "dscp is 46" in seen.details[FIREWALL]


def test_an_edge_held_for_its_firewall_keeps_the_reason_of_another_field() -> None:
    found = snapshot(STAGE)

    def change(modules: Any) -> None:
        override_firewall(modules)
        modules["deviceSettings"]["data"]["lan"]["networks"][0]["dhcp"] = 5

    seen = read_edge(edited(found.edges["ut1-spoke-2"], change), Names.of(found))
    assert seen.held == {(): OVERRIDDEN}
    assert list(seen.details) == [("vlans",)]


def test_a_reading_whose_reasons_stand_has_no_details() -> None:
    found = snapshot(STAGE)
    assert all(not seen.details for seen in read_snapshot(found).values())
    held = read_profile(
        edited(found.profiles["ut1-spoke"], match_dscp), Names.of(found)
    )
    assert list(held.held) == [FIREWALL]
    assert held.details == {}
