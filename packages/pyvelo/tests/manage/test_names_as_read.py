from collections.abc import Callable
from typing import Any, Final

import pytest
from lab_stages import edited, renamed_in_vco, snapshot
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.model import Profile, ResourceKey
from pyvelo.manage.read import Observation, read_profile, read_snapshot

SPOKE: Final = ResourceKey("Profile", "ut1-spoke")


def read_spoke(change: Callable[[Any], None]) -> Observation:
    found = snapshot("19-spoke1-activated")
    return read_profile(edited(found.profiles[SPOKE.name], change), Names.of(found))


def test_a_vlan_name_with_an_ampersand_holds_nothing() -> None:
    def rename(modules: Any) -> None:
        networks = modules["deviceSettings"]["data"]["lan"]["networks"]
        next(n for n in networks if n["name"] == "corp")["name"] = "Voice & Data"

    seen = read_spoke(rename)
    assert seen.held == {}
    assert isinstance(seen.value, Profile)
    assert seen.value.vlans[10].name == "Voice & Data"


def test_a_rule_name_with_punctuation_holds_nothing() -> None:
    def rename(modules: Any) -> None:
        rules = modules["firewall"]["data"]["segments"][0]["outbound"]
        rules[0]["name"] = "Block (bad) hosts: A&B"

    seen = read_spoke(rename)
    assert seen.held == {}
    assert isinstance(seen.value, Profile)
    names = [r.name for r in seen.value.segments["Global Segment"].firewall]
    assert "Block (bad) hosts: A&B" in names


@pytest.mark.parametrize("name", ["Branch A/B", " outer spaces ", "Zürich: 支店"])
def test_a_profile_name_the_vco_accepts_holds_nothing(name: str) -> None:
    found = renamed_in_vco(snapshot("19-spoke1-activated"), SPOKE, name)
    seen = read_snapshot(found)[ResourceKey("Profile", name)]
    assert seen.held == {}
    assert seen.value.name == name
