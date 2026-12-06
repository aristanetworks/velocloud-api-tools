import hashlib
import json
from pathlib import Path
from typing import Any, Final

import pytest
from pyvelo.client.models.configuration.device_settings.families import (
    FAMILIES,
    Port,
    also_stored,
    block_key,
    family_of,
    ports,
)
from pyvelo.client.models.configuration.device_settings.root import ModelInterfaces
from pyvelo.core.fields import ConfigContext

OLD: Final[dict[str, Any]] = json.loads(
    (Path(__file__).parent / "fixtures" / "old_device_families.json").read_text()
)

MISSED: Final = "the VCO selects the edge7X0 block; the old table had no entry"
NEW_ANSWERS: Final = {"edge722": ("edge7X0", MISSED), "edge742": ("edge7X0", MISSED)}


def _as_old_specs(found: tuple[Port, ...]) -> dict[str, dict[str, Any]]:
    return {
        p.name: {
            "type": p.type,
            "mode": p.mode,
            "modeOptions": list(p.mode_options),
            "autoNegotiation": list(p.auto_negotiation),
            "supportedRates": [
                {"rate": rate, "duplex": list(duplex)} for rate, duplex in p.rates
            ],
            "losDetection": list(p.los_detection),
            "probeInterval": list(p.probe_interval),
            "haDefault": True if p.ha_default else None,
        }
        for p in found
    }


def _old_family(model: str) -> str:
    return OLD["models"][model]


OLD_MODEL_STRINGS: Final = sorted(set(OLD["models"]) - set(NEW_ANSWERS))


@pytest.mark.parametrize("model", OLD_MODEL_STRINGS)
def test_v4_every_model_maps_to_the_same_family(model: str) -> None:
    assert family_of(model) == _old_family(model)


@pytest.mark.parametrize("model", OLD_MODEL_STRINGS)
def test_v4_every_model_maps_to_the_same_block(model: str) -> None:
    assert block_key(model) == _old_family(model)


@pytest.mark.parametrize("family", sorted(OLD["ports"]))
def test_v4_every_family_has_the_same_ports(family: str) -> None:
    assert _as_old_specs(ports(family)) == OLD["ports"][family]


def test_v4_the_families_are_the_old_model_classes() -> None:
    assert sorted(FAMILIES) == sorted(OLD["ports"])


@pytest.mark.parametrize("family", sorted(OLD["blocks"]))
def test_v4_every_family_builds_the_same_profile_block(family: str) -> None:
    routed: list[dict[str, str]] = []
    switched: list[dict[str, object]] = []
    for port in ports(family):
        if port.mode == "ROUTED":
            routed.append({"name": port.name})
            continue
        interface: dict[str, object] = {
            "name": port.name,
            "type": port.type,
            "vlanIds": [1],
        }
        if port.ha_default:
            interface["haDefault"] = True
        switched.append(interface)

    block = ModelInterfaces.model_validate(
        {"routedInterfaces": routed, "lan": {"interfaces": switched}},
        context={"config_level": ConfigContext.PROFILE},
    )
    text = json.dumps(block.model_dump(mode="json"), sort_keys=True)
    assert hashlib.sha256(text.encode()).hexdigest() == OLD["blocks"][family]


@pytest.mark.parametrize("model", sorted(NEW_ANSWERS))
def test_a_model_the_old_table_missed_has_its_vco_family(model: str) -> None:
    family, _reason = NEW_ANSWERS[model]
    assert _old_family(model) != family
    assert (family_of(model), block_key(model)) == (family, family)


def test_a_virtual_model_without_a_virtual_block_falls_back_to_edge500() -> None:
    assert block_key("xen", {"edge500", "edge6X0"}) == "edge500"
    assert block_key("virtual", {"edge6X0"}) == "edge500"
    assert block_key("kvm", {"virtual", "edge500"}) == "virtual"
    assert block_key("edge620", {"edge500"}) == "edge6X0"


def test_an_unknown_model_keeps_its_spelling() -> None:
    assert family_of("Edge9X9") == "edge9x9"
    assert block_key("Edge9X9", {"edge500"}) == "edge9x9"
    assert block_key("EDGE6x0") == "edge6X0"


def test_an_unknown_family_has_no_ports() -> None:
    with pytest.raises(KeyError):
        _ = ports("edge9x9")


def test_a_port_only_stored_in_a_block_is_no_port_of_the_family() -> None:
    assert also_stored("edge510") == ("CELL1",)
    assert "CELL1" not in {p.name for p in ports("edge510")}
    assert {f for f in FAMILIES if also_stored(f)} == {"edge510"}
