import copy
import json
import re
from importlib.resources import files
from importlib.resources.abc import Traversable
from typing import Final

import pytest
from fill_helpers import fill
from json_strings import strings
from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.wire.fills import (
    blocks_added,
    completed,
    contract_of,
    fill_for,
    missing,
    newest_fill,
)

ALLOWED_STRINGS: Final = frozenset({"", "deviceSettings:css:provider"})
WIRE_KEY: Final = re.compile(r"[a-z][A-Za-z0-9]*")
HEX_RUN: Final = re.compile(r"[0-9a-f]{8}")
FILL_FILES: Final = tuple(
    entry
    for entry in files("pyvelo.wire").joinpath("fills").iterdir()
    if entry.name.endswith(".json")
)
UI_SAVE_ADDS: Final = (
    "analyticsSettings",
    "analyticsSettingsOverride",
    "clientConnector",
    "clientConnectorOverride",
    "ha",
    "ntp",
    "ntpServer",
    "routedInterfaces",
    "snmp",
    "tacacs",
    "vnfs",
    "wan",
    "wirelessLinkManagement",
    "zscaler",
    "lan.interfaces",
    "lan.managementTraffic",
    "segments[0].authOverride",
    "segments[0].bfd",
    "segments[0].css",
    "segments[0].vpn.backHaulEdges",
)


def api_made() -> dict[str, Json]:
    return {
        "lan": {"networks": [{"vlanId": 1, "cost": 10}], "visibility": {}},
        "models": {},
        "segments": [
            {
                "segment": {"segmentId": 0},
                "dns": {"localDNS": []},
                "ospf": {"enabled": False, "bgp": {"enabled": False}},
                "secureAccess": {"enabled": False},
                "vpn": {"enabled": True, "edgeToEdge": False},
            }
        ],
    }


def obj(value: Json) -> dict[str, Json]:
    assert is_dict(value)
    return value


def segments(data: dict[str, Json]) -> list[Json]:
    found = data["segments"]
    assert is_list(found)
    return found


def dotted(paths: tuple[tuple[str, ...], ...]) -> tuple[str, ...]:
    return tuple(".".join(path) for path in paths)


def test_a_release_uses_the_fill_of_its_api_contract() -> None:
    assert fill().release == "7.0.1.2"
    assert fill_for("7.0.1.3F") is fill()
    assert fill_for("7.0.2.1M") is fill()


def test_the_newest_fill_is_that_of_the_highest_contract_kept() -> None:
    kept = [
        tuple(int(p) for p in e.name.removesuffix(".json").split("."))
        for e in FILL_FILES
    ]
    assert contract_of(newest_fill().release) == max(kept)


@pytest.mark.parametrize(
    ("release", "contract"),
    [
        ("6.1.0.3", (6, 1)),
        ("6.4.2.1F", (6, 4)),
        ("7.0.0.0", (7, 0, 0)),
        ("7.0.1.2", (7, 0, 1)),
        ("7.0.1.2F", (7, 0, 1)),
        ("7.0.2.1M", (7, 0, 1)),
        ("7.0.1.2M", None),
        ("7.0", None),
        ("7.0.1.2X", None),
    ],
)
def test_a_release_names_its_api_contract(
    release: str, contract: tuple[int, ...] | None
) -> None:
    assert contract_of(release) == contract


@pytest.mark.parametrize("release", ["7.0.2.1", "7.0.1.2M", "6.4.0.1", "7.0.1"])
def test_a_release_with_no_fill_gets_none(release: str) -> None:
    assert fill_for(release) is None


@pytest.mark.parametrize("entry", FILL_FILES, ids=lambda entry: entry.name)
def test_a_fill_holds_no_name_id_or_host(entry: Traversable) -> None:
    raw = json.loads(entry.read_text())
    levels = [
        blocks for module in raw["modules"].values() for blocks in module.values()
    ]
    found = {text for blocks in levels for text in strings(blocks)} - ALLOWED_STRINGS
    assert [k for k in found if not WIRE_KEY.fullmatch(k) or HEX_RUN.search(k)] == []


def test_an_api_made_profile_lacks_what_a_ui_save_adds() -> None:
    assert dotted(missing("deviceSettings", api_made(), fill())) == UI_SAVE_ADDS


def test_a_completed_profile_lacks_nothing() -> None:
    done = completed("deviceSettings", api_made(), fill())
    assert missing("deviceSettings", done, fill()) == ()
    assert completed("deviceSettings", done, fill()) == done


def test_completion_keeps_every_key_it_finds() -> None:
    stated: dict[str, Json] = {"ntp": {"enabled": True}, "wan": {"links": [{"id": 1}]}}
    held = api_made() | stated
    before = copy.deepcopy(held)
    done = completed("deviceSettings", held, fill())
    assert held == before
    kept = ("ntp", "wan", "models")
    assert [done[key] for key in kept] == [held[key] for key in kept]
    assert done["lan"] == obj(held["lan"]) | {"interfaces": [], "managementTraffic": {}}
    segment = obj(segments(done)[0])
    assert segment["secureAccess"] == {"enabled": False}
    assert segment["ospf"] == {"enabled": False, "bgp": {"enabled": False}}
    assert obj(done["lan"])["networks"] == [{"vlanId": 1, "cost": 10}]


def test_completion_fills_every_segment_where_its_parent_exists() -> None:
    held = api_made()
    held["segments"] = [*segments(held), {"segment": {"segmentId": 1}}]
    del held["lan"]
    paths = dotted(missing("deviceSettings", held, fill()))
    assert not [path for path in paths if path.startswith("lan.")]
    assert tuple(path for path in paths if path.startswith("segments[")) == (
        "segments[0].authOverride",
        "segments[0].bfd",
        "segments[0].css",
        "segments[1].authOverride",
        "segments[1].bfd",
        "segments[1].css",
        "segments[0].vpn.backHaulEdges",
    )


def test_the_blocks_added_name_each_per_segment_block_once() -> None:
    held = api_made()
    held["segments"] = [*segments(held), {"segment": {"segmentId": 1}}]
    added = dotted(blocks_added("deviceSettings", held, fill()))
    assert added[-4:] == (
        "segments.authOverride",
        "segments.bfd",
        "segments.css",
        "segments.vpn.backHaulEdges",
    )
    assert len(added) == len(set(added))


def test_a_segment_dns_without_local_dns_gets_it() -> None:
    held = api_made()
    held["segments"] = [{"segment": {"segmentId": 0}, "dns": {}}]
    assert (
        dotted(missing("deviceSettings", held, fill()))[-1]
        == "segments[0].dns.localDNS"
    )


def test_qos_gets_the_latency_thresholds() -> None:
    done = completed("QOS", {"segments": []}, fill())
    assert done["qoe"] == {
        "trans": {"latency": {"red": 80, "yellow": 50}},
        "video": {"latency": {"red": 65, "yellow": 25}},
        "voice": {"latency": {"red": 65, "yellow": 25}},
    }
