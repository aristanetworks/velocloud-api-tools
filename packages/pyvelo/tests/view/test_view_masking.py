import dataclasses
from typing import Any, Final

import pytest
from lab_stages import ROOTS, Stage, snapshot
from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.read import Observation, read_edge, read_profile, read_snapshot
from pyvelo.manage.snapshot import EdgeWire, ProfileWire
from pyvelo.view.masking import masked_edge, masked_modules, masked_profile
from view_helpers import lab, opened

SECRETS: Final[dict[str, Json]] = {
    "snmp": {"snmpv2c": {"enabled": True, "community": "s3cret-a"}},
    "nested": {"pskList": [{"value": "s3cret-b"}], "apiToken": 730015},
    "wifi": {"passphrase": "s3cret-c"},
    "passive": False,
    "emptyKey": "",
    "missingSecret": None,
}


def test_values_under_a_secret_key_are_hidden_at_any_depth() -> None:
    data: dict[str, Json] = {**SECRETS, "plain": "kept"}
    found = masked_modules({"deviceSettings": {"name": "deviceSettings", "data": data}})
    assert found["deviceSettings"]["data"] == {
        "snmp": {"snmpv2c": {"enabled": True, "community": "***"}},
        "nested": {"pskList": [{"value": "***"}], "apiToken": "***"},
        "wifi": {"passphrase": "***"},
        "passive": False,
        "emptyKey": "",
        "missingSecret": None,
        "plain": "kept",
    }
    assert data["wifi"] == {"passphrase": "s3cret-c"}


@pytest.mark.parametrize(
    "key",
    [
        "authPassphrase",
        "clientSecret",
        "community",
        "communityList",
        "ispKey",
        "key",
        "md5Password",
        "passphrase",
        "password",
        "psk",
        "simPin",
        "token",
    ],
)
def test_a_value_under_a_key_that_holds_a_secret_is_hidden(key: str) -> None:
    found = masked_modules({"WAN": {"data": {key: "s3cret"}}})
    assert found["WAN"]["data"] == {key: "***"}


def test_the_secrets_of_an_interface_are_hidden() -> None:
    row: dict[str, Json] = {
        "name": "CELL1",
        "cellular": {"simPin": "s3cret", "apn": "internet"},
        "ospf": {"authPassphrase": "s3cret", "md5Authentication": True},
    }
    found = masked_modules({"deviceSettings": {"data": {"routedInterfaces": [row]}}})
    assert found["deviceSettings"]["data"] == {
        "routedInterfaces": [
            {
                "name": "CELL1",
                "cellular": {"simPin": "***", "apn": "internet"},
                "ospf": {"authPassphrase": "***", "md5Authentication": True},
            }
        ]
    }


@pytest.mark.parametrize("stage", ROOTS, ids=lambda stage: stage[1])
def test_masking_changes_nothing_the_engine_reads(stage: Stage) -> None:
    root, name = stage
    found = snapshot(name, root)

    masked = dataclasses.replace(
        found,
        profiles={n: masked_profile(w) for n, w in found.profiles.items()},
        edges={n: masked_edge(w) for n, w in found.edges.items()},
    )
    assert read_snapshot(masked) == read_snapshot(found)


async def test_a_view_reads_no_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[EdgeWire | ProfileWire] = []

    def edge(wire: EdgeWire, names: Names) -> Observation:
        seen.append(wire)
        return read_edge(wire, names)

    def profile(wire: ProfileWire, names: Names) -> Observation:
        seen.append(wire)
        return read_profile(wire, names)

    monkeypatch.setattr("pyvelo.view.layers.read_edge", edge)
    monkeypatch.setattr("pyvelo.view.layers.read_profile", profile)

    def add(modules: Any) -> None:
        modules["deviceSettings"]["data"].update(SECRETS)

    view = await opened(lab(edge=add, profile=add))
    await view.edge("ut1-spoke-2")
    await view.profile("ut1-spoke")
    assert len(seen) == 3
    assert "s3cret" not in repr(seen)
    assert "***" in repr(seen)
