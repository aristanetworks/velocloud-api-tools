import dataclasses
import json
from typing import Any, Final

import pytest
from lab_stages import ROOTS, Stage, snapshot
from pyvelo.core.json import Json
from pyvelo.manage.read import read_snapshot
from pyvelo.manage.snapshot import EdgeWire, ProfileWire
from pyvelo.view.masking import masked_modules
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


def test_a_field_marked_secret_is_hidden_whatever_its_name() -> None:
    row: dict[str, Json] = {
        "name": "GE1",
        "ospf": {"authPassphrase": "s3cret", "md5Authentication": True},
    }
    found = masked_modules({"deviceSettings": {"data": {"routedInterfaces": [row]}}})
    assert "s3cret" not in json.dumps(found)


@pytest.mark.parametrize("stage", ROOTS, ids=lambda stage: stage[1])
def test_masking_changes_nothing_the_engine_reads(stage: Stage) -> None:
    root, name = stage
    found = snapshot(name, root)

    def profile(wire: ProfileWire) -> ProfileWire:
        return dataclasses.replace(wire, modules=masked_modules(wire.modules))

    def edge(wire: EdgeWire) -> EdgeWire:
        own = None if wire.profile is None else profile(wire.profile)
        modules = masked_modules(wire.modules)
        return dataclasses.replace(wire, modules=modules, profile=own)

    masked = dataclasses.replace(
        found,
        profiles={n: profile(w) for n, w in found.profiles.items()},
        edges={n: edge(w) for n, w in found.edges.items()},
    )
    assert read_snapshot(masked) == read_snapshot(found)


async def test_a_view_holds_no_secret() -> None:
    def add(modules: Any) -> None:
        modules["deviceSettings"]["data"].update(SECRETS)

    vco = lab(edge=add, profile=add)
    view = await opened(vco)
    wires = (await view.edge_wire("ut1-spoke-2"), await view.profile_wire("ut1-spoke"))
    assert "s3cret" not in repr(wires)
