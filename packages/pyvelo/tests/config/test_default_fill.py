import dataclasses
from typing import Any, Final

import pytest
from fill_helpers import fill
from hypothesis import given
from hypothesis import strategies as st
from lab_stages import FIXTURES, ROOTS, STAGES, Stage, profile_at, snapshot
from put_context import LAWS, AnyPut, desired_at, names_at
from put_strategies import values_for
from pyvelo.config.bindings.base import Unrepresentable
from pyvelo.config.bindings.helpers import module_data, segment_ids
from pyvelo.config.bindings.puts import PROFILE_PUTS, PROFILE_SEGMENT_PUTS
from pyvelo.config.bindings.vlans_get import networks, read_vlan
from pyvelo.config.read import read_profile
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.json import Json
from pyvelo.wire.fills import FILLED_MODULES, completed, missing
from ui_bases import ui_profile_modules

UNFILLED: Final[Stage] = (FIXTURES, "07-spoke-profile-created")
UNFILLED_PROFILE: Final = "ut1-spoke"
PROFILES: Final = [
    pytest.param(stage, name, id=f"{stage[1]}-{name}")
    for stage in ROOTS
    for name in snapshot(stage[1], stage[0]).profiles
]
PUTS: Final = [
    pytest.param(put, id=put.binding.field)
    for put in (*PROFILE_PUTS, *PROFILE_SEGMENT_PUTS)
]


def with_fill(wire: ProfileWire) -> ProfileWire:
    modules = dict(wire.modules)
    for module in FILLED_MODULES:
        data = completed(module, module_data(wire, module), fill())
        found: dict[str, Json] = {**wire.modules[module], "data": data}
        modules[module] = found
    return dataclasses.replace(wire, modules=modules)


def unfilled_modules(wire: ProfileWire) -> list[str]:
    return [m for m in FILLED_MODULES if missing(m, module_data(wire, m), fill())]


def ui_profile() -> ProfileWire:
    held = ui_profile_modules()
    modules: dict[str, dict[str, Json]] = {
        m: {"data": held[m]} for m in ("deviceSettings", "QOS", "firewall")
    }
    return ProfileWire({"name": "ui-profile"}, modules)


@pytest.mark.parametrize(("stage", "name"), PROFILES)
def test_a_lab_profile_reads_the_same_with_the_fill(stage: Stage, name: str) -> None:
    wire, names = profile_at(stage[1], name, stage[0])
    assert read_profile(with_fill(wire), names) == read_profile(wire, names)


def test_the_ui_profile_reads_the_same_with_the_fill() -> None:
    wire, names = ui_profile(), names_at(STAGES[-1])
    assert unfilled_modules(wire) == ["deviceSettings"]
    assert read_profile(with_fill(wire), names) == read_profile(wire, names)


def test_the_unfilled_profile_lacks_the_fill_in_every_module() -> None:
    wire, _ = profile_at(UNFILLED[1], UNFILLED_PROFILE, UNFILLED[0])
    assert unfilled_modules(wire) == list(FILLED_MODULES)


@pytest.mark.parametrize("put", PUTS)
@LAWS
@given(data=st.data())
def test_a_written_profile_reads_the_same_with_the_fill(
    put: AnyPut, data: st.DataObject
) -> None:
    wire, names = profile_at(UNFILLED[1], UNFILLED_PROFILE, UNFILLED[0])
    desired = desired_at(UNFILLED[1], UNFILLED[0])
    value: Any = data.draw(values_for(put.binding.field, wire, desired))
    written = put.put(wire, value, desired)
    assert read_profile(with_fill(written), names) == read_profile(written, names)


@pytest.mark.parametrize("ping", [{}, {"pingResponse": None}])
def test_a_vlan_without_ping_response_reads_as_off(ping: dict[str, Json]) -> None:
    wire, _ = profile_at(STAGES[-1])
    row = {k: v for k, v in networks(wire)[0].items() if k != "pingResponse"}
    found = read_vlan(row | ping, segment_ids(wire))
    assert not isinstance(found, Unrepresentable)
    assert found[1].ping_response is False


def test_a_vlan_with_ping_response_on_reads() -> None:
    wire, _ = profile_at(STAGES[-1])
    row = networks(wire)[0] | {"pingResponse": True}
    found = read_vlan(row, segment_ids(wire))
    assert not isinstance(found, Unrepresentable)
    assert found[1].ping_response is True
