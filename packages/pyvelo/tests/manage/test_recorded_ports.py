import copy
from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Final, NamedTuple

import pytest
import yaml
from drift_helpers import adopted, adopted_converge, rolled
from earlier_state import record_without_port_settings
from execute_helpers import (
    converged,
    edge_configuration,
    edit_corp_address,
    run,
    stopped_while_building_spoke,
    store_text,
    u1_applied,
    writes,
)
from fake_vco import DELETE_EDGE, UPDATE, FakeVco
from fake_vco_hubs import DELETE_PROFILE
from fake_vco_renames import RENAME_PROFILE, UPDATE_GROUP
from fake_vco_seed import Row
from fill_helpers import row_named
from pyvelo.core.json import Json
from pyvelo.manage.adopt import Adopted
from pyvelo.manage.bindings.helpers import as_object
from pyvelo.manage.bindings.put_helpers import stamped
from pyvelo.manage.compare import RefusalKind
from pyvelo.manage.flatten import FieldPath, flatten, render_path
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.plan import render_plan
from pyvelo.manage.run_report import RunReport, render_report
from pyvelo.manage.selection import Named, SelectionRefused
from pyvelo.manage.state_files import opened_store
from pyvelo.manage.state_text import leaves_of
from schedule_documents import DOCS, retiring
from schedule_edits import SPOKE_FILE
from schedule_helpers import (
    GROUP,
    SPOKE,
    SPOKE_1,
    SPOKE_2,
    SPOKE_X,
    copy_hub_and_spokes,
    edit,
    load,
    renamed,
    spoke_renamed,
)
from state_helpers import stored
from vlan_override_helpers import (
    SPOKE_2_FILE,
    edge_device_settings,
    spoke_profile_family,
)

GROUP_X: Final = ResourceKey("AddressGroup", "ut1-dc-x")
GE3: Final = ("models", "edge6X0", "interfaces", "GE3")
OVERRIDE_GE3: Final = ("overrides", "interfaces", "GE3")
GE3_YAML: Final = "GE3: {mode: wan, addressing: dhcp, advertise: false}\n"
APPLY_ONCE: Final = (
    "recorded before pyvelo recorded every setting of a routed port; make its file"
    " state what the VCO holds and apply once first"
)


LAG_LEAVES: Final[Mapping[str, dict[FieldPath, Json]]] = {
    "Profile": {("models", "edge6X0", "interfaces", "LAG1"): {"mode": "wan"}},
    "Edge": {
        ("interfaces", "LAG1"): {},
        ("overrides", "interfaces", "LAG2", "mode"): "wan",
    },
}


class Earlier(NamedTuple):
    fake: FakeVco
    state: Path
    folder: Path


async def recorded_earlier(root: Path) -> Earlier:
    fake, state = await u1_applied(root)
    folder = copy_hub_and_spokes(root)
    edit(folder, SPOKE_2_FILE, "  GE3: {}\n", "")
    with (folder / SPOKE_2_FILE).open("a") as file:
        _ = file.write(f"overrides:\n  interfaces:\n    {GE3_YAML}")
    assert (await run(fake, load(folder), state)).ok
    record_without_port_settings(state)
    return Earlier(fake, state, folder)


def profile_ge3(made: Earlier) -> Row:
    family = spoke_profile_family(made.fake, made.state)
    return row_named(family["routedInterfaces"], "GE3")


def override_ge3(made: Earlier) -> Row:
    rows = edge_device_settings(made.fake, made.state)["routedInterfaces"]
    return row_named(rows, "GE3")


def apply_once(key: ResourceKey, port: FieldPath) -> str:
    return f"refused: {key.label} {render_path(port)}: {APPLY_ONCE}"


async def refused_run(made: Earlier) -> RunReport:
    before, sent = store_text(made.state), len(writes(made.fake))
    report = await run(made.fake, load(made.folder), made.state)
    assert len(writes(made.fake)) == sent
    assert store_text(made.state) == before
    return report


async def roll_back_refused(made: Earlier, *named: Named) -> str:
    before, sent = store_text(made.state), len(writes(made.fake))
    with pytest.raises(SelectionRefused) as refused:
        _ = await rolled(made.fake, load(made.folder), made.state, *named)
    assert len(writes(made.fake)) == sent
    assert store_text(made.state) == before
    return str(refused.value)


async def test_state_recorded_before_the_settings_existed_writes_nothing(
    tmp_path: Path,
) -> None:
    made = await recorded_earlier(tmp_path)
    docs, sent = load(made.folder), len(writes(made.fake))
    assert "advertise" not in str(stored(made.state).previous[SPOKE].leaves[GE3])
    assert (await run(made.fake, docs, made.state)).ok
    assert len(writes(made.fake)) == sent
    previous = stored(made.state).previous
    for key in (SPOKE, SPOKE_2):
        value = docs.get(key)
        assert value is not None
        assert flatten(value).leaves.items() <= previous[key].leaves.items()
    assert await converged(made.fake, docs, made.state)


def _described(row: Row) -> None:
    row["description"] = "to the core"


def _lldp_on(row: Row) -> None:
    row["l2"]["lldp"] = {"enabled": True}


type Change = Callable[[Row], None]
IGNORED_BEFORE: Final[dict[str, tuple[Change, str, Json]]] = {
    "description": (_described, "description", "to the core"),
    "lldp": (_lldp_on, "lldp", True),
}


@pytest.mark.parametrize("edited", [False, True], ids=["file as it was", "file edited"])
@pytest.mark.parametrize(
    ("change", "setting", "value"), IGNORED_BEFORE.values(), ids=IGNORED_BEFORE
)
async def test_a_profile_ports_unstated_setting_is_shown_and_not_cleared(
    tmp_path: Path, change: Change, setting: str, value: Json, *, edited: bool
) -> None:
    made = await recorded_earlier(tmp_path)
    change(profile_ge3(made))
    if edited:
        edit(made.folder, SPOKE_FILE, GE3_YAML, GE3_YAML.replace("}", ", rpf: loose}"))
    report = await refused_run(made)
    assert report.refused == apply_once(SPOKE, GE3)
    assert report.plan is not None
    (shown,) = (
        c
        for r in report.plan.resources
        if r.key == SPOKE
        for c in r.changes
        if c.path == GE3
    )
    assert isinstance(shown.observed, dict)
    assert shown.observed[setting] == value
    text = f'"{setting}":{"true" if value is True else f'"{value}"'}'
    assert text in render_plan(report.plan)
    assert text in render_report(report)


@pytest.mark.parametrize("edited", [False, True], ids=["file as it was", "file edited"])
@pytest.mark.parametrize(
    ("change", "setting", "value"), IGNORED_BEFORE.values(), ids=IGNORED_BEFORE
)
async def test_an_overrides_unstated_setting_is_shown_and_not_cleared(
    tmp_path: Path, change: Change, setting: str, value: Json, *, edited: bool
) -> None:
    made = await recorded_earlier(tmp_path)
    change(override_ge3(made))
    if edited:
        stated = GE3_YAML.replace("dhcp", "static, address: 192.0.2.2/30")
        edit(made.folder, SPOKE_2_FILE, GE3_YAML, stated)
    report = await refused_run(made)
    assert report.refused == apply_once(SPOKE_2, OVERRIDE_GE3)
    shown = "true" if value is True else value
    at = render_path((*OVERRIDE_GE3, setting))
    assert f"{at} (device settings): last applied absent, files " in render_report(
        report
    )
    assert f", VCO {shown}\n" in render_report(report)


async def test_a_ports_unstated_setting_is_adopted_and_then_applies(
    tmp_path: Path,
) -> None:
    made = await recorded_earlier(tmp_path)
    _described(profile_ge3(made))
    docs = load(made.folder)
    named = Named(SPOKE, GE3)
    result = await adopted(made.fake, docs, made.folder, made.state, named)
    assert isinstance(result, Adopted)
    assert "description: to the core" in (made.folder / SPOKE_FILE).read_text()
    assert await adopted_converge(made.fake, made.folder, made.state)


@pytest.mark.parametrize("on_edge", [False, True], ids=["profile", "override"])
async def test_a_port_recorded_earlier_that_is_lan_in_the_vco_alone_is_refused(
    tmp_path: Path, *, on_edge: bool
) -> None:
    made = await recorded_earlier(tmp_path)
    _lan(override_ge3(made) if on_edge else profile_ge3(made))
    key, port = (SPOKE_2, OVERRIDE_GE3) if on_edge else (SPOKE, GE3)
    assert (await refused_run(made)).refused == apply_once(key, port)
    assert await roll_back_refused(made, Named(key, port)) == apply_once(key, port)
    folder, docs = made.folder, load(made.folder)
    named = Named(key, port)
    assert isinstance(
        await adopted(made.fake, docs, folder, made.state, named), Adopted
    )
    assert await adopted_converge(made.fake, folder, made.state)


async def test_adopting_a_port_whose_file_changed_side_states_no_setting_of_that_side(
    tmp_path: Path,
) -> None:
    made = await recorded_earlier(tmp_path)
    override_ge3(made)["wanOverlay"] = "AUTO_DISCOVERED"
    edit(made.folder, SPOKE_2_FILE, "GE3: {mode: wan", "GE3: {mode: lan")
    named = Named(SPOKE_2, OVERRIDE_GE3)
    documents = load(made.folder)
    result = await adopted(made.fake, documents, made.folder, made.state, named)
    assert isinstance(result, Adopted)
    file = yaml.safe_load((made.folder / SPOKE_2_FILE).read_text())
    port = file["overrides"]["interfaces"]["GE3"]
    assert port["mode"] == "wan"
    assert "segment" not in port


def test_the_state_of_a_kind_of_port_that_is_no_lag_is_kept() -> None:
    line = {"overrides.interfaces.CELL1.mode": "wan"}
    assert leaves_of(line) == {("overrides", "interfaces", "CELL1", "mode"): "wan"}


async def test_an_edit_beside_a_port_recorded_earlier_is_written_alone(
    tmp_path: Path,
) -> None:
    made = await recorded_earlier(tmp_path)
    edit(made.folder, SPOKE_2_FILE, "10.2.10.1/24", "10.2.10.9/24")
    before, sent = override_ge3(made).copy(), len(writes(made.fake))
    docs = load(made.folder)
    assert (await run(made.fake, docs, made.state)).ok
    assert writes(made.fake)[sent:] == [UPDATE]
    assert override_ge3(made) == before
    assert await converged(made.fake, docs, made.state)


async def test_rolling_back_a_port_recorded_without_advertise_is_refused(
    tmp_path: Path,
) -> None:
    made = await recorded_earlier(tmp_path)
    profile_ge3(made)["advertise"] = True
    refused = await roll_back_refused(made, Named(SPOKE, GE3))
    assert refused == apply_once(SPOKE, GE3)


async def test_rolling_back_another_field_beside_such_a_port_is_written(
    tmp_path: Path,
) -> None:
    made = await recorded_earlier(tmp_path)
    configuration = edge_configuration(made.fake, made.state, SPOKE_2)
    edit_corp_address(made.fake, configuration, "10.2.10.5")
    docs, sent = load(made.folder), len(writes(made.fake))
    named = Named(SPOKE_2, ("vlans", "corp", "address"))
    assert (await rolled(made.fake, docs, made.state, named)).ok
    assert writes(made.fake)[sent:] == [UPDATE]
    assert await converged(made.fake, docs, made.state)


async def test_an_override_recorded_without_advertise_and_given_back_is_refused(
    tmp_path: Path,
) -> None:
    made = await recorded_earlier(tmp_path)
    override_ge3(made)["override"] = False
    expected = apply_once(SPOKE_2, OVERRIDE_GE3)
    assert (await refused_run(made)).refused == expected
    given_back = Named(SPOKE_2, ("interfaces", "GE3"))
    assert await roll_back_refused(made, given_back) == expected


async def test_removing_an_override_recorded_without_advertise_is_refused(
    tmp_path: Path,
) -> None:
    made = await recorded_earlier(tmp_path)
    before, sent = store_text(made.state), len(writes(made.fake))
    report = await run(made.fake, DOCS, made.state)
    assert report.refused == apply_once(SPOKE_2, OVERRIDE_GE3)
    assert len(writes(made.fake)) == sent
    assert store_text(made.state) == before


def retired_early(key: ResourceKey) -> str:
    return (
        f"refused: {key.label}: recorded before pyvelo recorded every setting of a"
        " routed port, so pyvelo cannot tell whether it changed in the VCO; roll back"
        " to delete it, or restore its file to keep it"
    )


async def test_an_edge_with_an_override_recorded_earlier_is_retired_by_a_roll_back(
    tmp_path: Path,
) -> None:
    made = await recorded_earlier(tmp_path)
    docs, sent = retiring(load(made.folder), SPOKE_2), len(writes(made.fake))
    assert (await run(made.fake, docs, made.state)).refused == retired_early(SPOKE_2)
    assert len(writes(made.fake)) == sent
    assert (await rolled(made.fake, docs, made.state, Named(SPOKE_2))).ok
    assert writes(made.fake)[sent:] == [DELETE_EDGE]
    assert await converged(made.fake, docs, made.state)


def _lan(row: Row) -> None:
    row |= {"segmentId": 0, "wanOverlay": "DISABLED"}
    row["v6Detail"]["wanOverlay"] = "DISABLED"


def _given_back(row: Row) -> None:
    row["override"] = False


def _disabled(row: Row) -> None:
    row["disabled"] = True


def _mtu(row: Row) -> None:
    row["l2"]["MTU"] = 1400


HELD_DELETE: Final = f"refused: {SPOKE_2.label}: {RefusalKind.HELD_DELETE}"
RETIRED_CHANGES: Final[dict[str, tuple[Change, str]]] = {
    "description": (_described, retired_early(SPOKE_2)),
    "side": (_lan, retired_early(SPOKE_2)),
    "give-back": (
        _given_back,
        f"refused: {SPOKE_2.label}: {RefusalKind.RETIRED_CHANGED}",
    ),
    "disabled": (_disabled, HELD_DELETE),
    "MTU": (_mtu, HELD_DELETE),
}


@pytest.mark.parametrize(
    ("change", "refusal"), RETIRED_CHANGES.values(), ids=RETIRED_CHANGES
)
async def test_a_retired_edge_recorded_earlier_and_changed_in_the_vco_writes_nothing(
    tmp_path: Path, change: Change, refusal: str
) -> None:
    made = await recorded_earlier(tmp_path)
    change(override_ge3(made))
    docs, sent = retiring(load(made.folder), SPOKE_2), len(writes(made.fake))
    assert (await run(made.fake, docs, made.state)).refused == refusal
    assert len(writes(made.fake)) == sent


async def test_a_retired_edge_recorded_earlier_with_an_unread_port_is_told_to_leave_it(
    tmp_path: Path,
) -> None:
    made = await recorded_earlier(tmp_path)
    rows = edge_device_settings(made.fake, made.state)["routedInterfaces"]
    ge4 = row_named(rows, "GE4")
    ge4["override"] = True
    ge4["addressing"]["type"] = "PPPOE"
    docs, sent = retiring(load(made.folder), SPOKE_2), len(writes(made.fake))
    assert (await run(made.fake, docs, made.state)).refused == HELD_DELETE
    assert len(writes(made.fake)) == sent


async def test_a_profile_with_ports_recorded_earlier_is_retired_by_a_roll_back(
    tmp_path: Path,
) -> None:
    made = await recorded_earlier(tmp_path)
    docs = load(made.folder)
    assert (await run(made.fake, docs, made.state)).ok
    without_edges = retiring(docs, SPOKE_1, SPOKE_2)
    assert (await run(made.fake, without_edges, made.state)).ok
    record_without_port_settings(made.state)
    retired, sent = retiring(docs, SPOKE_1, SPOKE_2, SPOKE), len(writes(made.fake))
    assert (await run(made.fake, retired, made.state)).refused == retired_early(SPOKE)
    assert len(writes(made.fake)) == sent
    assert (await rolled(made.fake, retired, made.state, Named(SPOKE))).ok
    assert writes(made.fake)[sent:] == [DELETE_PROFILE]
    assert await converged(made.fake, retired, made.state)


async def test_a_retired_edge_whose_file_is_restored_applies_and_then_retires(
    tmp_path: Path,
) -> None:
    made = await recorded_earlier(tmp_path)
    docs = load(made.folder)
    retired = retiring(docs, SPOKE_2)
    assert (await run(made.fake, retired, made.state)).refused is not None
    assert (await run(made.fake, docs, made.state)).ok
    assert (await run(made.fake, retired, made.state)).ok


async def test_an_older_field_of_an_override_recorded_earlier_is_written_alone(
    tmp_path: Path,
) -> None:
    made = await recorded_earlier(tmp_path)
    static = GE3_YAML.replace("dhcp", "static, address: 192.0.2.2/30")
    edit(made.folder, SPOKE_2_FILE, GE3_YAML, static)
    before, sent = copy.deepcopy(override_ge3(made)), len(writes(made.fake))
    docs = load(made.folder)
    assert (await run(made.fake, docs, made.state)).ok
    assert writes(made.fake)[sent:] == [UPDATE]
    first_address = stamped("edge_routed_first_address")
    assert "dhcpServer" not in before
    addressing = {
        "type": "STATIC",
        "cidrIp": "192.0.2.2",
        "cidrPrefix": 30,
        "netmask": "255.255.255.252",
        "gateway": None,
    }
    assert override_ge3(made) == {
        **before,
        "addressing": {**before["addressing"], **addressing},
        "dhcpServer": {**as_object(first_address["dhcpServer"]), "options": []},
    }
    assert await converged(made.fake, docs, made.state)


async def test_a_rename_over_ports_recorded_without_advertise_is_sent_alone(
    tmp_path: Path,
) -> None:
    made = await recorded_earlier(tmp_path)
    docs, sent = spoke_renamed(made.folder), len(writes(made.fake))
    assert (await run(made.fake, docs, made.state)).ok
    assert writes(made.fake)[sent:] == [RENAME_PROFILE]
    after = stored(made.state).previous
    assert SPOKE not in after
    assert after[SPOKE_2].leaves["profile",] == SPOKE_X.name
    assert await converged(made.fake, docs, made.state)


async def test_lags_recorded_as_ports_are_dropped_and_a_rename_is_sent_alone(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    recorded = stored(state).previous
    with opened_store(state, "lab") as store:
        for key, flat in recorded.items():
            leaves = {**flat.leaves, **LAG_LEAVES.get(key.kind, {})}
            store.record(key, replace(flat, leaves=leaves))
    assert stored(state).previous == recorded
    docs, sent = spoke_renamed(copy_hub_and_spokes(tmp_path)), len(writes(fake))
    assert (await run(fake, docs, state)).ok
    assert writes(fake)[sent:] == [RENAME_PROFILE]
    assert await converged(fake, docs, state)


async def test_a_group_rename_over_ports_recorded_without_advertise_is_sent_alone(
    tmp_path: Path,
) -> None:
    made = await recorded_earlier(tmp_path)
    renamed(made.folder, GROUP, GROUP_X)
    edit(
        made.folder,
        SPOKE_FILE,
        "address_group: ut1-dc-servers",
        "address_group: ut1-dc-x",
    )
    docs, sent = load(made.folder), len(writes(made.fake))
    assert (await run(made.fake, docs, made.state)).ok
    assert writes(made.fake)[sent:] == [UPDATE_GROUP]
    assert await converged(made.fake, docs, made.state)


async def test_a_create_stopped_before_the_settings_existed_is_kept_and_rolls_back(
    tmp_path: Path,
) -> None:
    fake, _ = await stopped_while_building_spoke(tmp_path)
    record_without_port_settings(tmp_path)
    sent = len(writes(fake))
    report = await run(fake, DOCS, tmp_path)
    assert [g.key for g in report.guarded if g.needs is None] == [SPOKE]
    assert len(writes(fake)) == sent
    assert (await rolled(fake, DOCS, tmp_path, Named(SPOKE))).ok
    assert await converged(fake, DOCS, tmp_path)
