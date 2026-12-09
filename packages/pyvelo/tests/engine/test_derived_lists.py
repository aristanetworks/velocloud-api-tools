import copy
from typing import Any, Final, cast

import pytest
import ui_bases
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.contracts import ModuleStep
from pyvelo.engine.document import Context
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import refusals
from pyvelo.engine.inventory import block_view
from pyvelo.engine.json import Json
from pyvelo.engine.places import Scope
from pyvelo.engine.repairs import stored_repairs
from pyvelo.engine.schedule import Plan
from pyvelo.engine.schema import schema_of

DS: Final = "deviceSettings"
EDGE: Final = Scope("edge", DS)
MODEL: Final = "edge6X0"
CONFIG: Final = 100

type Raw = dict[str, Any]


def _port(name: str, *vlans: int, **held: Any) -> Raw:
    block = ui_bases.ui_module("deviceSettings")["models"][MODEL]
    row = copy.deepcopy(block["lan"]["interfaces"][0])
    return {**row, "name": name, "vlanIds": list(vlans), **held}


def _network(name: str, vlan: int, *ports: str) -> Raw:
    row = copy.deepcopy(ui_bases.ui_module("deviceSettings")["lan"]["networks"][0])
    return {**row, "name": name, "vlanId": vlan, "interfaces": list(ports)}


def _settings(ports: list[Raw] | None, networks: list[Raw]) -> Raw:
    data = ui_bases.ui_module("deviceSettings", layer="edge")
    lan = {**data["lan"], "networks": networks}
    if ports is not None:
        lan["interfaces"] = ports
    data["lan"] = lan
    return data


def _stored() -> Raw:
    return _settings(
        [_port("GE3", 41), _port("GE4", 42)],
        [_network("north", 41, "GE3"), _network("south", 42, "GE4")],
    )


def _plan(stored: Any, doc: Any, profile: Any = None, model: str | None = None) -> Plan:
    units = {DS: Unit(DS, 10, 5, stored, {})}
    facts = Facts(models={CONFIG: model} if model else {})
    held = None if profile is None else {DS: profile}
    return plan_configuration(
        "edge", CONFIG, units, {DS: doc}, facts, Context(EDGE), profile=held
    )


def _ends(plan: Plan) -> Any:
    return plan.ends[DS]


def _lists(plan: Plan) -> dict[int, Json]:
    lan = _ends(plan)["lan"]
    return {n["vlanId"]: n.get("interfaces") for n in lan["networks"]}


def test_a_new_network_lists_its_enabled_ports_in_port_order() -> None:
    ports = [
        _port("GE5", 42, 41),
        _port("GE3", 41),
        _port("GE6", 41, disabled=True),
        _port("GE4", 43),
    ]
    stored = _settings(
        ports, [_network("south", 42, "GE5"), _network("west", 43, "GE4")]
    )
    plan = _plan(stored, {"lan": {"networks": {"41": {"name": "north"}}}})
    assert refusals(plan.findings) == ()
    assert _lists(plan) == {41: ["GE5", "GE3"], 42: ["GE5"], 43: ["GE4"]}


def test_a_new_network_with_no_ports_on_its_vlan_lists_none() -> None:
    plan = _plan(_stored(), {"lan": {"networks": {"43": {"name": "east"}}}})
    assert refusals(plan.findings) == ()
    assert _lists(plan) == {41: ["GE3"], 42: ["GE4"], 43: []}


def test_a_port_given_a_vlan_lists_itself_on_that_network_in_the_payload() -> None:
    plan = _plan(_stored(), {"lan": {"interfaces": {"GE4": {"vlanIds": [41]}}}})
    assert refusals(plan.findings) == ()
    assert _lists(plan) == {41: ["GE3", "GE4"], 42: []}


def test_a_new_network_lists_the_ports_already_on_its_vlan() -> None:
    stored = _settings([_port("GE3", 41, 43)], [_network("north", 41, "GE3")])
    plan = _plan(stored, {"lan": {"networks": {"43": {"name": "east"}}}})
    assert refusals(plan.findings) == ()
    assert _lists(plan) == {41: ["GE3"], 43: ["GE3"]}


def test_stated_network_interface_lists_move_the_ports_they_name() -> None:
    networks = {"north": {"interfaces": ["GE4"]}, "south": {"interfaces": ["GE3"]}}
    plan = _plan(_stored(), {"lan": {"networks": networks}})
    assert refusals(plan.findings) == ()
    assert _lists(plan) == {41: ["GE4"], 42: ["GE3"]}
    ports = {p["name"]: p["vlanIds"] for p in _ends(plan)["lan"]["interfaces"]}
    assert ports == {"GE3": [42], "GE4": [41]}


def test_a_new_network_listing_a_port_moves_the_port_onto_it() -> None:
    doc = {
        "lan": {
            "networks": {
                "north": {"interfaces": []},
                "43": {"name": "east", "interfaces": ["GE3"]},
            }
        }
    }
    plan = _plan(_stored(), doc)
    assert refusals(plan.findings) == ()
    assert _lists(plan) == {41: [], 42: ["GE4"], 43: ["GE3"]}


def test_a_network_list_adding_an_access_port_without_its_old_vlan_is_refused() -> None:
    plan = _plan(
        _stored(), {"lan": {"networks": {"north": {"interfaces": ["GE3", "GE4"]}}}}
    )
    (refused,) = refusals(plan.findings)
    assert refused.rule == "access_port_one_vlan"
    why = cast("str", cast("dict[str, Json]", refused.data)["why"])
    assert "[42, 41]" in why
    assert "give the port one VLAN in its vlanIds" in why
    assert "take it off its old VLAN's list" in why


def test_a_trunk_port_taken_off_its_untagged_vlan_is_refused() -> None:
    trunk = _port("GE3", 41, 42, portMode="trunk", untaggedVlan=41)
    stored = _settings(
        [trunk, _port("GE4", 42)],
        [_network("north", 41, "GE3"), _network("south", 42, "GE3", "GE4")],
    )
    plan = _plan(stored, {"lan": {"networks": {"north": {"interfaces": []}}}})
    (refused,) = refusals(plan.findings)
    assert refused.rule == "relation_broken"
    why = cast("str", cast("dict[str, Json]", refused.data)["why"])
    assert "untaggedVlan" in why
    assert "set the port's untaggedVlan" in why


@pytest.mark.parametrize(
    "doc",
    [
        {"lan": {"networks": {"north": {"interfaces": ["GE3"], "cost": 7}}}},
        {
            "lan": {
                "interfaces": {"GE4": {"vlanIds": [41]}},
                "networks": {"north": {"interfaces": ["GE3", "GE4"]}},
            }
        },
    ],
    ids=["unchanged ports", "ports changed with it"],
)
def test_a_stated_list_equal_to_the_ports_is_accepted(doc: Any) -> None:
    plan = _plan(_stored(), doc)
    assert refusals(plan.findings) == ()
    ports = _ends(plan)["lan"]["interfaces"]
    on_41 = [p["name"] for p in ports if 41 in p["vlanIds"]]
    assert sorted(cast("list[str]", _lists(plan)[41])) == sorted(on_41)


def test_network_interfaces_read_back_plans_nothing() -> None:
    first = _plan(_stored(), {"lan": {"interfaces": {"GE4": {"vlanIds": [41]}}}})
    saved = _ends(first)
    assert _lists(first)[41] == ["GE3", "GE4"]
    again = _plan(saved, {"lan": {"networks": {"north": {"cost": 7}}}})
    assert refusals(again.findings) == ()
    assert _lists(again) == _lists(first)
    assert _ends(again)["lan"]["networks"][0]["cost"] == 7


def test_an_edge_without_ports_of_its_own_is_judged_by_its_profile_s_ports() -> None:
    profile = ui_bases.ui_module("deviceSettings")
    profile["lan"]["networks"] = [_network("north", 41)]
    profile["models"][MODEL]["lan"]["interfaces"] = [_port("GE3", 41), _port("GE4", 41)]
    stored = _settings(None, [_network("north", 41)])
    found = [
        cast("dict[str, Json]", r.reason)["interfaces"]
        for r in stored_repairs(
            schema_of(DeviceSettingsData),
            stored,
            EDGE,
            profile=block_view(profile, MODEL),
        )
        if r.kind == "membership_disagrees"
    ]
    assert found == [["GE3", "GE4"]]


def test_a_save_that_writes_no_device_settings_leaves_stored_lists_alone() -> None:
    stored = _settings([_port("GE3", 41)], [_network("north", 41)])
    plan = _plan(stored, {})
    assert plan.rounds == ()


def _routed(name: str, *members: str, **held: Any) -> Raw:
    row = ui_bases.ui_routed(name)
    if name.startswith("LAG"):
        row["slaveInterfaces"] = [{"name": m} for m in members]
    return {**row, **held}


def _model_row(name: str, *members: str) -> Raw:
    block = ui_bases.ui_module("deviceSettings")["models"][MODEL]
    (row,) = (r for r in block["routedInterfaces"] if r["name"] == name)
    if name.startswith("LAG"):
        row["slaveInterfaces"] = [{"name": m} for m in members]
    return copy.deepcopy(row)


def _lag_settings(*rows: Raw) -> Raw:
    data = ui_bases.ui_module("deviceSettings", layer="edge")
    data["routedInterfaces"] = list(rows)
    return data


def _slaves(plan: Plan) -> dict[str, Json]:
    return {r["name"]: r.get("slave") for r in _ends(plan)["routedInterfaces"]}


def test_a_lag_member_is_written_as_a_slave_and_a_removed_member_is_not() -> None:
    stored = _lag_settings(
        _routed("GE5"), _routed("GE6", slave=True), _routed("LAG1", "GE6")
    )
    doc = {
        "routedInterfaces": {
            "LAG1": {"slaveInterfaces": [{"name": "GE5"}]},
        }
    }
    plan = _plan(stored, doc)
    assert refusals(plan.findings) == ()
    assert _slaves(plan) == {"GE5": True, "GE6": False, "LAG1": None}


@pytest.mark.parametrize(
    ("override", "flags"),
    [
        pytest.param(False, {"GE5": True, "GE6": False, "LAG1": None}, id="inherited"),
        pytest.param(True, {"GE5": None, "GE6": True, "LAG1": None}, id="overridden"),
    ],
)
def test_slave_flags_follow_effective_lag_membership(
    *, override: bool, flags: dict[str, Json]
) -> None:
    profile = ui_bases.ui_module("deviceSettings")
    profile["models"][MODEL]["routedInterfaces"] = [
        _model_row("GE5"),
        _model_row("GE6"),
        _model_row("LAG1", "GE5"),
    ]
    stored = _lag_settings(
        _routed("GE5"),
        _routed("GE6", slave=True),
        _routed("LAG1", "GE6", override=override),
    )
    doc = {"routedInterfaces": {"GE5": {"advertise": True}}}
    plan = _plan(stored, doc, profile, MODEL)
    assert refusals(plan.findings) == ()
    assert _slaves(plan) == flags
    (step,) = (s for batch in plan.rounds for s in batch if isinstance(s, ModuleStep))
    assert step.data == _ends(plan)


def test_a_stated_slave_flag_that_differs_from_the_lag_members_is_refused() -> None:
    stored = _lag_settings(_routed("GE5"), _routed("LAG1"))
    doc = {"routedInterfaces": {"GE5": {"slave": True}}}
    (refused,) = refusals(_plan(stored, doc).findings)
    assert refused.rule == "slave_follows_lag_members"
    why = str(refused.data["why"])
    assert "GE5" in why
    assert "slaveInterfaces" in why


def test_a_stated_slave_flag_equal_to_the_lag_members_is_accepted() -> None:
    stored = _lag_settings(_routed("GE5"), _routed("LAG1"))
    doc = {
        "routedInterfaces": {
            "GE5": {"slave": True},
            "LAG1": {"slaveInterfaces": [{"name": "GE5"}]},
        }
    }
    plan = _plan(stored, doc)
    assert refusals(plan.findings) == ()
    assert _slaves(plan)["GE5"] is True


def test_slave_flags_read_back_plans_nothing() -> None:
    stored = _lag_settings(_routed("GE5"), _routed("LAG1"))
    first = _plan(
        stored, {"routedInterfaces": {"LAG1": {"slaveInterfaces": [{"name": "GE5"}]}}}
    )
    assert _slaves(first)["GE5"] is True
    again = _plan(_ends(first), {"routedInterfaces": {"GE5": {"advertise": True}}})
    assert refusals(again.findings) == ()
    assert _slaves(again) == _slaves(first)
