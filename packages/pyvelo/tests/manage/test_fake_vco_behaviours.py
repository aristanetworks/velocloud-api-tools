import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final, NamedTuple, cast

import pytest
from execute_helpers import configuration_named, edge_configuration_named
from fake_vco import EDGE_LIST, ENABLE_HUB, MOVE, STACK, UPDATE, FakeVco, held, rpc
from fake_vco_behaviours import NotModelled, Row, group_ids_used
from fake_vco_groups import DELETE_GROUP
from fake_vco_hubs import DELETE_PROFILE
from fake_vco_renames import RENAME_EDGE, RENAME_PROFILE, UPDATE_GROUP
from fill_helpers import completed_settings, row_named, rows_by_name
from lab_replay import lab_edge_module
from lab_stages import FIXTURES, VLAN_UI, WRITE_CHECKS, stage_json
from manage_testing.answers import ERRORS
from pyvelo.client.enums.edge import ModelNumber
from pyvelo.client.schemas.edge import CreateEdge, EnableEdgeBackHaul, EnableEdgeHub
from pyvelo.core.json import (
    Json,
    JsonPath,
    is_dict,
    is_list,
    map_nodes,
    map_scalars,
)
from pyvelo.manage.bindings.helpers import module_refs
from pyvelo.manage.bindings.rules_get import ADDRESS_GROUP_REF, SERVICE_GROUP_REF
from pyvelo.wire.fills import completed, newest_fill
from rule_match_cases import SG
from wire_approx import comparable

HUB_REF = "deviceSettings:vpn:edgeHub"
FIXED = {"macAddress": "00:00:5e:00:53:01", "lanIp": "192.0.2.9", "description": ""}
MASK_24 = "255.255.255.0"
CHECK2 = "02-profile-vlan-edge-rows"
CHECK3 = "03-edge-prefix"
CHECK10 = "10-vlan-pool-prefixes"
CHECK11 = "11-vpn-off"
VPN_BACK_ON = WRITE_CHECKS / "pairs" / "vpn-back-on.json"
CHECK17 = WRITE_CHECKS.parent / "runs" / "check-17-assign"


def found(stage: str, root: Path = FIXTURES) -> Row:
    return cast("Row", stage_json(stage, root))


def module(stage: Row, kind: str, name: str, which: str = "deviceSettings") -> Row:
    return stage[kind][name]["modules"][which]


def save(fake: FakeVco, row: Row, data: Json, refs: Json) -> Row:
    update = {"data": copy.deepcopy(data), "refs": copy.deepcopy(refs)}
    params = {"id": row["id"], "_update": update, "returnData": True}
    return rpc(fake, UPDATE, params)


def unscrubbed(row: Row) -> Row:
    found = copy.deepcopy(row)
    lab = lab_edge_module("deviceSettings")["data"]["zscaler"]["deployment"]
    zscaler = found["data"].get("zscaler") or {}
    if zscaler.get("deployment") == dict.fromkeys(lab, "<redacted>"):
        zscaler["deployment"] = copy.deepcopy(lab)
    return found


def swapped(value: Json, names: dict[Any, Any]) -> Json:
    return map_scalars(value, lambda _, scalar: names.get(scalar, scalar))


def ref_data(row: Row) -> dict[str, Json]:
    refs = cast("dict[str, Row]", row.get("refs") or {})
    return {name: ref["data"] for name, ref in refs.items() if is_dict(ref)}


async def test_provisioning_copies_the_profiles_routed_rows() -> None:
    fake = FakeVco("03-hub-ge4-routed")
    after = found("04-hub-edge-provisioned")
    record = after["edges"]["ut1-hub-1"]["record"]
    made = await fake.client().edge.create_edge.send(
        CreateEdge(
            configuration_id=after["profiles"]["ut1-hub"]["record"]["id"],
            name="ut1-hub-1",
            model_number=ModelNumber.EDGE6_X0,
            edge_license_id=record["licenses"][0]["id"],
        )
    )
    (vnf,) = (o for o in fake.store.objects.values() if o.get("edgeId") == made.id_)
    (want,) = after["services"]
    names = {k: want[k] for k in ("id", "logicalId", "name")}
    names = {vnf[k]: v for k, v in names.items()} | {made.id_: record["id"]}
    config_id = fake.store.stacks[made.id_].edge
    for which in ("deviceSettings", "firewall"):
        expected = unscrubbed(module(after, "edges", "ut1-hub-1", which))
        assert swapped(comparable(held(fake, config_id, which)), names) == comparable(
            expected
        )
    keys = ("id", "logicalId", "name", "type", "object", "data", "edgeId")
    assert swapped({k: vnf[k] for k in keys}, names) == {k: want[k] for k in keys}


async def test_provisioning_copies_the_profiles_vlan_rows_with_the_models_ports() -> (
    None
):
    stage = "11-vpn-off.0-setup"
    fake = FakeVco(stage, root=WRITE_CHECKS)
    before = found(stage, WRITE_CHECKS)
    made = await fake.client().edge.create_edge.send(
        CreateEdge(
            configuration_id=before["profiles"]["chk-11-hp"]["record"]["id"],
            name="chk-11-h2",
            model_number=ModelNumber.EDGE6_X0,
            edge_license_id=fake.store.object_store.licenses[0]["id"],
        )
    )
    (vnf,) = (o for o in fake.store.objects.values() if o.get("edgeId") == made.id_)
    (want,) = (s for s in before["services"] if s["type"] == "securityVnf")
    names = {vnf[k]: want[k] for k in ("id", "logicalId", "name")}
    config_id = fake.store.stacks[made.id_].edge
    expected = unscrubbed(module(before, "edges", "chk-11-h"))
    row = held(fake, config_id)
    assert swapped(comparable(row), names) == comparable(expected)
    assert [(n["vlanId"], n["interfaces"]) for n in row["data"]["lan"]["networks"]] == [
        (1, ["GE1", "GE2"])
    ]


async def test_enabling_a_hub_creates_its_service_and_ref() -> None:
    fake = FakeVco("07-spoke-profile-created")
    after = found("08-hub-designated")
    spoke = module(after, "profiles", "ut1-spoke")
    hub_row = spoke["refs"][HUB_REF]
    _ = await fake.client().edge.enable_edge_hub.send(
        EnableEdgeHub(
            id_=after["edges"]["ut1-hub-1"]["record"]["id"],
            configuration_id=spoke["configurationId"],
            module_id=spoke["id"],
            segment_object_id=hub_row["segmentObjectId"],
        )
    )
    (service,) = (o for o in fake.store.objects.values() if o["type"] == "edgeHub")
    (want,) = (s for s in after["services"] if s["type"] == "edgeHub")
    names = {service["id"]: want["id"], service["logicalId"]: want["logicalId"]}
    row = held(fake, spoke["configurationId"])
    assert swapped(comparable(row["refs"]), names) == comparable(spoke["refs"])
    assert ref_data(row) == ref_data(spoke)
    keys = ("id", "logicalId", "name", "type", "data", "edgeId")
    assert swapped({k: service[k] for k in keys}, names) == {k: want[k] for k in keys}


async def test_the_backhaul_call_sets_only_the_role() -> None:
    fake = FakeVco("06-backhaul-role.3-backhaul-off-ref-copy", root=WRITE_CHECKS)
    after = found("06-backhaul-role.4-enable-backhaul-id", WRITE_CHECKS)
    spoke = module(after, "profiles", "chk-6-sp")
    _ = await fake.client().edge.enable_edge_backhaul.send(
        EnableEdgeBackHaul(
            id_=after["edges"]["chk-6-h"]["record"]["id"],
            configuration_id=spoke["configurationId"],
            module_id=spoke["id"],
            segment_object_id=spoke["refs"][HUB_REF]["segmentObjectId"],
        )
    )
    for kind in ("profiles", "edges"):
        for entry in after[kind].values():
            for which, expected in entry["modules"].items():
                row = held(fake, expected["configurationId"], which)
                assert comparable(row) == comparable(expected)
                assert ref_data(row) == ref_data(expected)
    for service in after["services"]:
        assert fake.store.objects[service["id"]]["data"] == service["data"]


def test_a_save_reissues_ref_row_ids() -> None:
    fake = FakeVco("10-vlans")
    before = module(found("10-vlans"), "profiles", "ut1-spoke")
    after = module(found("11-spoke-prune-models"), "profiles", "ut1-spoke")
    assert "result" in save(fake, before, after["data"], before["refs"])
    row = held(fake, before["configurationId"])
    assert comparable(row) == comparable(after)

    def rows(of: Row) -> dict[str, Row]:
        return cast("dict[str, Row]", of["refs"])

    assert {r["id"] for r in rows(row).values()}.isdisjoint(
        r["id"] for r in rows(before).values()
    )
    targets = ("enterpriseObjectId", "segmentObjectId")
    assert {n: [r[k] for k in targets] for n, r in rows(row).items()} == {
        n: [r[k] for k in targets] for n, r in rows(before).items()
    }


def profile_write(check: str, before: str, after: str) -> None:
    number = check[:2].lstrip("0")
    profile, edge = f"chk-{number}-p", f"chk-{number}-e"
    start = found(f"{check}.{before}", WRITE_CHECKS)
    end = found(f"{check}.{after}", WRITE_CHECKS)
    fake = FakeVco(f"{check}.{before}", root=WRITE_CHECKS)
    sent = module(start, "profiles", profile)
    assert "result" in save(
        fake, sent, module(end, "profiles", profile)["data"], sent["refs"]
    )
    expected = module(end, "edges", edge)
    row = held(fake, expected["configurationId"])
    assert comparable(row) == comparable(expected)
    assert row["version"] == module(start, "edges", edge)["version"]


def test_a_profile_write_adds_edge_rows_for_a_new_vlan() -> None:
    profile_write(CHECK2, "0-setup", "1-add-vlan-and-change-lease")


def test_a_profile_write_removes_edge_rows_of_a_deleted_vlan() -> None:
    profile_write(
        CHECK2, "1-add-vlan-and-change-lease", "2-remove-addressed-per-edge-vlan"
    )


def test_a_profile_rewrite_keeps_an_edge_prefix() -> None:
    profile_write(CHECK3, "2-edge-prefix-25-pool-fitted", "3-profile-rewrite")


def test_a_profile_write_keeps_an_edges_fixed_ips() -> None:
    start, end = found("10-fixed-ip", VLAN_UI), found("12-profile-lease", VLAN_UI)
    fake = FakeVco("10-fixed-ip", root=VLAN_UI)
    sent = module(start, "profiles", "chk-vlan-p")
    data = module(end, "profiles", "chk-vlan-p")["data"]
    assert "result" in save(fake, sent, data, sent["refs"])
    expected = module(end, "edges", "chk-vlan-e")
    assert comparable(held(fake, expected["configurationId"])) == comparable(expected)


@pytest.mark.parametrize(
    ("before", "after"),
    [("34-cbh-off", "35-scratch-vlan"), ("35-scratch-vlan", "36-scratch-removed")],
)
def test_a_profile_write_keeps_an_edge_override_row(before: str, after: str) -> None:
    start, end = found(before), found(after)
    fake = FakeVco(before)
    sent = module(start, "profiles", "ut1-spoke")
    data = module(end, "profiles", "ut1-spoke")["data"]
    assert "result" in save(fake, sent, data, sent["refs"])
    for edge in ("ut1-spoke-1", "ut1-spoke-2"):
        expected = module(end, "edges", edge)
        assert comparable(held(fake, expected["configurationId"])) == comparable(
            expected
        )

    def overrides(row: Row) -> list[Row]:
        return [n for n in row["data"]["lan"]["networks"] if n.get("override")]

    spoke = module(start, "edges", "ut1-spoke-2")
    (guest,) = overrides(spoke)
    assert guest["name"] == "guest"
    assert overrides(held(fake, spoke["configurationId"])) == [guest]


def test_a_vlan_id_change_drops_the_edge_address_as_the_lab_does() -> None:
    stage = f"{CHECK2}.1-add-vlan-and-change-lease"
    fake = FakeVco(stage, root=WRITE_CHECKS)
    start = found(stage, WRITE_CHECKS)
    sent = module(start, "profiles", "chk-2-p")
    data = copy.deepcopy(sent["data"])
    guest = row_named(data["lan"]["networks"], "guest")
    guest["vlanId"] = 30
    data["models"]["edge6X0"]["lan"]["interfaces"][1]["vlanIds"] = [30]
    assert "result" in save(fake, sent, data, sent["refs"])
    edge = module(start, "edges", "chk-2-e")["configurationId"]
    rows = {n["vlanId"]: n for n in held(fake, edge)["data"]["lan"]["networks"]}
    assert 20 not in rows
    assert (rows[30]["cidrIp"], rows[30]["cidrPrefix"]) == (None, None)


def ge5_of(rows: list[Row]) -> Row:
    return row_named(rows, "GE5")


def hub_with_ge5(change: Callable[[Row], None]) -> tuple[FakeVco, Row, Row]:
    stage = "05-hub-edge-ge4-bgp"
    fake, start = FakeVco(stage), found(stage)
    sent = module(start, "profiles", "ut1-hub")
    data = copy.deepcopy(sent["data"])
    change(ge5_of(data["models"]["edge6X0"]["routedInterfaces"]))
    edge = module(start, "edges", "ut1-hub-1")
    return fake, edge, {**sent, "data": data}


def test_a_profile_interface_change_reaches_the_edges_copied_row() -> None:
    fake, edge, profile = hub_with_ge5(lambda r: r.update(disabled=True))
    assert "result" in save(fake, profile, profile["data"], profile["refs"])
    rows = held(fake, edge["configurationId"])["data"]["routedInterfaces"]
    assert ge5_of(rows)["disabled"] is True


def test_a_profile_interface_change_over_an_edited_edge_row_is_not_modelled() -> None:
    fake, edge, profile = hub_with_ge5(lambda r: r.update(disabled=True))
    settings = held(fake, edge["configurationId"])
    data = copy.deepcopy(settings["data"])
    ge5_of(data["routedInterfaces"])["mtu"] = 1400
    assert "result" in save(fake, settings, data, settings.get("refs"))
    with pytest.raises(NotModelled, match="'GE5' that an edge changed"):
        _ = save(fake, profile, profile["data"], profile["refs"])


def test_a_profile_interface_change_leaves_an_edge_override_row() -> None:
    fake, edge, profile = hub_with_ge5(lambda r: r.update(disabled=True))
    settings = held(fake, edge["configurationId"])
    data = copy.deepcopy(settings["data"])
    ge5_of(data["routedInterfaces"]).update(override=True, mtu=1400)
    assert "result" in save(fake, settings, data, settings.get("refs"))
    assert "result" in save(fake, profile, profile["data"], profile["refs"])
    rows = held(fake, edge["configurationId"])["data"]["routedInterfaces"]
    assert ge5_of(rows) == ge5_of(data["routedInterfaces"])


def routed_by_name(data: Row) -> dict[str, Row]:
    return rows_by_name(copy.deepcopy(data["routedInterfaces"]))


def routed_rows(fake: FakeVco, edge: Row) -> dict[str, Row]:
    return routed_by_name(held(fake, edge["configurationId"])["data"])


def filled_edge(fake: FakeVco, edge: Row, profile: Row) -> Row:
    settings = held(fake, edge["configurationId"])
    data = completed_settings(settings["data"], profile["data"])
    assert "result" in save(fake, settings, data, settings.get("refs"))
    return copy.deepcopy(held(fake, edge["configurationId"]))


def test_a_profile_write_only_filling_routed_rows_leaves_the_edges_rows() -> None:
    fake, edge, profile = hub_with_ge5(lambda _: None)
    before = routed_rows(fake, edge)
    data = completed("deviceSettings", profile["data"], newest_fill())
    assert "result" in save(fake, profile, data, profile["refs"])
    assert routed_rows(fake, edge) == before


def test_a_profile_interface_change_rewrites_a_filled_edge_row() -> None:
    fake, edge, profile = hub_with_ge5(lambda r: r.update(disabled=True))
    filled = filled_edge(fake, edge, profile)
    assert "result" in save(fake, profile, profile["data"], profile["refs"])
    ge5 = ge5_of(profile["data"]["models"]["edge6X0"]["routedInterfaces"])
    rows = routed_rows(fake, edge)
    assert rows["GE5"] == ge5
    kept = rows_by_name(filled["data"]["routedInterfaces"])
    assert rows | {"GE5": None} == kept | {"GE5": None}


def vlans(data: Row) -> dict[int, Row]:
    return {n["vlanId"]: n for n in data["lan"]["networks"]}


def spoke_vlan_write(
    change: Callable[[dict[int, Row]], None],
) -> tuple[Row, Row, Row]:
    stage = "34-cbh-off"
    fake, start = FakeVco(stage), found(stage)
    sent = module(start, "profiles", "ut1-spoke")
    edge = module(start, "edges", "ut1-spoke-2")
    before = filled_edge(fake, edge, sent)
    data = copy.deepcopy(sent["data"])
    change(vlans(data))
    assert "result" in save(fake, sent, data, sent["refs"])
    return before, held(fake, edge["configurationId"]), data


def ospf_on_30_and_none_on_10(rows: dict[int, Row]) -> None:
    rows[30]["ospf"] = {"enabled": True, "area": 0, "passiveInterface": False}
    del rows[10]["ospf"], rows[10]["override"]


def test_a_profile_vlan_write_takes_the_profile_rows_ospf_and_drops_dhcp_override() -> (
    None
):
    before, after, profile = spoke_vlan_write(ospf_on_30_and_none_on_10)
    was, now = vlans(before["data"]), vlans(after["data"])
    assert now[30]["ospf"] == vlans(profile)[30]["ospf"]
    assert (now[10]["ospf"], now[10]["override"]) == (was[10]["ospf"], False)
    assert was[10]["dhcp"]["override"] is False
    assert all("override" not in now[v]["dhcp"] for v in (10, 30))
    assert now[20] == was[20]


class _SpokeWrite(NamedTuple):
    before: dict[int, Row]
    after: dict[int, Row]
    answer: Row


def spoke_profile_write(
    edge: str,
    prepare_edge_rows: Callable[[Row], None],
    change: Callable[[Row], None],
) -> _SpokeWrite:
    stage = "34-cbh-off"
    fake, start = FakeVco(stage), found(stage)
    sent = module(start, "profiles", "ut1-spoke")
    config = module(start, "edges", edge)["configurationId"]
    prepare_edge_rows(held(fake, config)["data"])
    before = copy.deepcopy(vlans(held(fake, config)["data"]))
    data = copy.deepcopy(sent["data"])
    change(data)
    answer = save(fake, sent, data, sent["refs"])
    return _SpokeWrite(before, vlans(held(fake, config)["data"]), answer)


def guest_removed(data: Row) -> None:
    data["lan"]["networks"] = [n for n in data["lan"]["networks"] if n["vlanId"] != 20]
    for port in data["models"]["edge6X0"]["lan"]["interfaces"]:
        port["vlanIds"] = [v for v in port.get("vlanIds") or [] if v != 20]


def renamed_guest(data: Row) -> None:
    vlans(data)[20]["name"] = "guests"


def cams_added(data: Row) -> None:
    cams = copy.deepcopy(vlans(data)[30]) | {"vlanId": 50, "name": "cams"}
    data["lan"]["networks"].append(cams)


def edge_only_50(data: Row) -> None:
    row = copy.deepcopy(vlans(data)[20])
    data["lan"]["networks"].append(
        row | {"vlanId": 50, "name": "edgeonly", "interfaces": []}
    )


def own_port_on_20(data: Row) -> None:
    data["lan"]["interfaces"] = [{"name": "GE1", "disabled": True, "vlanIds": [20]}]


def unchanged(_: Row) -> None:
    pass


def voice_lease_changed(data: Row) -> None:
    vlans(data)[30]["dhcp"]["leaseTimeSeconds"] = 3600


def shared_guest(data: Row) -> None:
    vlans(data)[20].update(
        bindEdgeAddress=True, cidrIp="172.16.20.1", cidrPrefix=24, netmask=MASK_24
    )


def test_a_profile_vlan_made_shared_readdresses_edge_rows_as_the_vco_does() -> None:
    def fixed(data: Row) -> None:
        vlans(data)[20]["fixedIp"] = [FIXED]

    before, after, answer = spoke_profile_write("ut1-spoke-1", fixed, shared_guest)
    assert "result" in answer
    assert before[20]["cidrIp"] != "172.16.20.1"
    keys = ("cidrIp", "cidrPrefix", "netmask", "bindEdgeAddress")
    assert [after[20][key] for key in keys] == ["172.16.20.1", 24, MASK_24, False]
    assert after[20]["fixedIp"] == [FIXED]


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"fixedIp": [{"lanIp": "192.0.2.9"}]}, "NW00000020"),
        ({"cidrIp": None}, "AL00000006"),
    ],
)
def test_an_edge_write_with_an_address_that_does_not_fit_is_refused_as_the_vco_does(
    change: Row, code: str
) -> None:
    fake = FakeVco("34-cbh-off")
    config = module(found("34-cbh-off"), "edges", "ut1-spoke-1")["configurationId"]
    settings = held(fake, config)
    data = copy.deepcopy(settings["data"])
    rows = vlans(data)
    if "cidrIp" in change:
        change = {"cidrIp": rows[10]["cidrIp"], "cidrPrefix": rows[10]["cidrPrefix"]}
    rows[20].update(change)
    answer = save(fake, settings, data, settings.get("refs"))["error"]
    assert [entry["code"] for entry in answer["data"]["error"]] == [code]


def with_cams(name: str, segment_id: int) -> Callable[[Row], None]:
    def change(data: Row) -> None:
        edge_only_50(data)
        own = {"name": name, "segmentId": segment_id, "cidrIp": "10.2.50.1"}
        vlans(data)[50] |= own

    return change


@pytest.mark.parametrize(
    ("name", "segment_id", "accepted"),
    [("Guest", 0, False), ("Guest", 1, True), ("cams", 0, True)],
)
def test_an_edge_write_with_two_vlans_of_one_name_in_a_segment_is_refused(
    name: str, segment_id: int, *, accepted: bool
) -> None:
    fake, start = FakeVco("34-cbh-off"), found("34-cbh-off")
    edge = module(start, "edges", "ut1-spoke-2")
    before = copy.deepcopy(held(fake, edge["configurationId"])["data"])
    data = copy.deepcopy(before)
    with_cams(name, segment_id)(data)
    answer = save(fake, edge, data, edge["refs"])
    assert ("result" in answer) is accepted
    if not accepted:
        assert [e["message"] for e in answer["error"]["data"]["error"]] == [
            f'VLAN name must be unique vlanId={n}. Segment: "Global Segment"'
            for n in (50, 20)
        ]
        assert held(fake, edge["configurationId"])["data"] == before


def test_a_profile_write_that_gives_a_local_vlans_name_is_accepted() -> None:
    _, after, answer = spoke_profile_write(
        "ut1-spoke-2", with_cams("guests", 0), renamed_guest
    )
    assert "result" in answer
    assert after[20]["name"] == after[50]["name"] == "guests"


def test_a_profile_vlan_rename_renames_an_edge_override_row_as_the_vco_does() -> None:
    before, after, answer = spoke_profile_write("ut1-spoke-2", unchanged, renamed_guest)
    assert "result" in answer
    assert after[20] == before[20] | {"name": "guests"}


def test_a_profile_vlan_delete_leaves_an_edge_override_row_as_the_vco_does() -> None:
    before, after, answer = spoke_profile_write(
        "ut1-spoke-2", own_port_on_20, guest_removed
    )
    assert "result" in answer
    assert after[20] == before[20] | {"interfaces": []}


def test_a_profile_vlan_write_keeps_an_edge_only_row_as_the_vco_does() -> None:
    before, after, answer = spoke_profile_write(
        "ut1-spoke-2", edge_only_50, voice_lease_changed
    )
    assert "result" in answer
    assert after[50] == before[50]


def test_a_profile_vlan_added_over_an_edge_only_row_takes_it_over_as_the_vco_does() -> (
    None
):
    before, after, answer = spoke_profile_write("ut1-spoke-2", edge_only_50, cams_added)
    assert "result" in answer
    assert after[50] == before[50] | {"name": "cams"}


def test_a_profile_vlan_delete_an_edge_port_names_is_refused_as_the_vco_does() -> None:
    before, after, answer = spoke_profile_write(
        "ut1-spoke-1", own_port_on_20, guest_removed
    )
    assert answer["error"]["data"]["error"] == [
        {
            "path": "ospf.20",
            "message": (
                "VLAN ID [20] cannot be removed, in use by edge [ut1-spoke-1 (GE1)]"
            ),
            "code": "VLAN0000001",
        }
    ]
    assert after == before


def ge2_taken_over_with_50(data: Row) -> None:
    edge_only_50(data)
    data["lan"]["interfaces"] = [
        {"name": "GE2", "portMode": "trunk", "vlanIds": [10, 20, 30, 50]}
    ]


def ge1_on_guest(data: Row) -> None:
    ports = data["models"]["edge6X0"]["lan"]["interfaces"]
    row_named(ports, "GE1")["vlanIds"] = [20]


def test_a_profile_port_change_lists_each_vlans_ports_edge_rows_first() -> None:
    _, after, answer = spoke_profile_write(
        "ut1-spoke-2", ge2_taken_over_with_50, ge1_on_guest
    )
    assert "result" in answer
    ports = {vlan: row["interfaces"] for vlan, row in after.items()}
    assert ports == {10: ["GE2"], 20: ["GE2", "GE1"], 30: ["GE2"], 50: ["GE2"]}


def dhcp_and_ospf_override(rows: dict[int, Row]) -> dict[int, tuple[object, object]]:
    return {
        vlan: (row["dhcp"].get("override"), row["ospf"].get("override"))
        for vlan, row in rows.items()
    }


def test_a_profile_port_change_drops_inherited_vlan_rows_dhcp_and_ospf_override() -> (
    None
):
    before, after, answer = spoke_profile_write("ut1-spoke-2", unchanged, ge1_on_guest)
    assert "result" in answer
    assert dhcp_and_ospf_override(before) == {
        10: (False, False),
        20: (True, True),
        30: (None, None),
    }
    assert dhcp_and_ospf_override(after) == {
        10: (None, None),
        20: (True, True),
        30: (None, None),
    }


def test_a_profile_vlan_write_keeps_the_edges_filled_routed_rows() -> None:
    def lease(rows: dict[int, Row]) -> None:
        rows[30]["dhcp"]["leaseTimeSeconds"] = 3600

    before, after, profile = spoke_vlan_write(lease)
    kept = routed_by_name(after["data"])
    assert kept == routed_by_name(before["data"])
    profile_rows = routed_by_name(profile["models"]["edge6X0"])
    assert "losDetection" not in profile_rows["GE3"]["l2"]
    assert "losDetection" in kept["GE3"]["l2"]


def test_a_profile_vpn_change_adds_empty_nsd_routes_to_its_edges() -> None:
    stage = "04-hub-edge-provisioned"
    fake, start = FakeVco(stage), found(stage)
    sent = module(start, "profiles", "ut1-hub")
    data = copy.deepcopy(sent["data"])
    data["segments"][0]["vpn"]["edgeToEdge"] = True
    assert "result" in save(fake, sent, data, sent["refs"])
    edge = module(start, "edges", "ut1-hub-1")["configurationId"]
    routes = held(fake, edge)["data"]["segments"][0]["routes"]
    assert (routes["nsd"], routes["nsdV6"]) == ([], [])


def test_a_profile_write_without_a_vpn_change_adds_no_nsd_routes() -> None:
    stage = "04-hub-edge-provisioned"
    fake, start = FakeVco(stage), found(stage)
    sent = module(start, "profiles", "ut1-hub")
    assert "result" in save(fake, sent, sent["data"], sent["refs"])
    edge = module(start, "edges", "ut1-hub-1")["configurationId"]
    assert "nsd" not in held(fake, edge)["data"]["segments"][0]["routes"]


def test_dropping_a_groups_last_rule_drops_its_ref_row_as_the_lab_does() -> None:
    start, end = found("17-spoke-edges"), found("22-remove-block-x")
    fake = FakeVco("17-spoke-edges")
    sent = module(start, "profiles", "ut1-spoke", "firewall")
    data = module(end, "profiles", "ut1-spoke", "firewall")["data"]
    assert "result" in save(fake, sent, data, sent["refs"])
    assert "refs" not in held(fake, sent["configurationId"], "firewall")


def test_moving_an_edge_rewrites_its_vlan_rows_as_the_lab_does() -> None:
    before, after = (f"17-assign-other-vlans.{s}" for s in ("0-setup", "1-assign-to-b"))
    fake = FakeVco(before, root=CHECK17)
    start, end = found(before, CHECK17), found(after, CHECK17)
    edge = start["edges"]["chk-17-e"]
    params = {
        "edgeId": edge["record"]["id"],
        "configurationId": start["profiles"]["chk-17-b"]["record"]["id"],
    }
    assert rpc(fake, MOVE, params)["result"] == {"affectedRows": 1, "rows": 1}
    expected = module(end, "edges", "chk-17-e")
    got = held(fake, expected["configurationId"])
    assert comparable(got["data"]) == comparable(expected["data"])


def device_settings_save(before: str, after: str, kind: str, name: str) -> Row:
    fake = FakeVco(f"{CHECK10}.{before}", root=WRITE_CHECKS)
    sent = module(found(f"{CHECK10}.{before}", WRITE_CHECKS), kind, name)
    expected = module(found(f"{CHECK10}.{after}", WRITE_CHECKS), kind, name)
    assert "result" in save(fake, sent, expected["data"], sent["refs"])
    row = held(fake, sent["configurationId"])
    assert comparable(row) == comparable(expected)
    return row


def test_a_first_edge_device_settings_save_fills_nothing() -> None:
    _ = device_settings_save("1-profile-pools", "2-edge-addresses", "edges", "chk-10-e")


def test_a_profile_saved_once_through_the_api_has_no_first_save_fill() -> None:
    row = device_settings_save("0-setup", "1-profile-pools", "profiles", "chk-10-p")
    assert set(row["data"]) == {
        "ccFirewall",
        "fips",
        "globalIPv6Settings",
        "l2Settings",
        "lan",
        "lldp",
        "models",
        "radioSettings",
        "segments",
        "softwareUpdate",
    }


def test_a_first_firewall_save_fills_nothing() -> None:
    check = "07-firewall-on-create"
    fake = FakeVco(f"{check}.0-setup", root=WRITE_CHECKS)
    sent = module(
        found(f"{check}.0-setup", WRITE_CHECKS), "profiles", "chk-7-p", "firewall"
    )
    expected = module(
        found(f"{check}.1-first-save-unchanged", WRITE_CHECKS),
        "profiles",
        "chk-7-p",
        "firewall",
    )
    assert "result" in save(fake, sent, expected["data"], sent.get("refs"))
    row = held(fake, sent["configurationId"], "firewall")
    assert comparable(row) == comparable(expected) == comparable(sent)


def test_an_edge_write_missing_a_vlan_address_is_refused() -> None:
    stage = f"{CHECK10}.1-profile-pools"
    fake = FakeVco(stage, root=WRITE_CHECKS)
    sent = module(found(stage, WRITE_CHECKS), "edges", "chk-10-e")
    answer = save(fake, sent, sent["data"], sent["refs"])["error"]
    entries = cast("list[Row]", answer["data"]["error"])
    assert [e.pop("message") for e in entries] == [
        "Missing cidr IP address VLAN id [1]"
    ]
    (recorded,) = (
        e for e in ERRORS if e.condition == "Missing cidr IP address VLAN id [<id>]"
    )
    assert answer == recorded.answer
    assert recorded.source == (
        "code NW00000000 and message recorded 2026-12-14;"
        " the rest assumed as the DS00000010 answer"
    )
    assert fake.store.vpn_check
    assert held(fake, sent["configurationId"])["version"] == sent["version"]


@pytest.mark.parametrize("flag", [{"override": False}, {}])
def test_an_edge_write_with_an_inherited_static_port_unaddressed_is_refused(
    flag: Row,
) -> None:
    fake, edge, _ = hub_with_ge5(lambda _: None)
    settings = held(fake, edge["configurationId"])
    data = copy.deepcopy(settings["data"])
    ge5 = ge5_of(data["routedInterfaces"])
    ge5.pop("override", None)
    ge5.update(flag)
    ge5["addressing"] |= {"type": "STATIC", "cidrIp": None}
    answer = save(fake, settings, data, settings.get("refs"))["error"]
    codes = [entry["code"] for entry in answer["data"]["error"]]
    assert codes == ["INADDR00005", "INADDR00007", "INADDR00014"]
    assert held(fake, edge["configurationId"])["version"] == settings["version"]


def vpn_turned_off(which: str) -> None:
    fake = FakeVco(f"{CHECK11}.2-restore", root=WRITE_CHECKS)
    start = module(found(f"{CHECK11}.2-restore", WRITE_CHECKS), "profiles", "chk-11-sp")
    end = found(f"{CHECK11}.3-vpn-off-cleared", WRITE_CHECKS)
    assert "result" in save(
        fake, start, module(end, "profiles", "chk-11-sp")["data"], start["refs"]
    )
    expected = module(end, "profiles", "chk-11-sp", which)
    assert comparable(held(fake, start["configurationId"], which)) == comparable(
        expected
    )


def test_turning_a_vpn_off_keeps_the_hub_row_as_the_vco_does() -> None:
    vpn_turned_off("deviceSettings")


def test_turning_conditional_backhaul_off_clears_the_qos_marks_as_the_vco_does() -> (
    None
):
    vpn_turned_off("QOS")


def qos_marks(row: Row) -> set[bool]:
    return {
        rule["action"]["allowConditionalBh"]
        for entry in row["data"]["segments"]
        for rule in [*entry["rules"], *entry["defaults"]]
    }


def test_turning_conditional_backhaul_back_on_sets_the_qos_marks_as_the_vco_does() -> (
    None
):
    pair = json.loads(VPN_BACK_ON.read_text())
    stage = f"{CHECK11}.3-vpn-off-cleared"
    fake = FakeVco(stage, root=WRITE_CHECKS)
    sent = module(found(stage, WRITE_CHECKS), "profiles", "chk-11-sp")
    data = copy.deepcopy(sent["data"])
    (segment,) = data["segments"]
    assert segment["vpn"] == pair["before"]["vpn"]
    (hub,) = pair["sent"]["vpn"]["backHaulEdges"]
    seed_hub = sent["refs"][HUB_REF]["data"]["logicalId"]
    segment["vpn"] = swapped(pair["sent"]["vpn"], {hub["logicalId"]: seed_hub})
    config_id = sent["configurationId"]
    before = set(pair["before"]["allowConditionalBh"].values())
    assert qos_marks(held(fake, config_id, "QOS")) == before == {False}
    assert "result" in save(fake, sent, data, sent["refs"])
    after = set(pair["after"]["allowConditionalBh"].values())
    assert qos_marks(held(fake, config_id, "QOS")) == after == {True}


def by_name(rows: dict[int, Row], name: str) -> Row:
    (found,) = (row for row in rows.values() if row["name"] == name)
    return found


def ref_rows(fake: FakeVco, ref: str) -> list[Row]:
    return [
        row
        for module in fake.store.rows.values()
        for name, held in (module.get("refs") or {}).items()
        if name == ref
        for row in (held if isinstance(held, list) else [held])
    ]


def ref_names(fake: FakeVco, ref: str) -> list[str]:
    return [row["name"] for row in ref_rows(fake, ref)]


def renamed(fake: FakeVco, method: str, number: int, name: str) -> Json:
    params = {"id": number, "enterpriseId": 1, "_update": {"name": name}}
    return rpc(fake, method, params)["result"]


def test_renaming_a_profile_changes_only_its_name_as_the_vco_does() -> None:
    fake = FakeVco("17-spoke-edges")
    services = copy.deepcopy(fake.store.objects)
    profile = by_name(fake.store.configurations, "ut1-spoke")
    assert renamed(fake, RENAME_PROFILE, profile["id"], "ut1-spoke-x") == {"rows": 1}
    assert profile["name"] == "ut1-spoke-x"
    assert fake.store.objects == services


def test_renaming_a_hub_keeps_its_service_and_listing_names_as_the_vco_does() -> None:
    fake = FakeVco("17-spoke-edges")
    listed = ref_names(fake, HUB_REF)
    hub = by_name(fake.store.edges, "ut1-hub-1")
    assert renamed(fake, RENAME_EDGE, hub["id"], "ut1-core-1") == {"rows": 1}
    assert hub["name"] == "ut1-core-1"
    assert ref_names(fake, HUB_REF) == listed == ["ut1-hub-1_11871_59415_26614"]
    service = by_name(fake.store.objects, listed[0])
    assert service["data"]["logicalId"] == hub["logicalId"]


def test_renaming_a_group_renames_its_rule_ref_rows_as_the_vco_does() -> None:
    fake = FakeVco("17-spoke-edges")
    group = by_name(fake.store.objects, "ut1-dc-servers")
    params = {"id": group["id"], "enterpriseId": 1, "name": "ut1-dc"}
    refused = rpc(fake, UPDATE_GROUP, params)["error"]
    assert (refused["code"], refused["message"]) == (
        -32603,
        "data object is not an array",
    )
    assert ref_names(fake, ADDRESS_GROUP_REF) == ["ut1-dc-servers"]
    answer = rpc(fake, UPDATE_GROUP, params | {"data": group["data"]})
    assert answer["result"] == {"rows": 1}
    assert (group["name"], ref_names(fake, ADDRESS_GROUP_REF)) == ("ut1-dc", ["ut1-dc"])


def test_changing_a_group_rewrites_its_rule_ref_rows_data_as_the_vco_does() -> None:
    fake = FakeVco("17-spoke-edges")
    group = by_name(fake.store.objects, "ut1-dc-servers")
    data = [{"ip": "10.98.0.0", "mask": "255.255.0.0", "rule_type": "prefix"}]
    params = {"id": group["id"], "enterpriseId": 1, "data": data}
    assert rpc(fake, UPDATE_GROUP, params)["result"] == {"rows": 1}
    rows = ref_rows(fake, ADDRESS_GROUP_REF)
    assert [(row["name"], row["data"]) for row in rows] == [("ut1-dc-servers", data)]


def without_rules_on(value: Json, group: str) -> Json:
    def kept(_: JsonPath, node: Json) -> Json:
        if not is_list(node):
            return node
        return [
            item
            for item in node
            if not (is_dict(item) and group in group_ids_used(item.get("match")))
        ]

    return map_nodes(value, kept)


def test_the_fake_refuses_deleting_a_referenced_group_as_the_vco_does() -> None:
    fake = FakeVco("17-spoke-edges")
    group = by_name(fake.store.objects, "ut1-dc-servers")
    before = copy.deepcopy(fake.store.rows)
    answer = rpc(fake, DELETE_GROUP, {"id": group["id"], "enterpriseId": 1})
    assert answer["error"]["code"] == -32603
    assert answer["error"]["message"] == f"Object with id:{group['id']} is in use"
    assert group["id"] in fake.store.objects
    assert fake.store.rows == before
    users = [
        row
        for row in fake.store.rows.values()
        if group["logicalId"] in json.dumps(row["data"])
    ]
    assert [row["name"] for row in users] == ["firewall"]
    for row in users:
        data = without_rules_on(row["data"], group["logicalId"])
        assert data != row["data"]
        assert "result" in save(fake, row, data, row["refs"])
    assert ref_names(fake, ADDRESS_GROUP_REF) == []
    answer = rpc(fake, DELETE_GROUP, {"id": group["id"], "enterpriseId": 1})
    assert answer["result"] == {"rows": 1}
    assert group["id"] not in fake.store.objects


def group_names(module: Row) -> list[str]:
    refs = (ADDRESS_GROUP_REF, SERVICE_GROUP_REF)
    return [str(row["name"]) for ref in refs for row in module_refs(module, ref)]


RULE_MODULES_OF_EACH: Final = [
    (configuration_named, "ut1-spoke", "firewall"),
    (configuration_named, "ut1-spoke", "QOS"),
    (edge_configuration_named, "ut1-spoke-1", "firewall"),
]


@pytest.mark.parametrize(("find", "name", "module"), RULE_MODULES_OF_EACH)
@pytest.mark.parametrize("stale", [False, True], ids=["stored", "skipped"])
@pytest.mark.parametrize("refs", [None, {}], ids=["refs left out", "empty refs"])
def test_a_changed_write_sets_the_group_refs_from_the_rules_sent_as_the_vco_does(
    find: Callable[[FakeVco, str], int],
    name: str,
    module: str,
    *,
    stale: bool,
    refs: Json,
) -> None:
    fake = FakeVco("17-spoke-edges")
    row = held(fake, find(fake, name), module)
    group = by_name(fake.store.objects, "ut1-dc-servers")
    fake.store.add_object(990_001, logical_id=SG, name="web", type_="port_group")
    match: Json = {"dAddressGroup": group["logicalId"], "sPortGroup": SG}
    rule: Json = {"name": "x", "match": match, "action": {}}
    section = "outbound" if module == "firewall" else "rules"
    entry: Json = {"segment": {"name": "Global Segment"}, section: [rule]}
    before = copy.deepcopy(row["data"])

    def write(data: Json, sent: Json) -> list[str]:
        update = {"data": data} | ({} if sent is None else {"refs": sent})
        version = "stale" if stale else held(fake, find(fake, name), module)["version"]
        params = {"id": row["id"], "version": version, "_update": update}
        assert rpc(fake, UPDATE, params)["result"] == {"rows": 0 if stale else 1}
        return group_names(held(fake, find(fake, name), module))

    assert write({"segments": [entry]}, refs) == ["ut1-dc-servers", "web"]
    assert (held(fake, find(fake, name), module)["data"] == before) is stale
    assert write({"segments": []}, refs) == []


def test_an_unchanged_write_adds_the_group_refs_sent_and_removes_none() -> None:
    fake = FakeVco("17-spoke-edges")
    profile = configuration_named(fake, "ut1-spoke")
    row = held(fake, profile, "QOS")
    listing = copy.deepcopy(row)
    group = by_name(fake.store.objects, "ut1-dc-servers")
    fake.store.add_ref_row(listing, ADDRESS_GROUP_REF, group["id"])
    assert group_names(row) == []
    for refs in (listing["refs"], {}):
        assert "result" in save(fake, row, row["data"], refs)
        assert group_names(held(fake, profile, "QOS")) == ["ut1-dc-servers"]


def test_deleting_a_profile_that_lists_a_hub_drops_its_listing_service() -> None:
    fake = FakeVco("08-hub-designated")
    (spoke,) = (
        c for c in fake.store.configurations.values() if c["name"] == "ut1-spoke"
    )
    listings = [
        o
        for o in fake.store.objects.values()
        if o["type"] == "edgeHub" and f"_{spoke['id']}_" in o["name"]
    ]
    assert listings
    answer = rpc(fake, DELETE_PROFILE, {"id": spoke["id"], "enterpriseId": 1})
    assert "result" in answer
    assert all(o["id"] not in fake.store.objects for o in listings)


def test_a_profile_write_with_two_vlans_of_one_name_in_a_segment_is_refused() -> None:
    def another_guest(data: Row) -> None:
        rows = data["lan"]["networks"]
        rows.append(vlans(data)[20] | {"vlanId": 60, "name": "GUEST"})

    before, after, answer = spoke_profile_write(
        "ut1-spoke-2", lambda _: None, another_guest
    )
    assert {(e["code"], e["path"]) for e in answer["error"]["data"]["error"]} == {
        ("SEN00000005", "segment.0.network.name")
    }
    assert after == before


@pytest.mark.parametrize("sent", [None, {"enabled": False}])
def test_a_profile_write_without_fips_stores_it_as_off(sent: Json) -> None:
    fake = FakeVco("34-cbh-off")
    row = held(fake, configuration_named(fake, "ut1-spoke"))
    data = {k: v for k, v in row["data"].items() if k != "fips"}
    assert "result" in save(fake, row, data, row["refs"])
    assert held(fake, row["configurationId"])["data"]["fips"] == {"enabled": False}
    assert "result" in save(fake, row, data | {"fips": sent}, row["refs"])
    assert held(fake, row["configurationId"])["data"]["fips"] == sent


@pytest.mark.parametrize(
    ("update", "kept"), [({}, True), ({"name": "deviceSettings"}, False)]
)
def test_an_edge_write_that_names_its_module_drops_the_hub_interconnect(
    update: Row, *, kept: bool
) -> None:
    fake = FakeVco("34-cbh-off")
    row = held(fake, edge_configuration_named(fake, "ut1-spoke-2"))
    data = copy.deepcopy(row["data"])
    data["segments"][0]["hubInterconnect"] = {"enabled": True}
    sent = {"id": row["id"], "_update": {"data": data} | update}
    assert "result" in rpc(fake, UPDATE, sent)
    stored = held(fake, row["configurationId"])["data"]["segments"][0]
    assert ("hubInterconnect" in stored) is kept


def test_an_edges_own_configuration_says_what_kind_it_is() -> None:
    fake = FakeVco("34-cbh-off")
    for edge in fake.store.edges:
        own, profile = rpc(fake, STACK, {"edgeId": edge})["result"]
        assert own["logicalId"]
        assert own["configurationType"] == profile["configurationType"]
        assert own["schemaVersion"] == profile["schemaVersion"]


@pytest.mark.parametrize("params", [{}, {"with": ["licenses"]}])
def test_the_edge_list_is_a_page_only_with_a_limit(params: Row) -> None:
    fake = FakeVco("34-cbh-off")
    rows = rpc(fake, EDGE_LIST, params)["result"]
    assert len(rows) == len(fake.store.edges)
    assert rpc(fake, EDGE_LIST, params | {"limit": 500})["result"]["data"] == rows


def test_a_hub_call_names_its_edge_by_id_or_edge_id() -> None:
    fake, start = FakeVco("17-spoke-edges"), found("17-spoke-edges")
    spoke = module(start, "profiles", "ut1-spoke")
    hub, other = (
        start["edges"][n]["record"]["id"] for n in ("ut1-hub-1", "ut1-spoke-1")
    )
    at = {
        "configurationId": spoke["configurationId"],
        "moduleId": spoke["id"],
        "segmentObjectId": spoke["refs"][HUB_REF]["segmentObjectId"],
    }
    made = [
        rpc(fake, ENABLE_HUB, at | named)["result"]["id"]
        for named in ({"edgeId": hub}, {"id": hub}, {"id": hub, "edgeId": other})
    ]
    assert len(set(made)) == 1
    (refused,) = rpc(fake, ENABLE_HUB, at)["error"]["data"]["error"]
    assert refused["code"] == "ENABLE_EDGE_FOR_EDGE_HUB_0001"
