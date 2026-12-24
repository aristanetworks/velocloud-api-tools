import pickle
import uuid
from ipaddress import IPv4Address
from typing import Any, Final, NamedTuple

import pytest
from hypothesis import given
from hypothesis import strategies as st
from lab_stages import SPOKE_EDGES_STAGE, edited, readable
from put_context import LAWS, desired_at
from put_frames import PUT_FRAMES, frame_violations
from put_strategies import values_for
from pyvelo.manage.bindings.desired import PutError
from pyvelo.manage.bindings.puts import WAN_LINKS_PUT
from pyvelo.manage.bindings.wan_links_get import WAN_LINKS
from pyvelo.manage.model.wan_link import (
    ClassesOfService,
    ManualBandwidth,
    MeasuredBandwidth,
    ServiceClass,
    StaticSla,
    WanLink,
)
from pyvelo.manage.snapshot import EdgeWire
from pyvelo.wire import template
from wan_link_captures import CAPTURES, capture, changed, spoke_with, with_rows

UI_LOGICAL_ID: Final = "04b3834e-a55b-4104-8527-c1872fab44b2"
IDS: Final = ("internalId", "logicalId")
CTX: Final = desired_at(SPOKE_EDGES_STAGE)
FRAME: Final = PUT_FRAMES["Edge", "wan_links"]
LAW_STAGES: Final = tuple(sorted(p.stem for p in CAPTURES.glob("*.json")))
DISCOVERED: Final = {
    "discovery": "AUTO_DISCOVERED",
    "interfaces": ["GE5"],
    "internalId": "6b1e1f0e-6a4b-4f3e-9d55-5b8f3c7f6a01",
    "isp": "Example ISP",
    "networks": [{"internalId": "a4f52cbc-3572-4162-95d2-df7ac11160a8"}],
}
SLA: Final = StaticSla(latency_ms=50, jitter_ms=10, loss_pct=1)


def put(data: Any, value: dict[str, WanLink] | None) -> tuple[EdgeWire, EdgeWire]:
    wire, _ = spoke_with(data)
    return wire, WAN_LINKS_PUT.put(wire, value, CTX)


def links(wire: EdgeWire) -> list[Any]:
    data: Any = wire.modules["WAN"]["data"]
    return data["links"]


def reading(data: Any) -> dict[str, WanLink]:
    found = readable(WAN_LINKS.read(*spoke_with(data)).value)
    assert found is not None
    return found


def without_ids(row: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in row.items() if k not in IDS}


def without_class_ids(row: dict[str, Any]) -> dict[str, Any]:
    block = row["classesOfService"]
    classes = [
        {k: v for k, v in c.items() if k != "id"} for c in block["classesOfService"]
    ]
    return without_ids(row) | {
        "classesOfService": block | {"classesOfService": classes}
    }


def edited_link(stage_data: Any, **update: Any) -> tuple[Any, Any]:
    (name, link), *_ = reading(stage_data).items()
    _, written = put(stage_data, {name: link.model_copy(update=update)})
    return stage_data["links"][0], links(written)[0]


def test_the_new_link_template_is_the_ui_default_row() -> None:
    (row,) = capture("chk-31-e.01-add-user-link")["links"]
    expected = {k: v for k, v in row.items() if k not in {*IDS, "name", "interfaces"}}
    assert template("wan_link_row") == expected


class Created(NamedTuple):
    stage: str
    link: WanLink


CREATED: Final = (
    Created("chk-31-e.01-add-user-link", WanLink(mode="public", interfaces=("GE3",))),
    Created(
        "chk-wan-e.01-add-link",
        WanLink(mode="private", interfaces=("GE3",), vlan=104),
    ),
    Created(
        "chk-31-e.05-bandwidth",
        WanLink(
            mode="private",
            interfaces=("GE3",),
            vlan=104,
            mtu=1400,
            link_mode="backup",
            static_sla=SLA,
            bandwidth=ManualBandwidth(up_mbps=50, down_mbps=100),
        ),
    ),
)


@pytest.mark.parametrize("case", CREATED, ids=[c.stage for c in CREATED])
def test_a_new_link_is_the_row_the_ui_saves_with_new_ids(case: Created) -> None:
    (row,) = capture(case.stage)["links"]
    _, written = put({}, {row["name"]: case.link})
    (made,) = links(written)
    assert without_ids(made) == without_ids(row)
    assert made["logicalId"] != UI_LOGICAL_ID
    assert all(uuid.UUID(made[k]).version == 4 for k in IDS)


def test_new_links_with_classes_send_per_class_sla_as_numbers_and_new_class_ids() -> (
    None
):
    (row,) = capture("chk-wan-e.03-cos")["links"]
    link = reading(capture("chk-wan-e.03-cos"))["chk-wan-l1"]
    _, written = put({}, {"chk-wan-l1": link})
    (made,) = links(written)
    assert without_class_ids(made) == without_class_ids(row) | {"vlanId": 2}
    ids = [c["id"] for c in made["classesOfService"]["classesOfService"]]
    assert len(set(ids)) == 2
    assert all(uuid.UUID(i).version == 4 for i in ids)


def test_each_new_link_gets_its_own_ids() -> None:
    link = WanLink(mode="public", interfaces=("GE3",))
    _, written = put({}, {"a": link, "b": link.model_copy(update={"vlan": 5})})
    assert len({row[k] for row in links(written) for k in IDS}) == 4


class Edit(NamedTuple):
    case: str
    data: Any
    update: dict[str, Any]
    changes: dict[str, Any]


EDITS: Final = (
    Edit("MTU", capture("chk-wan-e.03-cos"), {"mtu": 1400}, {"MTU": 1400}),
    Edit(
        "learned and unknown keys are kept",
        changed(
            "chk-31-e.01-add-user-link",
            isp="Example ISP",
            publicIpAddress="198.51.100.7",
            lastActive="2026-12-17T10:00:00.000Z",
            networks=[{"internalId": "a4f52cbc-3572-4162-95d2-df7ac11160a8"}],
            futureKey={"a": 1},
        ),
        {"description": "LTE backup"},
        {"description": "LTE backup"},
    ),
    Edit(
        "custom VLAN off keeps the VLAN ID",
        capture("chk-wan-e.01-add-link"),
        {"vlan": None},
        {"customVlanId": False},
    ),
    Edit(
        "a dormant VLAN ID stays on another edit",
        capture("chk-wan-e.02-vlan-off"),
        {"overhead_bytes": 8},
        {"overheadBytes": 8},
    ),
    Edit(
        "measured bandwidth keeps the Mbps",
        capture("chk-31-e.05-bandwidth"),
        {"bandwidth": MeasuredBandwidth(measured="burst")},
        {"bwMeasurement": "STATIC"},
    ),
    Edit(
        "SLA off keeps the link SLA",
        capture("chk-31-e.03-static-sla"),
        {"static_sla": None},
        {"staticSlaEnabled": False},
    ),
    Edit(
        "classes off keep the classes and strict precedence",
        capture("chk-wan-e.03-cos"),
        {"classes_of_service": None},
        {"classesofServiceEnabled": False, "staticSlaEnabled": False},
    ),
    Edit(
        "an active link keeps its minimum active links",
        changed("chk-31-e.03-static-sla", minActiveLinks=2),
        {"link_mode": "active", "min_active_links": 1},
        {"backupOnly": False},
    ),
    Edit(
        "hot standby",
        capture("chk-31-e.03-static-sla"),
        {"link_mode": "hot_standby", "min_active_links": 3},
        {"backupOnly": False, "hotStandby": True, "minActiveLinks": 3},
    ),
    Edit(
        "a public link keeps the private link reachability",
        changed(
            "chk-wan-e.02-vlan-off",
            orchestratorServiceReachable=True,
            orchestratorServiceReachableBackup=False,
        ),
        {"mode": "public", "sdwan_reachable": False, "backup_reachable": True},
        {"mode": "PUBLIC"},
    ),
    Edit(
        "SD-WAN reachable",
        capture("chk-wan-e.01-add-link"),
        {"sdwan_reachable": True, "backup_reachable": False},
        {
            "orchestratorServiceReachable": True,
            "orchestratorServiceReachableBackup": False,
        },
    ),
    Edit(
        "manual bandwidth and link SLA as text",
        capture("chk-31-e.03-static-sla"),
        {
            "bandwidth": ManualBandwidth(up_mbps=2.5, down_mbps=1e-05),
            "static_sla": StaticSla(latency_ms=5, jitter_ms=1, loss_pct=0.5),
        },
        {
            "bwMeasurement": "USER_DEFINED",
            "upstreamMbps": "2.5",
            "downstreamMbps": "0.00001",
            "staticSLA": {"latencyMs": "5", "jitterMs": "1", "lossPct": "0.5"},
        },
    ),
    Edit(
        "source, next hop and access",
        capture("chk-31-e.01-add-user-link"),
        {
            "source": IPv4Address("192.0.2.10"),
            "next_hop": IPv4Address("192.0.2.1"),
            "access": "wireless",
        },
        {
            "sourceIpAddress": "192.0.2.10",
            "nextHopIpAddress": "192.0.2.1",
            "type": "WIRELESS",
        },
    ),
)


@pytest.mark.parametrize("edit", EDITS, ids=[e.case for e in EDITS])
def test_an_edit_writes_only_the_keys_of_what_changed(edit: Edit) -> None:
    before, after = edited_link(edit.data, **edit.update)
    assert after == before | edit.changes


def test_an_edit_keeps_class_ids_by_name_and_gives_a_new_class_a_new_id() -> None:
    data = capture("chk-wan-e.03-cos")
    link = reading(data)["chk-wan-l1"]
    assert link.classes_of_service is not None
    classes = link.classes_of_service.classes
    voice = classes["chk-voice"].model_copy(update={"bandwidth_pct": 20})
    bulk = ServiceClass(dscp=("CS1",), bandwidth_pct=10, static_sla=SLA)
    update = ClassesOfService(
        strict_ip_precedence=True,
        classes={"chk-voice": voice, "chk-data": classes["chk-data"], "bulk": bulk},
    )
    before, after = edited_link(data, classes_of_service=update)
    was = {c["name"]: c for c in before["classesOfService"]["classesOfService"]}
    now = {c["name"]: c for c in after["classesOfService"]["classesOfService"]}
    assert now["chk-voice"] == was["chk-voice"] | {"bandwidthPct": 20}
    assert now["chk-data"] == was["chk-data"]
    assert now["bulk"]["id"] not in {c["id"] for c in was.values()}
    assert now["bulk"]["staticSLA"] == {"latencyMs": 50, "jitterMs": 10, "lossPct": 1}


def test_classes_on_a_row_without_a_class_block_start_from_the_ui_block() -> None:
    data = capture("chk-wan-e.01-add-link")
    del data["links"][0]["classesOfService"]
    voice = ServiceClass(dscp=("EF",), bandwidth_pct=100, default=True)
    update = ClassesOfService(classes={"voice": voice})
    _, after = edited_link(data, classes_of_service=update)
    assert after["classesOfService"]["classId"] is None
    assert [c["name"] for c in after["classesOfService"]["classesOfService"]] == [
        "voice"
    ]


def test_a_new_class_without_a_static_sla_is_sent_with_a_zero_sla() -> None:
    data = capture("chk-wan-e.01-add-link")
    voice = ServiceClass(dscp=("EF",), bandwidth_pct=100, default=True)
    _, after = edited_link(
        data, classes_of_service=ClassesOfService(classes={"voice": voice})
    )
    [row] = after["classesOfService"]["classesOfService"]
    assert row["staticSLA"] == {"latencyMs": 0, "jitterMs": 0, "lossPct": 0}
    assert after["staticSlaEnabled"] is False


def test_a_rename_keeps_the_row_and_its_ids() -> None:
    data = capture("chk-wan-e.01-add-link")
    link = reading(data)["chk-wan-l1"].model_copy(update={"renamed_from": "chk-wan-l1"})
    _, written = put(data, {"isp-a": link})
    assert links(written) == [data["links"][0] | {"name": "isp-a"}]


def test_a_rename_to_a_name_already_held_is_refused() -> None:
    data = capture("chk-wan-e.05-two-ports")
    held = reading(data)
    link = held["chk-wan-l2"].model_copy(update={"renamed_from": "chk-wan-l1"})
    with pytest.raises(PutError, match="'chk-wan-l2' is already a link"):
        put(data, {"chk-wan-l2": link})


def put_beside(
    data: Any, value: dict[str, WanLink], qos: Any
) -> tuple[EdgeWire, EdgeWire]:
    wire, _ = spoke_with(data)
    wire = edited(wire, lambda modules: modules.update(QOS={"data": qos}))
    return wire, WAN_LINKS_PUT.put(wire, value, CTX)


def test_deleting_a_link_another_setting_uses_is_refused() -> None:
    data = capture("chk-wan-e.05-two-ports")
    kept = reading(data)["chk-wan-l1"]
    used = {"segments": [{"rules": [{"linkInternalLogicalId": "x"}]}]}
    _, written = put_beside(data, {"chk-wan-l1": kept}, used)
    assert links(written) == [data["links"][0]]
    gone = data["links"][1]["internalId"]
    used["segments"][0]["rules"][0]["linkInternalLogicalId"] = gone
    with pytest.raises(PutError, match="'chk-wan-l2' would be removed, but the edge's"):
        put_beside(data, {"chk-wan-l1": kept}, used)


def test_renaming_a_class_another_setting_uses_is_refused() -> None:
    data = capture("chk-wan-e.03-cos")
    (name, link), *_ = reading(data).items()
    cos = link.classes_of_service
    assert cos is not None
    old, *_ = cos.classes
    classes = {("x" if n == old else n): c for n, c in cos.classes.items()}
    update = {"classes_of_service": cos.model_copy(update={"classes": classes})}
    renamed = {name: link.model_copy(update=update)}
    held = {
        c["name"]: c["id"]
        for c in data["links"][0]["classesOfService"]["classesOfService"]
    }
    used = {"segments": [{"rules": [{"linkCosLogicalId": held[old]}]}]}
    with pytest.raises(PutError, match=f"class {old!r} would be removed"):
        put_beside(data, renamed, used)


def test_two_links_renamed_from_one_are_refused() -> None:
    data = capture("chk-wan-e.01-add-link")
    link = reading(data)["chk-wan-l1"].model_copy(update={"renamed_from": "chk-wan-l1"})
    with pytest.raises(PutError, match="'chk-wan-l1' is named by 'a' and 'b'"):
        put(data, {"a": link, "b": link})


def test_a_user_link_the_value_leaves_out_is_deleted_and_discovered_rows_kept() -> None:
    data = with_rows("chk-wan-e.05-two-ports", DISCOVERED)
    kept = reading(data)["chk-wan-l1"]
    _, written = put(data, {"chk-wan-l1": kept})
    assert links(written) == [data["links"][0], DISCOVERED]


def test_a_link_on_a_port_with_a_discovered_link_is_refused() -> None:
    data = with_rows("chk-wan-e.01-add-link", DISCOVERED)
    link = reading(data)["chk-wan-l1"].model_copy(update={"interfaces": ("GE5",)})
    with pytest.raises(PutError, match="'chk-wan-l1': GE5 also carries a discovered"):
        put(data, {"chk-wan-l1": link})


def test_writing_no_links_keeps_a_module_that_has_none() -> None:
    for data in ({}, capture("chk-31-e.07-delete-user-link")):
        wire, written = put(data, None)
        assert written.modules["WAN"] == wire.modules["WAN"]


def test_writing_no_links_deletes_every_user_link() -> None:
    _, written = put(with_rows("chk-wan-e.05-two-ports", DISCOVERED), None)
    assert links(written) == [DISCOVERED]


def test_an_edge_without_a_wan_module_is_refused() -> None:
    wire, _ = spoke_with(None)
    with pytest.raises(PutError, match="module WAN links is not read"):
        WAN_LINKS_PUT.put(wire, {}, CTX)


@pytest.mark.parametrize("stage", LAW_STAGES)
@LAWS
@given(data=st.data())
def test_put_reads_back_keeps_its_frame_and_leaves_its_input(
    stage: str, data: st.DataObject
) -> None:
    wire, names = spoke_with(capture(stage))
    if not isinstance(WAN_LINKS.read(wire, names).value, dict | None):
        pytest.skip(f"{stage}: the links are held")
    value: Any = data.draw(values_for("wan_links", wire, CTX))
    before = pickle.dumps(wire)
    written = WAN_LINKS_PUT.put(wire, value, CTX)
    assert pickle.dumps(wire) == before
    assert frame_violations(FRAME, wire, written) == []
    assert WAN_LINKS.read(written, names).value == value


@pytest.mark.parametrize("stage", LAW_STAGES)
def test_writing_what_was_read_changes_nothing(stage: str) -> None:
    wire, names = spoke_with(capture(stage))
    value = WAN_LINKS.read(wire, names).value
    if not isinstance(value, dict | None):
        pytest.skip(f"{stage}: the links are held")
    written = WAN_LINKS_PUT.put(wire, value, CTX)
    assert written.modules["WAN"] == wire.modules["WAN"]
