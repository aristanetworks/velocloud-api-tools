import copy
import json
from ipaddress import IPv4Address
from typing import Any, Final, NamedTuple

import pytest
from lab_stages import LAB, SPOKE_EDGES_STAGE, edge_at, edited
from pyvelo.config.bindings.base import Read, Unrepresentable
from pyvelo.config.bindings.wan_links_get import WAN_LINKS
from pyvelo.config.model.wan_link import (
    ClassesOfService,
    ManualBandwidth,
    MeasuredBandwidth,
    ServiceClass,
    StaticSla,
    WanLink,
)
from pyvelo.config.read import read_edge

CAPTURES: Final = LAB / "wan_links"
PLAN_CASES: Final = (
    "no links",
    "discovered rows only",
    "public, UI defaults",
    "custom VLAN",
    "dormant VLAN",
    "manual bandwidth",
    "measured",
    "backup, hot standby",
    "link SLA",
    "classes",
    "learned values",
    "held: both kinds of link on one port",
    "held: private network set",
    "held: IPv6 or dual stack",
    "held: per-link DSCP",
    "held: 802.1P",
    "held: encryption off",
    "held: no port",
    "held: a port the model cannot state",
    "held: duplicate user link names",
    "held: a value outside what the model accepts",
    "held: a wireless type other than terrestrial",
    "held: a name the Name type refuses",
)
SLA: Final = StaticSla(latency_ms=50, jitter_ms=10, loss_pct=1)
L1: Final = "WAN link 'chk31-link1'"


def capture(stage: str) -> Any:
    return json.loads((CAPTURES / f"{stage}.json").read_text())


def changed(stage: str, **keys: Any) -> Any:
    data = capture(stage)
    data["links"][0] |= keys
    return data


def with_rows(stage: str, *rows: Any) -> Any:
    data = capture(stage)
    data["links"] += rows
    return data


DISCOVERED_GE4: Final = {"discovery": "AUTO_DISCOVERED", "interfaces": ["GE4"]}
DISCOVERED_GE3: Final = DISCOVERED_GE4 | {"interfaces": ["GE3"]}
UI_DEFAULTS: Final = {"chk31-link1": WanLink(mode="public", interfaces=("GE3",))}
PRIVATE_L1: Final = WanLink(mode="private", interfaces=("GE3",))
BACKUP: Final = WanLink(
    mode="private", interfaces=("GE3",), link_mode="backup", static_sla=SLA
)

CLASSES_L1: Final = WanLink(
    mode="private",
    interfaces=("GE3",),
    classes_of_service=ClassesOfService(
        strict_ip_precedence=True,
        classes={
            "chk-voice": ServiceClass(dscp=("EF",), bandwidth_pct=30, static_sla=SLA),
            "chk-data": ServiceClass(
                dscp=("AF11",),
                bandwidth_pct=70,
                default=True,
                static_sla=SLA,
            ),
        },
    ),
)


def read(data: Any) -> Read[dict[str, WanLink] | None]:
    wire, names = edge_at(SPOKE_EDGES_STAGE, "ut1-spoke-1")
    if data is not None:
        wire = edited(wire, lambda modules: modules.update(WAN={"data": data}))
    return WAN_LINKS.get(wire, names)


class Case(NamedTuple):
    case: str
    wire: Any
    read: Read[dict[str, WanLink] | None]


CASE_TABLE: Final = (
    Case("no links", None, None),
    Case("no links", capture("chk-wan-e.00-setup"), None),
    Case("no links", capture("chk-31-e.07-delete-user-link"), None),
    Case("discovered rows only", {"links": [DISCOVERED_GE3]}, None),
    Case("public, UI defaults", capture("chk-31-e.01-add-user-link"), UI_DEFAULTS),
    Case(
        "custom VLAN",
        capture("chk-wan-e.01-add-link"),
        {"chk-wan-l1": PRIVATE_L1.model_copy(update={"vlan": 104})},
    ),
    Case("dormant VLAN", capture("chk-wan-e.02-vlan-off"), {"chk-wan-l1": PRIVATE_L1}),
    Case(
        "manual bandwidth",
        capture("chk-31-e.05-bandwidth"),
        {
            "chk31-link1": BACKUP.model_copy(
                update={
                    "vlan": 104,
                    "mtu": 1400,
                    "bandwidth": ManualBandwidth(up_mbps=50, down_mbps=100),
                }
            )
        },
    ),
    Case(
        "manual bandwidth",
        changed("chk-31-e.05-bandwidth", upstreamMbps=2.5, downstreamMbps="7.5"),
        {
            "chk31-link1": BACKUP.model_copy(
                update={
                    "vlan": 104,
                    "mtu": 1400,
                    "bandwidth": ManualBandwidth(up_mbps=2.5, down_mbps=7.5),
                }
            )
        },
    ),
    Case(
        "measured",
        changed("chk-31-e.01-add-user-link", bwMeasurement="STATIC"),
        {
            "chk31-link1": UI_DEFAULTS["chk31-link1"].model_copy(
                update={"bandwidth": MeasuredBandwidth(measured="burst")}
            )
        },
    ),
    Case(
        "backup, hot standby",
        capture("chk-31-e.03-static-sla"),
        {"chk31-link1": BACKUP},
    ),
    Case(
        "backup, hot standby",
        changed("chk-31-e.01-add-user-link", hotStandby=True, minActiveLinks=2),
        {
            "chk31-link1": WanLink(
                mode="public",
                interfaces=("GE3",),
                link_mode="hot_standby",
                min_active_links=2,
            )
        },
    ),
    Case(
        "link SLA",
        changed(
            "chk-31-e.03-static-sla",
            staticSLA={"latencyMs": 50, "jitterMs": 10, "lossPct": 0.5},
        ),
        {
            "chk31-link1": BACKUP.model_copy(
                update={
                    "static_sla": StaticSla(latency_ms=50, jitter_ms=10, loss_pct=0.5)
                }
            )
        },
    ),
    Case(
        "classes",
        capture("chk-wan-e.03-cos"),
        {"chk-wan-l1": CLASSES_L1},
    ),
    Case(
        "learned values",
        changed(
            "chk-31-e.01-add-user-link",
            isp="Example ISP",
            publicIpAddress="198.51.100.7",
            lastActive="2026-12-17T10:00:00.000Z",
            logicalId=None,
        )
        | {"networks": [{"internalId": "a4f52cbc-3572-4162-95d2-df7ac11160a8"}]},
        UI_DEFAULTS,
    ),
    Case(
        "held: both kinds of link on one port",
        with_rows("chk-31-e.01-add-user-link", DISCOVERED_GE3, DISCOVERED_GE4),
        Unrepresentable(
            f"{L1}: GE3 also carries a discovered link; a port carries one kind of"
            " link only"
        ),
    ),
    Case(
        "held: private network set",
        changed(
            "chk-wan-e.01-add-link",
            privateNetwork={
                "id": 1,
                "logicalId": "5d2b8f84-3c1e-4bcb-9f0f-0f6e0c6f2a11",
                "ref": "deviceSettings:privateNetwork",
            },
        ),
        Unrepresentable(
            'WAN link \'chk-wan-l1\': privateNetwork is {"id":1,"logicalId":'
            '"5d2b8f84-3c1e-4bcb-9f0f-0f6e0c6f2a11","ref":"deviceSettings:privateNetwork"}'
            ", not null"
        ),
    ),
    Case(
        "held: IPv6 or dual stack",
        changed("chk-31-e.01-add-user-link", addressingVersion="IPv6"),
        Unrepresentable(f'{L1}: addressingVersion is "IPv6", not "IPv4"'),
    ),
    Case(
        "held: IPv6 or dual stack",
        changed("chk-31-e.01-add-user-link", addressingVersion="IPv4v6"),
        Unrepresentable(f'{L1}: addressingVersion is "IPv4v6", not "IPv4"'),
    ),
    Case(
        "held: per-link DSCP",
        changed("chk-31-e.01-add-user-link", dscpTag="EF"),
        Unrepresentable(f'{L1}: dscpTag is "EF", not ""'),
    ),
    Case(
        "held: 802.1P",
        changed("chk-31-e.01-add-user-link", enable8021P=True),
        Unrepresentable(f"{L1}: enable8021P is true, not false"),
    ),
    Case(
        "held: encryption off",
        changed("chk-31-e.01-add-user-link", encryptOverlay=False),
        Unrepresentable(f"{L1}: encryptOverlay is false, not true"),
    ),
    Case(
        "held: no port",
        capture("chk-31-e.02-link-mode-type"),
        Unrepresentable(
            f"{L1}: interfaces: Value should have at least 1 item after validation,"
            " not 0"
        ),
    ),
    Case(
        "held: a port the model cannot state",
        changed("chk-31-e.01-add-user-link", interfaces=["GE1", "GE3"]),
        Unrepresentable(f"{L1}: GE1 is not a routed wan port on the profile"),
    ),
    Case(
        "held: duplicate user link names",
        changed("chk-wan-e.04-second-link", name="chk-wan-l2"),
        Unrepresentable(
            "WAN link 'chk-wan-l2': the name is used by more than one link"
        ),
    ),
    Case(
        "held: a value outside what the model accepts",
        changed("chk-31-e.01-add-user-link", overheadBytes=200),
        Unrepresentable(
            f"{L1}: overhead_bytes: Input should be less than or equal to 128"
        ),
    ),
    Case(
        "held: a value outside what the model accepts",
        changed("chk-31-e.01-add-user-link", backupOnly=True, hotStandby=True),
        Unrepresentable(f"{L1}: backupOnly and hotStandby are both true"),
    ),
    Case(
        "held: a value outside what the model accepts",
        changed("chk-31-e.05-bandwidth", upstreamMbps=""),
        Unrepresentable(f'{L1}: upstreamMbps is "", not a number'),
    ),
    Case(
        "held: a value outside what the model accepts",
        changed("chk-31-e.01-add-user-link", mode="OTHER"),
        Unrepresentable(f"{L1}: mode: Input should be 'PUBLIC' or 'PRIVATE'"),
    ),
    Case(
        "held: a value outside what the model accepts",
        changed("chk-31-e.01-add-user-link", staticSlaEnabled=True),
        Unrepresentable(
            "wan_links.chk31-link1.static_sla: only a private link has static_sla;"
            " drop it"
        ),
    ),
    Case(
        "held: a wireless type other than terrestrial",
        changed("chk-31-e.01-add-user-link", type="WIRELESS", wirelessAccessType="GEO"),
        Unrepresentable(f'{L1}: wirelessAccessType is "GEO", not "TERRESTRIAL"'),
    ),
    Case(
        "held: a name the Name type refuses",
        changed("chk-31-e.01-add-user-link", name="isp/backup"),
        Unrepresentable(
            "WAN link 'isp/backup' name: String should match pattern"
            " '^[A-Za-z0-9][A-Za-z0-9 ._-]*$'"
        ),
    ),
)


def test_the_case_table_has_a_row_for_every_case_of_the_plan() -> None:
    assert sorted({row.case for row in CASE_TABLE}) == sorted(PLAN_CASES)


@pytest.mark.parametrize("row", CASE_TABLE, ids=[row.case for row in CASE_TABLE])
def test_user_defined_wan_links_read_by_name(row: Case) -> None:
    assert read(row.wire) == row.read


def test_links_on_a_shared_port_and_on_two_ports_read_with_their_addresses() -> None:
    assert read(capture("chk-wan-e.05-two-ports")) == {
        "chk-wan-l1": CLASSES_L1,
        "chk-wan-l2": WanLink(
            mode="public",
            interfaces=("GE3", "GE4"),
            description="chk two",
            source=IPv4Address("192.0.2.10"),
            next_hop=IPv4Address("192.0.2.1"),
        ),
    }


def test_a_held_link_holds_only_the_wan_links_of_the_edge() -> None:
    wire, names = edge_at(SPOKE_EDGES_STAGE, "ut1-spoke-1")
    data = changed("chk-31-e.01-add-user-link", dscpTag="EF")
    wire = edited(
        wire, lambda modules: modules.update(WAN={"data": copy.deepcopy(data)})
    )
    assert read_edge(wire, names).held == {
        ("wan_links",): f'{L1}: dscpTag is "EF", not ""'
    }
