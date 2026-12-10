from dataclasses import dataclass
from typing import Final, cast

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData, QosData
from pyvelo.engine.document import Context, target
from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import Object, schema_of

DS: Final = schema_of(DeviceSettingsData)
QOS: Final = schema_of(QosData)
EDGE: Final = Scope("edge", "deviceSettings")
QOS_EDGE: Final = Scope("edge", "QOS")
GLOBAL: Final[Json] = {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}


@dataclass(frozen=True)
class Section:
    name: str
    schema: Object
    scope: Scope
    default: dict[str, Json]
    profile: dict[str, Json]
    stated: dict[str, Json]
    segment: bool = False
    nat: bool = False


def _ds(
    name: str,
    default: dict[str, Json],
    profile: dict[str, Json],
    stated: dict[str, Json],
) -> Section:
    return Section(name, DS, EDGE, default, profile, stated)


def _seg(
    name: str,
    default: dict[str, Json],
    profile: dict[str, Json],
    stated: dict[str, Json],
    *,
    nat: bool = False,
) -> Section:
    return Section(name, DS, EDGE, default, profile, stated, segment=True, nat=nat)


def _qos(
    name: str,
    default: dict[str, Json],
    profile: dict[str, Json],
    stated: dict[str, Json],
) -> Section:
    return Section(name, QOS, QOS_EDGE, default, profile, stated)


RADIO: Final[Json] = {
    "country": "auto",
    "radios": [
        {
            "radioId": 0,
            "isEnabled": True,
            "name": "Radio1",
            "band": "2.4",
            "channel": "auto",
            "width": "auto",
            "mode": "n",
        },
        {
            "radioId": 1,
            "isEnabled": False,
            "name": "Radio2",
            "band": "5",
            "channel": "auto",
            "width": "auto",
            "mode": "ac",
        },
    ],
}
LATENCY: Final[Json] = {"latency": {"yellow": 40, "red": 90}}
SECTIONS: Final[list[Section]] = [
    _ds(
        "ntp",
        {"override": True, "enabled": False, "servers": []},
        {"override": True, "enabled": True, "servers": [{"server": "10.0.0.1"}]},
        {"enabled": True},
    ),
    _ds(
        "ntpServer",
        {"override": True, "enabled": False, "authentication": "NONE", "keys": []},
        {"override": True, "enabled": True, "authentication": "MD5", "keys": []},
        {"enabled": True},
    ),
    _ds(
        "l2Settings",
        {
            "overrideARPTimeout": False,
            "arpStaleTimeoutMinutes": 2,
            "arpDeadTimeoutMinutes": 25,
            "arpCleanupTimeoutMinutes": 240,
            "neighborDiscoveryReachableTime": 30,
        },
        {
            "overrideARPTimeout": True,
            "arpStaleTimeoutMinutes": 3,
            "arpDeadTimeoutMinutes": 30,
            "arpCleanupTimeoutMinutes": 300,
            "neighborDiscoveryReachableTime": 40,
        },
        {"arpStaleTimeoutMinutes": 3},
    ),
    _ds(
        "globalIPv6Settings",
        {
            "advancedConfiguration": {
                "disableAllIPv6Traffic": False,
                "dropRoutingHeaderTypeZeroPackets": False,
                "dropnLogPacketsForRFCReservedFields": False,
                "enforceExtensionHeaderOrderCheck": False,
                "enforceExtensionHeaderValidation": False,
            },
            "icmpV6Messages": {
                "disableDestinationUnreachable": False,
                "disableParameterProblem": False,
                "disableRedirect": False,
                "disableTimeExceeded": False,
            },
        },
        {
            "advancedConfiguration": {
                "disableAllIPv6Traffic": True,
                "dropRoutingHeaderTypeZeroPackets": True,
                "dropnLogPacketsForRFCReservedFields": True,
                "enforceExtensionHeaderOrderCheck": True,
                "enforceExtensionHeaderValidation": True,
            },
            "icmpV6Messages": {
                "disableDestinationUnreachable": True,
                "disableParameterProblem": True,
                "disableRedirect": True,
                "disableTimeExceeded": True,
            },
        },
        {
            "icmpV6Messages": {
                "disableDestinationUnreachable": True,
                "disableParameterProblem": True,
                "disableRedirect": True,
                "disableTimeExceeded": True,
            }
        },
    ),
    _ds(
        "snmp",
        {
            "port": 161,
            "snmpv2c": {
                "enabled": False,
                "community": "",
                "communityList": [],
                "allowedIp": [],
            },
            "snmpv3": {"enabled": False, "users": []},
        },
        {
            "port": 162,
            "snmpv2c": {
                "enabled": True,
                "community": "",
                "communityList": [],
                "allowedIp": ["10.0.0.0/8"],
            },
            "snmpv3": {"enabled": True, "users": []},
        },
        {"port": 162},
    ),
    _ds("ccFirewall", {"enabled": False}, {"enabled": True}, {"enabled": True}),
    _ds("vnfs", {}, {"hasVnfs": True}, {"hasVnfs": True}),
    _ds(
        "wirelessLinkManagement",
        {"limitControlTrafficFrequency": False},
        {"limitControlTrafficFrequency": True},
        {"limitControlTrafficFrequency": True},
    ),
    _ds(
        "radioSettings",
        cast("dict[str, Json]", RADIO),
        {"country": "GB", "radios": []},
        {"country": "GB"},
    ),
    _seg(
        "bfd",
        {"enabled": False, "rules": [], "rulesV6": []},
        {
            "enabled": True,
            "rules": [{"localAddress": "10.0.0.2", "peerAddress": "10.0.0.1"}],
            "rulesV6": [{"localAddress": "fd00::2", "peerAddress": "fd00::1"}],
        },
        {"enabled": True},
    ),
    _seg(
        "multicast",
        {
            "enabled": False,
            "rp": {"type": "STATIC", "staticGroups": []},
            "pimOnWanOverlay": {
                "enabled": False,
                "type": "SOURCE_IP",
                "sourceCidrIp": None,
                "sourceInterface": None,
            },
            "pimKeepAliveTimerSeconds": None,
            "pimPruneIntervalSeconds": None,
            "igmpHostQueryIntervalSeconds": None,
            "igmpMaxQueryResponse": None,
        },
        {
            "enabled": True,
            "pimOnWanOverlay": {
                "enabled": True,
                "type": "SOURCE_IP",
                "sourceCidrIp": "10.0.0.1",
                "sourceInterface": "GE3",
            },
            "pimKeepAliveTimerSeconds": 100,
            "pimPruneIntervalSeconds": 30,
        },
        {"pimKeepAliveTimerSeconds": 100},
    ),
    _seg(
        "netflow",
        {
            "enabled": False,
            "version": 10,
            "collectors": [],
            "intervals": {
                "flowStats": 60,
                "flowLinkStats": 60,
                "vrfTable": 300,
                "applicationTable": 300,
                "interfaceTable": 300,
                "linkTable": 300,
                "tunnelStats": 60,
            },
        },
        {
            "enabled": True,
            "version": 9,
            "collectors": [],
            "intervals": {
                "flowStats": 120,
                "flowLinkStats": 120,
                "vrfTable": 120,
                "applicationTable": 120,
                "interfaceTable": 120,
                "linkTable": 120,
                "tunnelStats": 120,
            },
        },
        {"version": 9},
    ),
    _seg(
        "syslog",
        {"facilityCode": "local0", "enabled": False, "collectors": []},
        {"facilityCode": "local3", "enabled": True, "collectors": []},
        {"facilityCode": "local3"},
    ),
    _seg(
        "ecmp",
        {
            "enabledForNSD": False,
            "enabledForInterface": False,
            "maximumPaths": 2,
            "loadSharing": {
                "hashParams": {
                    "srcIp": True,
                    "destIp": True,
                    "srcPort": True,
                    "destPort": True,
                    "protocol": True,
                }
            },
            "asPathMultipathRelax": False,
        },
        {
            "enabledForNSD": True,
            "enabledForInterface": True,
            "maximumPaths": 4,
            "loadSharing": {
                "hashParams": {
                    "srcIp": False,
                    "destIp": False,
                    "srcPort": False,
                    "destPort": False,
                    "protocol": False,
                }
            },
            "asPathMultipathRelax": True,
        },
        {"maximumPaths": 4},
    ),
    _seg(
        "lanSideNat",
        {"lanToLanEnabled": False},
        {"lanToLanEnabled": True},
        {"lanToLanEnabled": True},
        nat=True,
    ),
    _qos(
        "serviceRateLimit",
        {"enabled": False, "inputType": "percent", "value": 1},
        {"enabled": True, "inputType": "rate", "value": 5},
        {"value": 5},
    ),
    _qos(
        "qoe",
        {
            "voice": {"latency": {"yellow": 25, "red": 65}},
            "video": {"latency": {"yellow": 25, "red": 65}},
            "trans": {"latency": {"yellow": 50, "red": 80}},
        },
        {"voice": LATENCY, "video": LATENCY, "trans": LATENCY},
        {"voice": LATENCY},
    ),
]
IDS: Final = [s.name for s in SECTIONS]
SEGMENT_MARKED: Final = {"bfd", "multicast", "netflow", "syslog", "ecmp"}
DEAD: Final = {"igmpHostQueryIntervalSeconds", "igmpMaxQueryResponse"}


def _wrap(section: Section, value: Json) -> Json:
    if not section.segment:
        return {section.name: value}
    inner: Json = (
        {"nat": {section.name: value}} if section.nat else {section.name: value}
    )
    return {"segments": [{"segment": GLOBAL, **cast("dict[str, Json]", inner)}]}


def _stored_base(section: Section) -> Json:
    return {"segments": [{"segment": GLOBAL}]} if section.segment else {}


def _held(section: Section, written: Json) -> Json:
    assert is_dict(written)
    if not section.segment:
        return written.get(section.name)
    segments = written["segments"]
    assert is_list(segments)
    (segment,) = segments
    assert is_dict(segment)
    if section.nat:
        nat = segment.get("nat", {})
        assert is_dict(nat)
        return nat.get(section.name)
    return segment.get(section.name)


def _copy(section: Section, **stated: Json) -> Json:
    marker: dict[str, Json] = (
        {"override": True} if section.name in SEGMENT_MARKED else {}
    )
    live = {k: v for k, v in section.default.items() if k not in DEAD}
    return {**live, **marker, **stated}


def _target(section: Section, stated: Json, *, profile: bool = True) -> Json:
    ctx = (
        Context(section.scope, profile=_wrap(section, section.profile))
        if profile
        else Context(section.scope)
    )
    return target(
        section.schema, _wrap(section, stated), _stored_base(section), ctx=ctx
    )


@pytest.mark.parametrize("section", SECTIONS, ids=IDS)
def test_an_empty_edge_section_is_the_edges_own_at_its_default(
    section: Section,
) -> None:
    assert _held(section, _target(section, {})) == _copy(section)


@pytest.mark.parametrize("section", SECTIONS, ids=IDS)
def test_a_partial_edge_section_takes_its_left_out_fields_from_the_default(
    section: Section,
) -> None:
    stated: dict[str, Json] = (
        {"country": "US"} if section.name == "radioSettings" else section.stated
    )
    written = _held(section, _target(section, stated))
    assert written == _copy(section, **stated)


@pytest.mark.parametrize("section", SECTIONS, ids=IDS)
def test_a_value_equal_to_the_profiles_takes_the_section_over(
    section: Section,
) -> None:
    written = _held(section, _target(section, section.stated))
    assert written == _copy(section, **section.stated)


@pytest.mark.parametrize("section", SECTIONS, ids=IDS)
def test_an_edge_section_take_over_needs_no_profile(section: Section) -> None:
    written = _held(section, _target(section, section.stated, profile=False))
    assert written == _copy(section, **section.stated)


@pytest.mark.parametrize("section", SECTIONS, ids=IDS)
def test_a_patch_over_an_edge_copy_keeps_its_other_values(section: Section) -> None:
    held = _copy(section, **section.profile)
    stored = _wrap(section, held)
    ctx = Context(section.scope, profile=_wrap(section, section.default))
    stated = {k: section.default.get(k, v) for k, v in section.stated.items()}
    written = target(section.schema, _wrap(section, stated), stored, ctx=ctx)
    assert is_dict(held)
    assert _held(section, written) == {**held, **stated}


@pytest.mark.parametrize("name", ["handOffControllers", "handOffGateways"])
def test_handoff_sections_build_from_field_defaults(name: str) -> None:
    section = _seg(name, {}, {"autoSelect": True}, {"autoSelect": True})
    written = _held(section, _target(section, {}))
    assert written == {"override": True}
