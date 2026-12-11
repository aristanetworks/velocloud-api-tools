from dataclasses import dataclass
from typing import Final, cast

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData, QosData
from pyvelo.engine.document import Context, plan_edits, read_document, target
from pyvelo.engine.export import named
from pyvelo.engine.findings import of_note
from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.parsed import Choice, Fields, Given, Stated
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.reading import _stated_paths  # pyright: ignore[reportPrivateUsage]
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
    partial: dict[str, Json] | None = None
    segment: bool = False
    nat: bool = False


def _ds(
    name: str,
    default: dict[str, Json],
    profile: dict[str, Json],
    stated: dict[str, Json],
    partial: dict[str, Json] | None = None,
) -> Section:
    return Section(name, DS, EDGE, default, profile, stated, partial)


def _seg(
    name: str,
    default: dict[str, Json],
    profile: dict[str, Json],
    stated: dict[str, Json],
    partial: dict[str, Json] | None = None,
) -> Section:
    return Section(name, DS, EDGE, default, profile, stated, partial, segment=True)


def _qos(
    name: str,
    default: dict[str, Json],
    profile: dict[str, Json],
    stated: dict[str, Json],
    partial: dict[str, Json] | None = None,
) -> Section:
    return Section(name, QOS, QOS_EDGE, default, profile, stated, partial)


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
        {"servers": [{"server": "10.0.0.9"}]},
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
        {"arpStaleTimeoutMinutes": 5},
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
        {
            "icmpV6Messages": {
                "disableDestinationUnreachable": True,
                "disableParameterProblem": False,
                "disableRedirect": True,
                "disableTimeExceeded": False,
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
        {"port": 1161},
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
        {"country": "US"},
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
        {"rules": [{"localAddress": "10.0.0.6", "peerAddress": "10.0.0.5"}]},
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
        {"pimKeepAliveTimerSeconds": 200},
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
        {"version": 5},
    ),
    _seg(
        "syslog",
        {"facilityCode": "local0", "enabled": False, "collectors": []},
        {"facilityCode": "local3", "enabled": True, "collectors": []},
        {"facilityCode": "local3"},
        {"facilityCode": "local5"},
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
        {"maximumPaths": 8},
    ),
    Section(
        "lanSideNat",
        DS,
        EDGE,
        {"lanToLanEnabled": False},
        {"lanToLanEnabled": True},
        {"lanToLanEnabled": True},
        segment=True,
        nat=True,
    ),
    _qos(
        "serviceRateLimit",
        {"enabled": False, "inputType": "percent", "value": 1},
        {"enabled": True, "inputType": "rate", "value": 5},
        {"value": 5},
        {"value": 7},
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
        {"voice": {"latency": {"yellow": 30, "red": 70}}},
    ),
]
IDS: Final = [s.name for s in SECTIONS]
PARTIAL: Final = [s for s in SECTIONS if s.partial is not None]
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


@pytest.mark.parametrize("section", PARTIAL, ids=[s.name for s in PARTIAL])
def test_a_partial_edge_section_takes_its_left_out_fields_from_the_default(
    section: Section,
) -> None:
    stated = cast("dict[str, Json]", section.partial)
    assert all(section.profile.get(k) != v for k, v in stated.items())
    assert all(section.default.get(k) != v for k, v in stated.items())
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
def test_an_empty_handoff_section_is_a_copy_holding_only_its_marker(name: str) -> None:
    section = _seg(name, {}, {"autoSelect": True}, {"autoSelect": True})
    written = _held(section, _target(section, {}))
    assert written == {"override": True}


ZSCALER_DEFAULT: Final[dict[str, Json]] = {
    "override": True,
    "enabled": False,
    "vendor": "zscaler",
    "cloud": "",
    "provider": {"ref": None, "logicalId": None},
    "location": {"name": None},
    "subLocations": [],
}


def _cos(transactional: int, *, ratelimit: bool) -> dict[str, Json]:
    return {
        "transactional": {
            "high": {"value": transactional, "ratelimit": ratelimit},
            "normal": {"value": 7, "ratelimit": False},
            "low": {"value": 1, "ratelimit": False},
        },
        "realtime": {
            "high": {"value": 35, "ratelimit": False},
            "normal": {"value": 15, "ratelimit": False},
            "low": {"value": 1, "ratelimit": False},
        },
        "bulk": {
            "high": {"value": 15, "ratelimit": False},
            "normal": {"value": 5, "ratelimit": False},
            "low": {"value": 1, "ratelimit": False},
        },
        "lsInputType": "weight",
    }


BULK: Final[Json] = {
    "high": {"value": 30, "ratelimit": False},
    "normal": {"value": 5, "ratelimit": False},
    "low": {"value": 1, "ratelimit": False},
}


@dataclass(frozen=True)
class NestedCase:
    schema: Object
    scope: Scope
    stored: Json
    profile: Json
    doc: Json
    expected: Json


def _segment(**sections: Json) -> Json:
    return {"segments": [{"segment": GLOBAL, **sections}]}


NESTED_CASES: Final = {
    "zscaler.config": NestedCase(
        DS,
        EDGE,
        {"zscaler": {"config": {"override": False, "enabled": True, "cloud": "a"}}},
        {
            "zscaler": {
                "config": {"override": True, "enabled": True, "cloud": "profile.net"}
            }
        },
        {"zscaler": {"config": {"override": True, "cloud": "edge.net"}}},
        {"zscaler": {"config": {**ZSCALER_DEFAULT, "cloud": "edge.net"}}},
    ),
    "cosMapping": NestedCase(
        QOS,
        QOS_EDGE,
        _segment(),
        _segment(cosMapping=_cos(40, ratelimit=True)),
        _segment(cosMapping={"bulk": BULK}),
        _segment(
            cosMapping={**_cos(20, ratelimit=False), "bulk": BULK, "override": True}
        ),
    ),
}


@pytest.mark.parametrize("name", list(NESTED_CASES))
def test_a_nested_section_taken_over_starts_from_its_default(
    name: str,
) -> None:
    case = NESTED_CASES[name]
    ctx = Context(case.scope, profile=case.profile)
    assert target(case.schema, case.doc, case.stored, ctx=ctx) == case.expected


NTP_PROFILE: Final[Json] = {
    "ntp": {"override": True, "enabled": True, "servers": [{"server": "a"}]},
    "ntpServer": {
        "override": True,
        "enabled": True,
        "authentication": "MD5",
        "keys": [],
    },
}


def test_taking_over_ntp_gives_ntp_server_its_default() -> None:
    ctx = Context(EDGE, profile=NTP_PROFILE)
    written = target(DS, {"ntp": {"enabled": True}}, {}, ctx=ctx)
    assert is_dict(written)
    assert written["ntpServer"] == SECTIONS[1].default


@pytest.mark.parametrize(
    ("stated", "other"), [(0, 1), (1, 0)], ids=["ntp", "ntpServer"]
)
def test_an_ntp_member_stated_whole_at_the_profiles_value_is_taken_over(
    stated: int, other: int
) -> None:
    profile: Json = {s.name: s.profile for s in SECTIONS[:2]}
    member = SECTIONS[stated]
    whole = {k: v for k, v in member.profile.items() if k != "override"}
    ctx = Context(EDGE, profile=profile)
    written = target(DS, {member.name: whole}, {}, ctx=ctx)
    assert is_dict(written)
    assert written[member.name] == member.profile
    assert written[SECTIONS[other].name] == SECTIONS[other].default


@pytest.mark.parametrize(
    ("stored", "profile", "doc", "expected"),
    [
        (
            _segment(css={"override": False, "enabled": False, "sites": []}),
            _segment(
                css={
                    "override": False,
                    "enabled": True,
                    "config": {
                        "encryptionAlgorithm": "none",
                        "authenticationAlgorithm": "SHA_1",
                    },
                }
            ),
            _segment(css={"override": True}),
            _segment(
                css={
                    "override": True,
                    "enabled": True,
                    "config": {
                        "encryptionAlgorithm": "none",
                        "authenticationAlgorithm": "SHA_1",
                    },
                    "sites": [],
                }
            ),
        ),
        (
            _segment(),
            _segment(
                authentication={
                    "ref": "deviceSettings:authentication",
                    "override": False,
                    "sourceInterface": "GE3",
                }
            ),
            _segment(authentication={"override": True}),
            _segment(
                authentication={
                    "ref": "deviceSettings:authentication",
                    "override": True,
                    "sourceInterface": "GE3",
                }
            ),
        ),
    ],
    ids=["css", "authentication"],
)
def test_held_out_sections_still_copy_the_profile(
    stored: Json, profile: Json, doc: Json, expected: Json
) -> None:
    ctx = Context(EDGE, profile=profile)
    assert target(DS, doc, stored, ctx=ctx) == expected


SNMP: Final = SECTIONS[[s.name for s in SECTIONS].index("snmp")]


V2C: Final = cast("dict[str, Json]", SNMP.default["snmpv2c"])
SNMP_PROFILE: Final[dict[str, Json]] = {
    **SNMP.default,
    "port": 162,
    "snmpv2c": {**V2C, "enabled": True},
    "snmpv3": {"enabled": True, "users": []},
}
SNMP_LOCAL: Final[Json] = {"snmp": {**SNMP.default, "port": 1161}}


def _at(name: str) -> Path:
    return Path().child(FieldStep(name))


def _warnings(
    doc: Json, stored: Json, ctx: Context
) -> list[tuple[Path, str, tuple[str, ...]]]:
    reading = read_document(DS, doc, stored, ctx=ctx)
    found = [of_note(Path(), note) for note in reading.notes]
    return [
        (f.path, f.severity, f.names)
        for f in found
        if f.rule == "default_replaces_profile"
    ]


def test_a_take_over_warns_of_each_field_moving_to_the_default() -> None:
    ctx = Context(EDGE, profile={"snmp": SNMP_PROFILE})
    assert _warnings({"snmp": {"port": 162}}, {}, ctx) == [
        (_at("snmp"), "warning", ("snmpv2c.enabled", "snmpv3.enabled"))
    ]


def test_no_warning_when_the_profile_runs_the_default() -> None:
    ctx = Context(EDGE, profile={"snmp": SNMP.default})
    assert _warnings({"snmp": {"port": 1161}}, {}, ctx) == []


def test_no_warning_without_a_profile() -> None:
    assert _warnings({"snmp": {"port": 1161}}, {}, Context(EDGE)) == []


def test_no_warning_returning_a_section_to_the_profile() -> None:
    ctx = Context(EDGE, profile={"snmp": SNMP_PROFILE})
    assert _warnings({"snmp": None}, SNMP_LOCAL, ctx) == []


def test_no_warning_for_a_patch_over_a_local_copy() -> None:
    ctx = Context(EDGE, profile={"snmp": SNMP_PROFILE})
    assert _warnings({"snmp": {"port": 1162}}, SNMP_LOCAL, ctx) == []


def test_a_group_member_made_local_warns_of_its_fields() -> None:
    ctx = Context(EDGE, profile=NTP_PROFILE)
    assert set(_warnings({"ntp": {"enabled": True}}, {}, ctx)) == {
        (_at("ntp"), "warning", ("servers",)),
        (_at("ntpServer"), "warning", ("authentication", "enabled")),
    }


def test_a_field_the_profile_leaves_out_is_not_named() -> None:
    ctx = Context(EDGE, profile={"snmp": {"snmpv3": {"enabled": True}}})
    assert _warnings({"snmp": {"port": 1161}}, {}, ctx) == [
        (_at("snmp"), "warning", ("snmpv3.enabled",))
    ]


PROFILE_DS: Final = Scope("profile", "deviceSettings")
NETFLOW: Final = SECTIONS[IDS.index("netflow")]


def test_a_profile_stating_part_of_a_missing_section_reads_the_rest_from_its_default() -> (  # noqa: E501 (the test's name)
    None
):
    doc = _segment(netflow={"enabled": True})
    written = target(DS, doc, _segment(), ctx=Context(PROFILE_DS))
    assert _held(NETFLOW, written) == {**NETFLOW.default, "enabled": True}


@pytest.mark.parametrize("stored", [{}, {"zscaler": {}}])
def test_a_profile_section_read_from_its_default_holds_no_selector(
    stored: Json,
) -> None:
    doc: Json = {"zscaler": {"config": {"cloud": "x"}}}
    written = target(DS, doc, stored, ctx=Context(PROFILE_DS))
    left = {k: v for k, v in ZSCALER_DEFAULT.items() if k != "override"}
    assert written == {"zscaler": {"config": {**left, "cloud": "x"}}}


def test_a_profile_section_keeps_a_selector_it_states() -> None:
    doc: Json = {"zscaler": {"config": {"cloud": "x", "override": True}}}
    written = target(DS, doc, {"zscaler": {}}, ctx=Context(PROFILE_DS))
    assert written == {"zscaler": {"config": {**ZSCALER_DEFAULT, "cloud": "x"}}}


def test_an_edge_section_at_its_default_exports_as_empty() -> None:
    stored: Json = {"snmp": SNMP.default}
    profile: Json = {"snmp": SNMP_PROFILE}
    document = named(DS, stored, EDGE, profile=profile)
    assert is_dict(document)
    assert document["snmp"] == {}
    ctx = Context(EDGE, profile=profile)
    assert target(DS, document, {}, ctx=ctx) == stored


def test_an_edge_override_equal_to_the_profile_stays_in_the_export() -> None:
    stored: Json = {"snmp": SNMP_PROFILE}
    profile: Json = {"snmp": SNMP_PROFILE}
    document = named(DS, stored, EDGE, profile=profile)
    assert is_dict(document)
    assert "snmp" in document
    assert target(DS, document, {}, ctx=Context(EDGE, profile=profile)) == stored


NTP_GROUP: Final = ("ntp", "ntpServer")


def _local_at_profile(section: Section) -> tuple[Json, Json]:
    if section.name not in NTP_GROUP:
        return (
            _wrap(section, _copy(section, **section.profile)),
            _wrap(section, section.profile),
        )
    group = SECTIONS[:2]
    return (
        {s.name: _copy(s, **s.profile) for s in group},
        {s.name: s.profile for s in group},
    )


@pytest.mark.parametrize("section", SECTIONS, ids=IDS)
def test_a_complete_edge_export_reads_back_with_no_plan(section: Section) -> None:
    stored, profile = _local_at_profile(section)
    document = named(section.schema, stored, section.scope, profile=profile)
    reading = read_document(
        section.schema, document, stored, ctx=Context(section.scope, profile=profile)
    )
    assert plan_edits(section.schema, stored, reading, section.scope) == ()


def test_stated_paths_take_every_reading_of_a_choice() -> None:
    snmp = DS.by_key("snmp")
    ntp = DS.by_key("ntp")
    assert snmp is not None
    assert ntp is not None
    one = Fields(Path(), (Stated("snmp", snmp, Given(Path(), 1)),))
    other = Fields(Path(), (Stated("ntp", ntp, Given(Path(), 2)),))
    choice = Choice(Path(), ((DS, one), (DS, other)))
    assert _stated_paths(choice) == {"snmp", "ntp"}
