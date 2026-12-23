import copy
import dataclasses
import json
from collections.abc import Callable, Iterator
from typing import Any, Final

import pytest
from lab_stages import ROOTS, SPOKE_EDGES_STAGE, Stage, snapshot
from lab_vco import LabVco
from pyvelo.core import Origin
from pyvelo.core.json import Json, same_json
from pyvelo.manage.bindings import business_policy_get, firewall_get
from pyvelo.manage.bindings.base import Names, Unrepresentable
from pyvelo.manage.bindings.helpers import rows_at
from pyvelo.manage.bindings.policy_action_get import ROUTE_ACTIONS, Place
from pyvelo.manage.snapshot import Module, Snapshot
from pyvelo.view import Answer
from pyvelo.view.layers import Subject, service_names
from pyvelo.view.rules import business_policy, firewall
from pyvelo.view.section import Shown
from view_helpers import LONGEST, changed, lab, opened

type Change = Callable[[Any], None]
CLOUD, EDGE, NSD = ROUTE_ACTIONS
ROUTE: Final[dict[str, Any]] = {
    "interface": "auto",
    "linkInternalLogicalId": "auto",
    "linkPolicy": "auto",
    "routeCfg": {},
    "routePolicy": "gateway",
    "serviceGroup": "ALL",
    "wanlink": "auto",
}
SCHEDULER: Final[dict[str, Any]] = {
    "bandwidth": -1,
    "bandwidthCapPct": -1,
    "burst": -1,
    "latency": -1,
    "priority": "normal",
    "queueLen": -1,
}
MATCH: Final[dict[str, Any]] = {
    "appid": -1,
    "classid": -1,
    "dip": "any",
    "dport_high": -1,
    "dport_low": -1,
    "dscp": -1,
    "dsm": "255.255.255.255",
    "dvlan": -1,
    "hostname": "",
    "ipVersion": "IPv4",
    "os_version": -1,
    "proto": -1,
    "sip": "any",
    "sport_high": -1,
    "sport_low": -1,
    "ssm": "255.255.255.255",
    "svlan": -1,
}
POLICY: Final[dict[str, Any]] = {
    "name": "example",
    "match": MATCH,
    "action": {
        "QoS": {
            "type": "transactional",
            "rxScheduler": SCHEDULER,
            "txScheduler": SCHEDULER,
        },
        "allowConditionalBh": True,
        "edgeToEdgeEncryption": True,
        "nat": {"destIp": "no", "sourceIp": "no"},
        "routeType": "edge2Any",
        CLOUD: ROUTE,
        EDGE: ROUTE,
        NSD: {**ROUTE, "routePolicy": "direct"},
        "sla": {"jitterMs": "0", "latencyMs": "0", "lossPct": "0.0"},
    },
}
FIREWALL: Final[dict[str, Any]] = {
    "name": "example",
    "match": MATCH | {"ssm": "any", "dsm": "any"},
    "action": {"allow_or_deny": "allow"},
    "loggingEnabled": False,
}
BASE: Final = {"firewall": FIREWALL, "business_policy": POLICY}
MODULE: Final[dict[str, tuple[Module, str]]] = {
    "firewall": ("firewall", "outbound"),
    "business_policy": ("QOS", "rules"),
}
ANSWER: Final = "  1 example: {} [profile]"


def first_snapshot() -> Snapshot:
    root, stage = next(one for one in ROOTS if one[1] == SPOKE_EDGES_STAGE)
    return snapshot(stage, root)


SERVICES: Final = service_names(first_snapshot().services)


def vco_with(section: str, *rules: Any) -> LabVco:
    module, key = MODULE[section]

    def put(modules: Any) -> None:
        modules[module]["data"]["segments"][0][key] = list(rules)

    return lab(profile=put)


def separate(row: dict[str, Any]) -> dict[str, Any]:
    return json.loads(json.dumps(row))


def rule(section: str, change: Change) -> dict[str, Any]:
    row = separate(BASE[section])
    change(row)
    return row


async def answered(section: Any, *changes: Change) -> Answer:
    rows = [rule(section, change) for change in changes]
    view = await opened(vco_with(section, *rows))
    return await view.profile("ut1-spoke", section)


async def described(section: str, change: Change) -> str:
    lines = (await answered(section, change)).text.splitlines()
    [line] = [line for line in lines if line.startswith("  1 ")]
    return line


def at(*path: str, value: Any) -> Change:
    def change(row: Any) -> None:
        for step in path[:-1]:
            row = row[step]
        row[path[-1]] = value

    return change


def both(*changes: Change) -> Change:
    def change(row: Any) -> None:
        for one in changes:
            one(row)

    return change


def in_every_route(**fields: Any) -> Change:
    return both(
        *(
            at("action", key, k, value=v)
            for key in ROUTE_ACTIONS
            for k, v in fields.items()
        )
    )


def with_groups(row: Any) -> None:
    groups = lab().groups
    [address] = [g["logicalId"] for g in groups if g["name"] == "ut1-dc-servers"]
    row["match"]["dAddressGroup"] = address


def css_backhaul(row: Any) -> None:
    [service] = [s for s in lab().services if s["name"] == "zscaler-arista-demo"]
    row["action"][CLOUD]["routeCfg"] = {
        "type": "cloudSecurityService",
        "logicalId": service["logicalId"],
    }


POLICY_CASES: Final[dict[str, tuple[Change, str]]] = {
    "nothing unusual": (lambda _: None, "IPv4 only -> normal transactional"),
    "source VLAN, group, direct and steered": (
        both(
            at("match", "svlan", value=20),
            with_groups,
            at("action", CLOUD, "routePolicy", value="direct"),
            in_every_route(linkPolicy="preferred", serviceGroup="PUBLIC_WIRED"),
        ),
        (
            "IPv4 only from VLAN 20 to group ut1-dc-servers -> normal transactional,"
            " internet direct, links preferred public-wired"
        ),
    ),
    "edges direct": (
        at("action", EDGE, "routePolicy", value="direct"),
        "IPv4 only -> normal transactional, edges direct",
    ),
    "a service the lists do not name": (
        both(
            at("action", "routeType", value="edge2Cloud"),
            at("action", CLOUD, "routePolicy", value="backhaul"),
            at(
                "action",
                CLOUD,
                "routeCfg",
                value={
                    "type": "dataCenter",
                    "logicalId": "made-up-1",
                    "bypassGateway": False,
                },
            ),
        ),
        (
            "IPv4 only, internet traffic only -> normal transactional, internet"
            " backhaul through NSD with ID made-up-1"
        ),
    ),
    "a service the lists name": (
        both(
            at("action", "routeType", value="edge2Cloud"),
            at("action", CLOUD, "routePolicy", value="backhaul"),
            css_backhaul,
        ),
        (
            "IPv4 only, internet traffic only -> normal transactional, internet"
            " backhaul through cloud security service zscaler-arista-demo"
        ),
    ),
    "traffic to one service": (
        both(
            at("action", "routeType", value="edge2DataCenter"),
            at("match", "dip", value="dc:made-up-1"),
        ),
        (
            "IPv4 only to NSD with ID made-up-1, traffic to NSDs only"
            " -> normal transactional"
        ),
    ),
    "different steering": (
        at("action", CLOUD, "linkPolicy", value="fixed"),
        (
            "IPv4 only -> normal transactional, internet links mandatory,"
            " edges links auto, NSDs links auto"
        ),
    ),
    "steered links for internet traffic only": (
        both(
            at("action", "routeType", value="edge2Cloud"),
            at("action", CLOUD, "linkPolicy", value="fixed"),
            at("action", EDGE, value={}),
        ),
        (
            "IPv4 only, internet traffic only -> normal transactional,"
            " internet links mandatory"
        ),
    ),
    "a tag the overlay sets on every route": (
        in_every_route(linkOuterDscpTag="CS0"),
        "IPv4 only -> normal transactional",
    ),
    "a tag on one route": (
        at("action", NSD, "linkOuterDscpTag", value="CS0"),
        (
            "IPv4 only -> normal transactional, internet links auto,"
            " edges links auto, NSDs links auto outer DSCP CS0"
        ),
    ),
    "a port whose companion key names none": (
        in_every_route(interface="GE3", wanlink="auto"),
        "IPv4 only -> normal transactional, links auto port GE3 (stored link auto)",
    ),
    "NAT for IPv6 that is off": (
        at("action", "natV6", value={"destIp": "no", "sourceIp": "no"}),
        "IPv4 only -> normal transactional",
    ),
    "a mask type nobody knows": (
        both(
            at("match", "dip", value="10.7.0.0"),
            at("match", "dsm", value="255.255.0.0"),
            at("match", "d_rule_type", value="odd"),
        ),
        (
            "to 10.7.0.0 mask 255.255.0.0,"
            ' not understood: match.d_rule_type is "odd" -> normal transactional'
        ),
    ),
}
FIREWALL_CASES: Final[dict[str, tuple[Change, str]]] = {
    "no hosted logging stated": (lambda _: None, "IPv4 only -> allow"),
    "an interface in the action": (
        at("action", "interface", value="GE3"),
        'IPv4 only -> allow, not understood: action.interface is "GE3"',
    ),
    "logged": (at("loggingEnabled", value=True), "IPv4 only -> allow, logged"),
}


@pytest.mark.parametrize("case", POLICY_CASES)
async def test_a_policy_rule_is_put_in_words(case: str) -> None:
    change, text = POLICY_CASES[case]
    assert await described("business_policy", change) == ANSWER.format(text)


@pytest.mark.parametrize("case", FIREWALL_CASES)
async def test_a_firewall_rule_is_put_in_words(case: str) -> None:
    change, text = FIREWALL_CASES[case]
    assert await described("firewall", change) == ANSWER.format(text)


def test_a_service_group_and_an_address_group_are_both_named() -> None:
    found = first_snapshot()
    names = dataclasses.replace(
        Names.of(found), address_groups={"a": "G"}, service_groups={"s": "S"}
    )
    row = rule(
        "business_policy",
        both(
            at("match", "svlan", value=20),
            at("match", "dAddressGroup", value="a"),
            at("match", "dPortGroup", value="s"),
        ),
    )
    text = texts("business_policy", names, found.profiles["ut1-spoke"], row)
    assert "1 example: IPv4 only from VLAN 20 to group G and service group S ->" in text


@pytest.mark.parametrize("section", BASE)
async def test_two_fields_nobody_knows_are_both_named_beside_the_rest(
    section: str,
) -> None:
    line = await described(
        section,
        both(
            at("match", "zone", value={"id": 5}),
            at("action", "tag", value=["x"]),
            at("match", "proto", value=6),
            at("match", "dip", value="10.7.0.9"),
        ),
    )
    matched, _, action = line.partition(" -> ")
    assert matched.endswith("tcp to 10.7.0.9/32, not understood: match.zone.id is 5")
    assert 'not understood: action.tag[0] is "x"' in action


async def test_a_rule_with_only_an_unknown_condition_does_not_match_any() -> None:
    line = await described(
        "firewall",
        both(at("match", "ipVersion", value="IPv4v6"), at("match", "zone", value=5)),
    )
    assert ": not understood: match.zone is 5 -> " in line


def leaves(value: Any, path: tuple[str, ...] = ()) -> Iterator[tuple[str, ...]]:
    if isinstance(value, dict) and value:
        for key, item in value.items():
            yield from leaves(item, (*path, key))
    else:
        yield path


MORE_KEYS: Final[dict[str, dict[tuple[str, ...], Any]]] = {
    "firewall": {
        ("match", key): value
        for key, value in {
            "classid": -1,
            "dAddressGroup": None,
            "dInterface": "",
            "dPortGroup": None,
            "d_rule_type": "prefix",
            "dipV6": "any",
            "sAddressGroup": None,
            "sInterface": "",
            "sPortGroup": None,
            "s_rule_type": "prefix",
            "sipV6": "any",
            "smac": "any",
            "vlan_type": "end-to-end",
        }.items()
    }
    | {
        ("hostedLoggingEnabled",): False,
        ("syslogForwardingEnabled",): False,
        ("securityServiceGroup",): None,
    },
    "business_policy": {
        **{
            ("match", key): value
            for key, value in {
                "dAddressGroup": None,
                "dInterface": "",
                "dPortGroup": None,
                "d_rule_type": "prefix",
                "dipV6": "any",
                "dip_prenat_enabled": 0,
                "dip_prenat_enabledV6": 0,
                "sAddressGroup": None,
                "sInterface": "",
                "sPortGroup": None,
                "s_rule_type": "prefix",
                "sipV6": "any",
                "sip_prenat_enabled": 0,
                "sip_prenat_enabledV6": 0,
            }.items()
        },
        ("action", "natIpVersion"): None,
        ("action", "natV6", "destIp"): "no",
        ("action", "natV6", "sourceIp"): "no",
        ("action", "routePolicy"): "auto",
        ("action", "userDisableConditionalBh"): False,
        **{
            ("action", route, key): value
            for route in ROUTE_ACTIONS
            for key, value in {
                "icmpLogicalId": None,
                "linkCosLogicalId": None,
                "linkInnerDscpTag": None,
                "linkOuterDscpTag": None,
                "subinterfaceId": -1,
                "vlanId": -1,
                "wanLinkName": "",
            }.items()
        },
        **{
            ("action", route, "routeCfg", key): value
            for route in ROUTE_ACTIONS
            for key, value in {
                "backhaulEdgesAutoSelection": False,
                "bypassGateway": False,
                "cloud": None,
                "logicalId": None,
                "name": None,
                "type": None,
            }.items()
        },
    },
}


def put(row: Any, path: tuple[str, ...], value: Any) -> None:
    for step in path[:-1]:
        row = row.setdefault(step, {})
    row[path[-1]] = value


def texts(section: str, names: Names, wire: Any, row: Any) -> str:
    module, key = MODULE[section]
    wire = copy.deepcopy(wire)
    wire.modules[module]["data"]["segments"][0][key] = [row]
    show = firewall if section == "firewall" else business_policy
    return show(Subject(None, wire, names, SERVICES)).items[0].text


def values(value: Any) -> tuple[Any, ...]:
    return (changed(value), 7, "odd", True, {"deep": 7}, ["odd"])


RICHER: Final[dict[str, tuple[str, Change]]] = {
    "plain firewall": ("firewall", lambda _: None),
    "plain policy": ("business_policy", lambda _: None),
    "address with a mask": (
        "firewall",
        both(
            at("match", "dip", value="10.7.0.9"),
            at("match", "dsm", value="255.255.255.0"),
            at("match", "d_rule_type", value="prefix"),
        ),
    ),
    "port": ("business_policy", in_every_route(interface="GE3", wanlink="GE3")),
    "error correction": (
        "business_policy",
        both(
            in_every_route(linkPolicy="preferredCorrect"),
            at("action", "sla", "lossPct", value="4.00"),
        ),
    ),
    "service": (
        "business_policy",
        at(
            "action",
            CLOUD,
            "routeCfg",
            value={"type": "dataCenter", "logicalId": "made-up-1"},
        ),
    ),
}


@pytest.mark.parametrize("case", RICHER)
def test_no_changed_field_leaves_the_words_as_they_were(case: str) -> None:
    section, enrich = RICHER[case]
    found = first_snapshot()
    names, wire = Names.of(found), found.profiles["ut1-spoke"]
    base = rule(section, enrich)
    before = texts(section, names, wire, base)
    assert "not understood" not in before
    paths = dict.fromkeys(leaves(base)) | MORE_KEYS[section]
    silent: list[tuple[tuple[str, ...], Any]] = []
    for path in paths:
        if path == ("name",):
            continue
        stored = _stored(base, path, MORE_KEYS[section].get(path))
        for value in values(stored):
            if same_json(value, stored):
                continue
            row = separate(base)
            put(row, path, value)
            if texts(section, names, wire, row) == before:
                silent.append((path, value))
    assert silent == []


def _stored(row: Any, path: tuple[str, ...], usual: Any) -> Any:
    for step in path:
        if not isinstance(row, dict) or step not in row:
            return usual
        row = row[step]
    return row


@pytest.mark.parametrize("section", BASE)
def test_a_usual_value_that_is_stated_adds_no_words(section: str) -> None:
    found = first_snapshot()
    names, wire = Names.of(found), found.profiles["ut1-spoke"]
    row = separate(BASE[section])
    before = texts(section, names, wire, row)
    for path, usual in MORE_KEYS[section].items():
        put(row, path, usual)
    assert texts(section, names, wire, row) == before


@pytest.mark.parametrize(
    ("section", "path"),
    [
        ("firewall", ("action", "allow_or_deny")),
        ("firewall", ("match", "ipVersion")),
        ("business_policy", ("match", "ipVersion")),
        ("business_policy", ("match", "dip")),
        ("business_policy", ("action", "routeType")),
        ("business_policy", ("action", "QoS", "type")),
        ("business_policy", ("action", "QoS", "txScheduler", "priority")),
        ("business_policy", ("action", CLOUD)),
        ("business_policy", ("action", EDGE, "routePolicy")),
    ],
)
async def test_a_field_every_rule_needs_is_said_to_be_missing(
    section: str, path: tuple[str, ...]
) -> None:
    def drop(row: Any) -> None:
        for step in path[:-1]:
            row = row[step]
        del row[path[-1]]

    assert f"{'.'.join(path)}" in (line := await described(section, drop))
    assert "is not stated" in line


@pytest.mark.parametrize("stage", ROOTS, ids=lambda stage: stage[1])
def test_every_rule_the_engine_reads_is_wholly_understood(stage: Stage) -> None:
    root, name = stage
    found = snapshot(name, root)
    names = Names.of(found)
    for wire in found.profiles.values():
        subject = Subject(None, wire, names, SERVICES)
        assert held_yet_read(subject, firewall(subject), "firewall") == []
        assert held_yet_read(subject, business_policy(subject), "business_policy") == []


def held_yet_read(subject: Subject, shown: Shown, section: str) -> list[str]:
    wire = subject.profile
    assert wire is not None
    module, key = MODULE[section]
    rows = [
        (segment.name, row)
        for segment in subject.segments(module)
        for row in rows_at(segment.entries[Origin.PROFILE], key)
    ]
    items = [
        item
        for item in shown.items
        if "default rules" not in item.heading and item.text != "  no rules"
    ]

    def read(segment: str, row: dict[str, Json]) -> object:
        if section == "firewall":
            return firewall_get.read_rule(row, subject.names)
        place = Place(wire, segment, conditional_in(subject, segment))
        return business_policy_get.read_rule(row, subject.names, place)

    return [
        item.text
        for item, (segment, row) in zip(items, rows, strict=True)
        if item.unseen and not isinstance(read(segment, row), Unrepresentable)
    ]


def conditional_in(subject: Subject, name: str) -> bool:
    return any(
        business_policy_get.conditional_backhaul(one.entries[Origin.PROFILE])
        for one in subject.segments("deviceSettings")
        if one.name == name and Origin.PROFILE in one.entries
    )


async def test_the_problems_are_on_their_line_and_only_counted_below() -> None:
    odd = at("match", "zone", value=5)
    answer = await answered("firewall", odd, lambda _: None, odd)
    assert answer.text.count("match.zone is 5") == 2
    assert "2 rules above are only partly understood" in answer.text
    held = [one for one in answer.unseen if one.kind == "not_understood"]
    assert [one.reason for one in held] == ["match.zone is 5"] * 2
    assert held[0].where == "[Global Segment] rule 1 example"


async def test_each_page_counts_its_own_rules_and_the_answer_holds_every_problem() -> (
    None
):
    odd = rule("firewall", at("match", "zone", value=5))
    view = await opened(vco_with("firewall", *[odd] * 150))
    counted = offset = 0
    while True:
        answer = await view.profile("ut1-spoke", "firewall", offset)
        lines = answer.text.splitlines()
        assert len(answer.text) <= LONGEST
        shown = sum(line.startswith("  ") for line in lines)
        assert f"{shown} rules above are only partly understood" in answer.text
        assert sum(one.kind == "not_understood" for one in answer.unseen) == 150
        counted += shown
        if not answer.truncated:
            break
        offset = int(lines[-1].rpartition("=")[2])
    assert counted == 150


@pytest.mark.parametrize("wanted", ["ut1-dc-servers", "10.7.3.4", "VLAN 20", "zone"])
async def test_a_partly_understood_rule_is_found_by_what_it_shows(wanted: str) -> None:
    odd = rule(
        "firewall",
        both(
            with_groups,
            at("match", "sip", value="10.7.0.0"),
            at("match", "ssm", value="255.255.0.0"),
            at("match", "svlan", value=20),
            at("match", "zone", value=5),
        ),
    )
    answer = await (await opened(vco_with("firewall", odd))).find(wanted)
    assert "  1 example: from VLAN 20 and 10.7.0.0/16 to group ut1-dc" in answer.text
    assert "some settings cannot be shown" not in answer.text
    assert any(one.kind == "not_understood" for one in answer.unseen)


async def test_an_address_under_a_scattered_wildcard_mask_is_found() -> None:
    odd = rule(
        "firewall",
        both(
            at("match", "dip", value="10.7.0.1"),
            at("match", "dsm", value="0.0.255.0"),
            at("match", "d_rule_type", value="wildcard"),
        ),
    )
    answer = await (await opened(vco_with("firewall", odd))).find("10.7.9.1")
    assert "to 10.7.0.1 wildcard mask 0.0.255.0" in answer.text


async def test_a_secret_in_a_field_nobody_knows_is_not_printed() -> None:
    odd = rule(
        "firewall",
        both(
            at("action", "apiToken", value="s3cret-a"),
            at("match", "nested", value={"sharedSecret": ["s3cret-b"]}),
        ),
    )
    answer = await (await opened(vco_with("firewall", odd))).profile(
        "ut1-spoke", "firewall"
    )
    assert "s3cret" not in json.dumps([answer.text, repr(answer.unseen)])
    assert 'action.apiToken is "***"' in answer.text


async def test_a_default_rule_says_what_it_does_not_understand() -> None:
    def odd(modules: Any) -> None:
        row = modules["QOS"]["data"]["segments"][0]["defaults"][0]
        row["action"]["tag"] = 4
        row["match"]["svlan"] = 20

    answer = await (await opened(lab(profile=odd))).profile(
        "ut1-spoke", "business_policy"
    )
    [line] = [one for one in answer.text.splitlines() if "-Internet-UDP" in one]
    assert "from VLAN 20" in line
    assert "not understood: action.tag is 4" in line
    assert "1 rule above is only partly understood" in answer.text


def to(address: Any, mask: Any, kind: str = "prefix") -> Change:
    return both(
        at("match", "dip", value=address),
        at("match", "dsm", value=mask),
        at("match", "d_rule_type", value=kind),
    )


SIDES: Final[dict[str, tuple[Change, str]]] = {
    "one host of a mask that is not a prefix": (
        to("10.7.0.9", "255.255.255.0", "exact"),
        "to 10.7.0.9 mask 255.255.255.0 (mask type exact)",
    ),
    "a group beside a mask type": (
        both(with_groups, at("match", "d_rule_type", value="exact")),
        "IPv4 only to group ut1-dc-servers (mask type exact)",
    ),
    "an address nobody can read": (
        to("junk", "any", "exact"),
        (
            "IPv4 only to some address (mask type exact), not understood:"
            ' match.dip is "junk", match.dsm is "any"'
        ),
    ),
    "a group nobody knows, before NAT": (
        both(
            at("match", "dAddressGroup", value="zz"),
            at("match", "dip_prenat_enabled", value=1),
        ),
        (
            "IPv4 only to some address as before NAT, not understood:"
            ' match.dAddressGroup is "zz"'
        ),
    ),
    "any address, before NAT": (
        at("match", "dip_prenat_enabled", value=1),
        "IPv4 only to any address as before NAT",
    ),
    "an address with no mask": (
        to("10.7.0.0", None),
        'IPv4 only, not understood: match.dip is "10.7.0.0", match.dsm is null',
    ),
}


@pytest.mark.parametrize("case", SIDES)
async def test_a_side_never_reads_broader_than_it_is(case: str) -> None:
    change, text = SIDES[case]
    assert await described("firewall", change) == ANSWER.format(f"{text} -> allow")


def test_a_service_without_a_name_or_an_id_is_passed_over() -> None:
    rows: list[dict[str, Json]] = [
        {"name": "x"},
        {"logicalId": "made-up-1"},
        {"logicalId": "made-up-2", "name": "y"},
    ]
    assert service_names(rows) == {"made-up-2": "y"}


async def test_the_summary_counts_a_partly_understood_default_rule() -> None:
    def odd(modules: Any) -> None:
        row = modules["QOS"]["data"]["segments"][0]["defaults"][0]
        row["action"]["tag"] = 4

    view = await opened(lab(profile=odd))
    text = (await view.profile("ut1-spoke")).text
    assert "rules (1 default rule partly understood)" in text


async def test_every_field_is_named_on_a_line_with_many() -> None:
    change = both(*(at("match", f"odd{n}", value="v" * 31) for n in range(20)))
    answer = await answered("firewall", change)
    assert all(f"match.odd{n}" in answer.text for n in range(20))
    assert "left out" not in answer.text
    assert " -> allow [profile]" in answer.text


async def test_an_address_deep_in_a_long_unknown_value_is_found() -> None:
    long = "x" * 200 + " 10.9.9.9 " + "x" * 200
    odd = rule("firewall", at("match", "zone", value=long))
    answer = await (await opened(vco_with("firewall", odd))).find("10.9.9.9")
    assert "  1 example: " in answer.text


async def test_a_default_rule_is_found_by_an_address_its_mask_covers() -> None:
    def odd(modules: Any) -> None:
        row = modules["QOS"]["data"]["segments"][0]["defaults"][0]
        row["match"] |= {"dip": "10.7.0.1", "dsm": "0.0.255.0"}
        row["match"]["d_rule_type"] = "wildcard"

    answer = await (await opened(lab(profile=odd))).find("10.7.9.1")
    assert "wildcard mask 0.0.255.0" in answer.text
