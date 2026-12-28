import copy
from collections.abc import Callable
from typing import Any

import pytest
from fake_vco import STACK
from lab_stages import rule_step
from lab_vco import LabVco
from pyvelo.manage.bindings.helpers import as_list, as_object, rows_at
from pyvelo.manage.snapshot import EdgeWire
from pyvelo.view import Answer
from view_helpers import LONGEST, READ_AT, lab, opened

HEAD = (
    "edge ut1-spoke-2  profile=ut1-spoke  model=edge6X0"
    "  release 7.0.1.2  read 22:57:10 UTC"
)
FIREWALL = f"""\
{HEAD}
firewall ON [profile]   stateful OFF [profile]   inbound rules 0
all [profile]; blank: any; IPv4 and IPv6 unless service says
#|name|from|to|service|action
[Global Segment] outbound, first match wins
1|block-x||group ut1-dc-servers||deny
2|AllowAny||||allow"""


def outbound(modules: Any) -> list[Any]:
    return modules["firewall"]["data"]["segments"][0]["outbound"]


def match_zone(modules: Any) -> None:
    outbound(modules)[0]["match"]["zone"] = 46


def firewall_off(modules: Any) -> None:
    modules["firewall"]["data"]["firewall_enabled"] = False


def own_segment(vco: LabVco, module: str, **held: Any) -> None:
    profile: Any = vco.profiles["ut1-spoke"]["modules"]
    edge: Any = vco.edges["ut1-spoke-2"]["modules"]
    segment = profile[module]["data"]["segments"][0]["segment"]
    held_by_edge = edge.setdefault(module, copy.deepcopy(profile[module]))
    held_by_edge["metadata"] = {"override": True}
    held_by_edge["data"] = {"segments": [{"segment": segment, **held}]}


def renamed_rule(vco: LabVco, module: str, key: str, name: str) -> dict[str, Any]:
    profile: Any = vco.profiles["ut1-spoke"]["modules"]
    row = copy.deepcopy(profile[module]["data"]["segments"][0][key][0])
    return row | {"name": name, "ruleLogicalId": f"made-up-{name}"}


async def asked(vco: LabVco, section: Any = "firewall", **given: Any) -> Answer:
    view = await opened(vco)
    if section is None:
        return await view.edge("ut1-spoke-2")
    return await view.rules("edge", "ut1-spoke-2", section, **given)


async def test_the_firewall_of_an_edge_lists_its_switches_and_rules_in_order() -> None:
    answer = await asked(lab())
    shown = answer.text.split("\nnot covered: ")[0]
    assert shown == FIREWALL


async def test_a_profile_shows_its_own_firewall() -> None:
    answer = await (await opened(lab())).rules("profile", "ut1-spoke", "firewall")
    lines = answer.text.splitlines()
    assert lines[0] == "profile ut1-spoke  release 7.0.1.2  read 22:57:10 UTC"
    assert lines[1:7] == FIREWALL.splitlines()[1:]


@pytest.mark.parametrize("layer", ["edge", "profile"])
@pytest.mark.parametrize("section", ["firewall", None])
async def test_a_firewall_that_is_off_is_said_in_the_first_lines(
    layer: str, section: Any
) -> None:
    answer = await asked(lab(**{layer: firewall_off}), section)
    assert f"firewall OFF [{layer}]" in "\n".join(answer.text.splitlines()[:2])


async def test_a_profile_that_is_off_wins_over_an_edge_that_is_on() -> None:
    def edge_on(modules: Any) -> None:
        modules["firewall"]["data"]["firewall_enabled"] = True

    answer = await asked(lab(edge=edge_on, profile=firewall_off))
    assert "firewall OFF [profile]" in answer.text


async def test_an_edges_own_firewall_rules_come_first_with_their_label() -> None:
    vco = lab()
    own = renamed_rule(vco, "firewall", "outbound", "local")
    own_segment(vco, "firewall", outbound=[own])
    lines = (await asked(vco)).text.splitlines()
    assert lines[3:8] == [
        "#|name|origin|from|to|service|action",
        "[Global Segment] outbound, first match wins",
        "1|local|edge||group ut1-dc-servers",
        "2|block-x|profile||group ut1-dc-servers",
        "3|AllowAny|profile||||allow",
    ]
    assert "blank action: deny" in lines[2]


async def test_an_edges_own_policy_rules_come_first_with_their_label() -> None:
    vco = lab()
    own_segment(vco, "QOS", rules=[renamed_rule(vco, "QOS", "rules", "local")])
    lines = (await asked(vco, "business_policy")).text.splitlines()
    [first, second] = lines[4:6]
    assert first.startswith("1|local|edge|")
    assert second.startswith("2|critical-app|profile|")


async def test_a_partly_understood_rule_keeps_its_place_and_says_why() -> None:
    answer = await asked(lab(profile=match_zone))
    lines = answer.text.splitlines()
    assert lines[5:9] == [
        "1|block-x !1||group ut1-dc-servers||deny",
        "2|AllowAny||||allow",
        "not understood:",
        "!1: match.zone is 46: 1",
    ]
    [held] = [one for one in answer.unseen if one.kind == "not_understood"]
    assert held.where == "[Global Segment] rule 1 block-x"
    assert held.reason == "match.zone is 46"


async def test_a_policy_rule_that_matches_a_vlan_keeps_its_place() -> None:
    def match_vlan(modules: Any) -> None:
        rules = modules["QOS"]["data"]["segments"][0]["rules"]
        rules[1]["match"]["svlan"] = 7

    lines = (await asked(lab(profile=match_vlan), "business_policy")).text.splitlines()
    [before, found, after] = lines[4:7]
    assert found.startswith("2|Box|VLAN 7|")
    assert "VLAN" not in before + after


async def test_a_legacy_edge_in_the_tenant_hides_no_rule_and_no_reason() -> None:
    vco = lab(profile=match_zone)
    legacy = copy.deepcopy(vco.edges["ut1-spoke-1"])
    record: Any = legacy["record"]
    record.update(id=9, name="store-9", logicalId="made-up-9")
    record.update(modelNumber="edge1000", deviceFamily="EDGE1000")
    vco.edges["store-9"] = legacy
    for section, said in (("firewall", "match.zone is 46"), (None, "1 partly")):
        text = (await asked(vco, section)).text
        assert "0 rules" not in text
        assert said in text
        assert "2 rules" in text or "\n2|AllowAny" in text


def stores_switches(switches: dict[str, Any]) -> Callable[[Any], None]:
    def store(modules: Any) -> None:
        module = modules.setdefault("firewall", {"name": "firewall", "data": {}})
        for key in ("firewall_enabled", "stateful_firewall_enabled"):
            module["data"].pop(key, None)
        module["data"].update(switches)

    return store


@pytest.mark.parametrize(
    ("edge", "profile", "shown", "unread"),
    [
        (
            {},
            {"firewall_enabled": 5},
            "firewall UNKNOWN   stateful OFF [default]",
            ["firewall_enabled"],
        ),
        (
            {"firewall_enabled": True},
            {"firewall_enabled": 5},
            "firewall UNKNOWN   stateful OFF [default]",
            ["firewall_enabled"],
        ),
        (
            {},
            {"stateful_firewall_enabled": "true"},
            "firewall ON [default]   stateful UNKNOWN",
            ["stateful_firewall_enabled"],
        ),
        (
            {"stateful_firewall_enabled": True},
            {"stateful_firewall_enabled": 5},
            "firewall ON [default]   stateful ON [edge]",
            [],
        ),
        (
            {"firewall_enabled": 5, "stateful_firewall_enabled": 5},
            {},
            "firewall UNKNOWN   stateful UNKNOWN",
            ["firewall_enabled", "stateful_firewall_enabled"],
        ),
    ],
)
async def test_a_switch_that_cannot_be_read_is_unknown_and_hides_nothing_else(
    edge: dict[str, Any], profile: dict[str, Any], shown: str, unread: list[str]
) -> None:
    answer = await asked(
        lab(edge=stores_switches(edge), profile=stores_switches(profile))
    )
    lines = answer.text.splitlines()
    assert lines[1].startswith(shown)
    assert "2|AllowAny||||allow" in lines
    assert [(one.where, one.reason) for one in answer.unseen if one.kind == "held"] == [
        ("firewall switches", f"{key} is not true or false") for key in unread
    ]


@pytest.mark.parametrize(
    ("edge", "profile", "shown"),
    [
        ({}, {}, "firewall ON [default]   stateful OFF [default]"),
        (
            {"firewall_enabled": False, "stateful_firewall_enabled": True},
            {"firewall_enabled": True, "stateful_firewall_enabled": False},
            "firewall OFF [edge]   stateful ON [edge]",
        ),
        (
            {"firewall_enabled": True, "stateful_firewall_enabled": True},
            {"firewall_enabled": False, "stateful_firewall_enabled": False},
            "firewall OFF [profile]   stateful ON [edge]",
        ),
        (
            {"firewall_enabled": None, "stateful_firewall_enabled": None},
            {"firewall_enabled": True, "stateful_firewall_enabled": True},
            "firewall ON [profile]   stateful ON [profile]",
        ),
    ],
)
async def test_a_switch_is_the_edges_unless_the_profile_has_the_firewall_off(
    edge: dict[str, Any], profile: dict[str, Any], shown: str
) -> None:
    answer = await asked(
        lab(edge=stores_switches(edge), profile=stores_switches(profile))
    )
    assert answer.text.splitlines()[1].startswith(shown)


async def test_an_edge_read_without_its_profile_says_so(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "pyvelo.view.tenant.masked_edge", lambda w: EdgeWire(w.record, w.modules, None)
    )
    answer = await asked(lab())
    assert "firewall UNKNOWN   stateful UNKNOWN" in answer.text
    assert answer.text.count("no profile came with the edge") == 1


async def test_inbound_rules_are_counted_but_not_shown() -> None:
    def forward(modules: Any) -> None:
        modules["firewall"]["data"]["inbound"] = [{"name": "web"}, {"name": "mail"}]

    answer = await asked(lab(edge=forward))
    assert "inbound rules 2 [edge]" in answer.text
    assert "the inbound rules themselves" in answer.text


async def test_a_segment_without_rules_says_so() -> None:
    def empty(modules: Any) -> None:
        outbound(modules).clear()

    answer = await asked(lab(profile=empty))
    assert "[Global Segment] outbound, first match wins\n  no rules" in answer.text


async def test_a_business_policy_lists_its_rules_then_the_default_rules() -> None:
    answer = await asked(lab(), "business_policy")
    lines = answer.text.splitlines()
    assert lines[1].endswith(
        "usual route, left out: internet multi-path, edges multi-path, NSDs direct,"
        " links auto"
    )
    assert lines[3] == "[Global Segment] business policy, first match wins"
    numbers = [line.split("|")[0] for line in lines[4:27]]
    assert numbers == [str(n) for n in range(1, 24)]
    assert lines[27] == "[Global Segment] default rules, after the rules above"
    assert [line.split("|")[1] for line in lines[28:32]] == [
        "Default-Internet-UDP",
        "Default-Internet-Other",
        "Default-Any-UDP",
        "Default-Any-Other",
    ]


def many_rules(modules: Any) -> None:
    rows = outbound(modules)
    rows[:0] = [
        copy.deepcopy(rows[0]) | {"name": f"block-{n:03}", "ruleLogicalId": f"m-{n}"}
        for n in range(210)
    ]


async def test_a_long_rule_list_is_cut_and_continues_where_it_stopped() -> None:
    vco = lab(profile=many_rules)
    view = await opened(vco)
    found: list[str] = []
    offset, answers = 0, 0
    while True:
        answer = await view.rules("edge", "ut1-spoke-2", "firewall", offset, full=True)
        assert len(answer.text) <= LONGEST
        lines = answer.text.splitlines()
        assert lines[1].startswith("firewall ON")
        assert lines[4].startswith("[Global Segment]")
        found += [n for line in lines if (n := line.split("|")[0]).isdecimal()]
        answers += 1
        if not answer.truncated:
            break
        assert "of 212 rules. Next: the same arguments with offset=" in lines[-1]
        offset = int(lines[-1].rpartition("=")[2])
    assert found == [str(n) for n in range(1, 213)]
    assert 1 < answers < 6
    assert vco.count(STACK) == 1


async def test_a_policy_that_is_cut_counts_its_default_rules_too() -> None:
    def many(modules: Any) -> None:
        rows = modules["QOS"]["data"]["segments"][0]["rules"]
        rows += [copy.deepcopy(rows[0]) | {"name": f"more-{n}"} for n in range(200)]

    answer = await asked(lab(profile=many), "business_policy")
    assert "of 227 rules and default rules. Next: the same arguments with" in (
        answer.text
    )


@pytest.mark.parametrize("module", ["firewall", "QOS"])
async def test_the_edges_own_rules_come_before_the_profiles(module: str) -> None:
    vco = lab()
    key, section = {
        "firewall": ("outbound", "firewall"),
        "QOS": ("rules", "business_policy"),
    }[module]
    own = [renamed_rule(vco, module, key, name) for name in ("own-1", "own-2")]
    own_segment(vco, module, **{key: own})
    profile: Any = vco.profiles["ut1-spoke"]["modules"]
    inherited = profile[module]["data"]["segments"][0][key]
    expected = [rule["name"] for rule in (*own, *inherited)]
    lines = (await asked(vco, section)).text.splitlines()
    shown = [line for line in lines if line.split("|")[0].isdecimal()]
    assert len(expected) > 3
    for line, name in zip(shown, expected, strict=True):
        assert name in line


async def test_the_summary_gives_sizes_and_the_firewall_switch() -> None:
    answer = await asked(lab(), None)
    lines = answer.text.splitlines()
    assert lines[0] == HEAD
    assert "firewall ON [profile], 2 rules" in answer.text
    assert "business_policy 23 rules" in answer.text
    assert "block-x" not in answer.text


async def test_the_summary_counts_the_partly_understood_rules() -> None:
    answer = await asked(lab(profile=match_zone), None)
    assert "firewall ON [profile], 2 rules (1 partly understood)" in answer.text


@pytest.mark.parametrize(
    ("asked_name", "expected"),
    [
        ("ut1-spoke-3", ["ut1-spoke-1", "ut1-spoke-2"]),
        ("UT1-SPOKE-2", ["ut1-spoke-2"]),
        ("spoke-2", ["ut1-spoke-2"]),
    ],
)
async def test_an_unknown_edge_gives_the_closest_names(
    asked_name: str, expected: list[str]
) -> None:
    vco = lab()
    answer = await (await opened(vco)).edge(asked_name)
    assert f"no edge is named {asked_name}" in answer.text
    for name in expected:
        assert name in answer.text
    assert vco.count(STACK) == 0


async def test_a_name_of_the_other_kind_is_pointed_out() -> None:
    answer = await (await opened(lab())).edge("ut1-spoke")
    assert "ut1-spoke is a profile" in answer.text


async def test_an_unknown_profile_gives_the_closest_names() -> None:
    answer = await (await opened(lab())).profile("ut1-spok")
    assert "no profile is named ut1-spok; closest: ut1-spoke" in answer.text


async def test_an_edge_that_cannot_be_read_gives_the_reason_and_no_section() -> None:
    vco = lab()
    vco.failing.add((STACK, 7591))
    answer = await (await opened(vco)).rules("edge", "ut1-spoke-1", "firewall")
    assert "read failed: edge ut1-spoke-1: " in answer.text
    assert "rules" not in answer.text
    assert answer.unseen[0].kind == "failed"


async def test_an_unknown_section_is_refused() -> None:
    with pytest.raises(ValueError, match="firewall, business_policy"):
        await asked(lab(), "nat")


def change_rule(change: Callable[[Any], None]) -> Callable[[Any], None]:
    return lambda modules: change(outbound(modules)[0])


def ipv4(**match: Any) -> Callable[[Any], None]:
    def change(rule: Any) -> None:
        for key in ("dAddressGroup", "dipV6", "sipV6"):
            rule["match"].pop(key)
        rule["match"] |= {"ipVersion": "IPv4", **match}

    return change_rule(change)


@pytest.mark.parametrize(
    ("change", "text"),
    [
        (
            ipv4(dip="10.9.1.1", proto=6, dport_low=443, dport_high=445),
            "||10.9.1.1/32|tcp 443-445",
        ),
        (
            ipv4(sip="10.1.0.0", ssm="255.255.0.0", dip="10.9.1.1"),
            "|10.1.0.0/16|10.9.1.1/32|",
        ),
    ],
)
async def test_a_match_is_written_in_the_cells_of_its_row(
    change: Callable[[Any], None], text: str
) -> None:
    lines = (await asked(lab(profile=change))).text.splitlines()
    assert lines[5].startswith(f"1|block-x{text}")


async def test_a_comment_is_quoted_on_the_rules_own_line() -> None:
    def comment(rule: Any) -> None:
        rule["comments"] = [{"message": "asked for by\nthe DC team"}]

    lines = (await asked(lab(profile=change_rule(comment)))).text.splitlines()
    assert lines[5].endswith('|deny|"asked for by\\nthe DC team"')


async def test_the_time_shown_is_when_the_edge_was_read() -> None:
    assert f"{READ_AT:%H:%M:%S}" in (await asked(lab())).text


async def test_an_edge_rule_finds_its_backhaul_hub_in_the_profiles_vpn() -> None:
    vco = LabVco("30-default-rules-saved")
    [backhaul] = [
        row
        for row in as_list(rows_at(rule_step("02-backhaul"), "segments")[0]["rules"])
        if as_object(row)["name"] == "critical-app"
    ]
    own_segment(vco, "QOS", rules=[as_object(backhaul) | {"name": "own"}])
    lines = (await asked(vco, "business_policy")).text.splitlines()
    assert lines[4].startswith("1|own|edge|")
    assert "internet backhaul through ut1-hub-1" in lines[4]
