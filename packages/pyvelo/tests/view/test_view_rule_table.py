import json
import re
from typing import Any, Final

import pytest
from pyvelo.view import Answer
from pyvelo.view.tenant import TenantView
from test_view_partial_rules import (  # pyright: ignore[reportImplicitRelativeImport] (pytest puts this directory on the path)
    CLOUD,
    FIREWALL_CASES,
    POLICY_CASES,
    RICHER,
    Change,
    at,
    both,
    in_every_route,
    leaves,
    rule,
    vco_with,
    with_groups,
)
from test_view_rules import (  # pyright: ignore[reportImplicitRelativeImport] (pytest puts this directory on the path)
    own_segment,
    renamed_rule,
)
from view_helpers import LONGEST, changed, lab, opened

FIREWALL_COLUMNS: Final = "#|name|from|to|service|action"
POLICY_COLUMNS: Final = "#|name|from|to|service|app|action|route"
type Row = dict[str, str]


def cells(line: str) -> list[str]:
    return [cell.replace("\\|", "|") for cell in re.split(r"(?<!\\)\|", line)]


def table(answer: Answer) -> list[Row]:
    lines = answer.text.splitlines()
    [header] = [n for n, line in enumerate(lines) if line.startswith("#|")]
    columns = lines[header].split("|")
    rows = [cells(line) for line in lines[header:] if re.match(r"d?\d+\|", line)]
    assert all(len(row) <= len(columns) for row in rows)
    return [
        dict.fromkeys(columns, "") | dict(zip(columns, row, strict=False))
        for row in rows
    ]


def named(name: str, *changes: Change) -> Change:
    return both(at("name", value=name), *changes)


async def view_of(section: Any, *changes: Change) -> TenantView:
    return await opened(vco_with(section, *(rule(section, c) for c in changes)))


async def shown(section: Any, *changes: Change, **asked: Any) -> Answer:
    view = await view_of(section, *changes)
    return await view.profile("ut1-spoke", section, **asked)


def denied(row: Any) -> None:
    row["action"]["allow_or_deny"] = "deny"


def plain(_: Any) -> None:
    pass


TCP_443: Final = both(
    at("match", "proto", value=6),
    at("match", "dport_low", value=443),
    at("match", "dport_high", value=443),
)


async def test_a_firewall_is_one_table_with_what_is_usual_said_once() -> None:
    answer = await shown(
        "firewall",
        named("web", TCP_443, at("match", "svlan", value=20)),
        named("dc", with_groups, at("match", "ipVersion", value="IPv4v6")),
        named("bad", denied, at("loggingEnabled", value=True)),
    )
    lines = answer.text.splitlines()
    assert lines[2:8] == [
        (
            "all [profile]; blank: any; IPv4 only unless service says;"
            " blank action: allow"
        ),
        FIREWALL_COLUMNS,
        "[Global Segment] outbound, first match wins",
        "1|web|VLAN 20||tcp 443",
        "2|dc||group ut1-dc-servers|IPv4 and IPv6",
        "3|bad||||deny, logged",
    ]


async def test_a_policy_says_its_most_common_action_and_route_once() -> None:
    direct = at("action", CLOUD, "routePolicy", value="direct")
    answer = await shown(
        "business_policy", named("a", direct), named("b", direct), named("c")
    )
    assert "blank action: normal transactional; blank route: internet direct" in (
        answer.text
    )
    assert POLICY_COLUMNS in answer.text
    rows = {row["name"]: row for row in table(answer) if row["#"][0] != "d"}
    assert [row["route"] for row in rows.values()] == ["", "", "usual"]
    assert [row["action"] for row in rows.values()] == ["", "", ""]
    assert "usual route, left out: internet multi-path" in answer.text


async def test_the_default_rules_follow_in_the_same_table() -> None:
    answer = await (await opened(lab())).profile("ut1-spoke", "business_policy")
    rows = table(answer)
    assert [row["#"] for row in rows] == [
        *(str(n) for n in range(1, 24)),
        *("d1", "d2", "d3", "d4"),
    ]
    assert rows[23]["to"] == "internet traffic only"
    assert rows[23]["service"].endswith("udp")
    assert answer.text.count("\n#|") == 1


async def test_rules_of_two_layers_have_an_origin_column() -> None:
    vco = lab()
    own = renamed_rule(vco, "firewall", "outbound", "local")
    own_segment(vco, "firewall", outbound=[own])
    answer = await (await opened(vco)).edge("ut1-spoke-2", "firewall")
    assert [row["origin"] for row in table(answer)] == ["edge", "profile", "profile"]
    assert "all [" not in answer.text


@pytest.mark.parametrize("name", ["a|b", "a\\|b", "a\nb|", "|", "back\\"])
async def test_a_name_with_a_pipe_or_newline_keeps_its_columns(name: str) -> None:
    answer = await shown("firewall", named(name, denied, TCP_443), plain, plain)
    [row, *_] = table(answer)
    said = row["name"]
    assert name == (json.loads(said) if said.startswith('"') else said)
    assert (row["service"], row["action"]) == ("tcp 443", "deny")


async def test_a_field_not_understood_marks_its_cell_and_is_explained_once() -> None:
    odd_vlan = at("match", "svlan", value="odd")
    zone = at("match", "zone", value=46)
    answer = await shown(
        "firewall",
        named("a", odd_vlan),
        named("b", odd_vlan, zone),
        named("c", odd_vlan),
        named("d", zone, at("match", "proto", value="odd")),
        named("e", at("action", "interface", value="GE3")),
    )
    rows = {row["name"]: row for row in table(answer)}
    assert list(rows) == ["a", "b !1", "c", "d !1", "e"]
    assert [row["from"] for row in rows.values()] == ["?", "?", "?", "", ""]
    assert rows["d !1"]["service"] == "?"
    assert rows["e"]["action"] == "allow ?"
    lines = answer.text.splitlines()
    assert '? from: match.svlan is "odd": 1-3' in lines
    assert "!1: match.zone is 46: 2, 4" in lines
    assert '? action: action.interface is "GE3": 5' in lines
    assert answer.text.count("match.zone") == 1
    assert sum(one.kind == "not_understood" for one in answer.unseen) == 7


async def test_an_action_nobody_knows_is_never_the_blank_one() -> None:
    odd = at("action", "allow_or_deny", value="odd")
    rows = table(await shown("firewall", odd, odd, odd, plain))
    assert [row["action"] for row in rows] == ["?", "?", "?", "allow"]


async def test_logging_and_comments_are_shown_where_set() -> None:
    answer = await shown(
        "firewall",
        named("a", at("comments", value=[{"message": "asked | for\nby DC"}])),
        named("b", at("loggingEnabled", value=True)),
        named("c", plain),
    )
    rows = table(answer)
    assert [row["comment"] for row in rows] == ['"asked | for\\nby DC"', "", ""]
    assert [row["action"] for row in rows] == ["", "allow, logged", ""]


CASES: Final[dict[str, tuple[Any, Change]]] = {
    **{f"policy: {k}": ("business_policy", v[0]) for k, v in POLICY_CASES.items()},
    **{f"firewall: {k}": ("firewall", v[0]) for k, v in FIREWALL_CASES.items()},
    **RICHER,
}


@pytest.mark.parametrize("case", CASES)
async def test_a_row_and_its_stored_rule_agree_for_every_field(case: str) -> None:
    section, enrich = CASES[case]
    base = rule(section, enrich)
    base["comments"] = base.get("comments", [])
    paths = [path for path in leaves(base) if path != ("comments",)]
    rows: list[Any] = [base, base, base]
    asked: list[tuple[tuple[str, ...], str]] = []
    for path in paths:
        row = json.loads(json.dumps(base))
        inner = row
        for step in path[:-1]:
            inner = inner[step]
        inner[path[-1]] = value = changed(inner[path[-1]])
        rows.append(row)
        asked.append((path, f"{'.'.join(path)} is {json.dumps(value)}"))
    view = await opened(vco_with(section, *rows))
    found: list[Row] = []
    offset, said = 0, ""
    while True:
        answer = await view.profile("ut1-spoke", section, offset, full=True)
        said += answer.text
        found += [row for row in table(answer) if row["#"][0] != "d"]
        if not answer.truncated:
            break
        offset = int(answer.text.rpartition("=")[2])
    [usual, *_] = found
    held = {
        int(m[1])
        for one in answer.unseen
        if (m := re.search(r"rule (\d+) ", one.where))
    }
    assert len(found) == len(rows)
    for (path, why), row in zip(asked, found[3:], strict=True):
        assert why in said or {**row, "#": ""} != {**usual, "#": ""}, path
        if int(row["#"]) in held - {1}:
            assert "?" in "".join(row.values()) or " !" in row["name"], path


def long_firewall(count: int = 330) -> list[Change]:
    return [
        named(f"rule-{n:03}", TCP_443, *([denied] if n % 50 == 0 else []))
        for n in range(1, count + 1)
    ]


async def test_a_long_firewall_lists_only_the_unusual_with_their_places() -> None:
    answer = await shown("firewall", *long_firewall())
    assert not answer.truncated
    assert "330 rules: allow 324, deny 6" in answer.text
    assert [row["#"] for row in table(answer)] == [
        *("50", "100", "150", "200", "250", "300")
    ]
    assert {row["action"] for row in table(answer)} == {"deny"}
    assert "an earlier rule wins" in answer.text
    assert "full=True" in answer.text


async def test_sixty_rules_are_listed_in_full() -> None:
    assert len(table(await shown("firewall", *long_firewall(60)))) == 60
    assert len(table(await shown("firewall", *long_firewall(61)))) == 1


async def test_a_long_firewall_lists_a_rule_whose_action_is_not_all_understood() -> (
    None
):
    odd = at("action", "interface", value="GE3")
    rows = table(await shown("firewall", *long_firewall(70), odd))
    assert [(row["#"], row["action"]) for row in rows] == [
        ("50", "deny"),
        ("71", "allow ?"),
    ]


async def test_a_long_firewall_says_how_many_it_leaves_out_are_unclear() -> None:
    zone = at("match", "zone", value=5)
    answer = await shown("firewall", *long_firewall(), zone, zone)
    assert "2 rules not listed are only partly understood" in answer.text
    assert sum(one.kind == "not_understood" for one in answer.unseen) == 2


async def test_the_full_table_repeats_its_header_on_every_page() -> None:
    view = await view_of("firewall", *long_firewall())
    offset, pages, found = 0, 0, list[str]()
    while True:
        answer = await view.profile("ut1-spoke", "firewall", offset, full=True)
        assert len(answer.text) <= LONGEST
        assert f"\n{FIREWALL_COLUMNS}\n" in answer.text
        assert "blank action: allow" in answer.text
        assert "[Global Segment]" in answer.text
        found += [row["#"] for row in table(answer)]
        pages += 1
        if not answer.truncated:
            break
        assert "Next: section=firewall full=True offset=" in answer.text
        offset = int(answer.text.rpartition("=")[2])
    assert found == [str(n) for n in range(1, 331)]
    assert pages > 1


MIXED: Final = (
    named("any-any"),
    named("vlan", at("match", "svlan", value=20)),
    named("vlan-200", at("match", "svlan", value=200)),
    named(
        "from-net",
        at("match", "sip", value="10.7.0.0"),
        at("match", "ssm", value="255.255.0.0"),
        at("match", "dip", value="192.0.2.1"),
    ),
    named(
        "other-net",
        at("match", "sip", value="10.8.0.0"),
        at("match", "ssm", value="255.255.0.0"),
        at("match", "dip", value="192.0.2.1"),
    ),
    named(
        "group",
        with_groups,
        at("match", "sip", value="10.8.0.0"),
        at("match", "ssm", value="255.255.0.0"),
    ),
    named(
        "unclear",
        at("match", "sip", value="junk"),
        at("match", "dip", value="192.0.2.1"),
    ),
)


@pytest.mark.parametrize(
    ("match", "expected"),
    [
        ("VLAN 20", ["2"]),
        ("from vlan 20", ["2"]),
        ("to VLAN 20", []),
        ("OTHER", ["5"]),
        ("ut1-dc-servers", ["6"]),
        ("10.7.3.4", ["1", "2", "3", "4", "7"]),
        ("from 10.7.3.4", ["1", "2", "3", "4", "7"]),
        ("from 10.8.0.0/16", ["1", "2", "3", "5", "6", "7"]),
        ("to 10.99.1.1", ["1", "2", "3", "6"]),
        ("to 192.0.2.0/24", ["1", "2", "3", "4", "5", "7"]),
    ],
)
async def test_match_keeps_the_rules_that_could_apply_and_their_numbers(
    match: str, expected: list[str]
) -> None:
    view = await view_of("firewall", *MIXED)
    answer = await view.profile("ut1-spoke", "firewall", match=match)
    assert f"{len(expected)} of 7 match" in answer.text
    found = [line.split("|")[0] for line in answer.text.splitlines()]
    assert [one for one in found if one.isdecimal()] == expected


async def test_a_long_match_continues_with_the_same_match() -> None:
    answer = await shown("firewall", *long_firewall(), match="rule-")
    assert "330 of 330 match" in answer.text
    assert "Next: section=firewall match=rule- offset=" in answer.text


@pytest.mark.parametrize(
    ("section", "asked"),
    [
        ("vlans", {"match": "x"}),
        (None, {"match": "x"}),
        ("firewall", {"match": " "}),
        ("vlans", {"full": True}),
    ],
)
async def test_match_and_full_are_refused_where_they_mean_nothing(
    section: Any, asked: Any
) -> None:
    view = await opened(lab())
    with pytest.raises(ValueError, match=r"match|full"):
        await view.profile("ut1-spoke", section, **asked)


async def test_many_problems_in_one_rule_still_fit_a_page_and_are_named() -> None:
    odd = both(*(at("match", f"odd{n}", value="v" * 150) for n in range(60)))
    answer = await shown("firewall", odd, in_every_match)
    assert len(answer.text) <= LONGEST
    assert all(f"match.odd{n}" in answer.text for n in range(60))


def in_every_match(row: Any) -> None:
    row["match"]["svlan"] = 9


async def test_a_steered_route_is_in_the_route_cell() -> None:
    steered = in_every_route(linkPolicy="preferred", serviceGroup="PUBLIC_WIRED")
    rows = table(await shown("business_policy", steered, plain, plain))
    assert rows[0]["route"] == "links preferred public-wired"


def group_row(name: str, logical_id: str, kind: str, data: Any) -> dict[str, Any]:
    [pattern] = [row for row in lab().groups if row["name"] == "ut1-dc-servers"]
    own = {"id": 900, "name": name, "logicalId": logical_id, "type": kind}
    return {**pattern, **own, "data": data}


async def matching(section: Any, match: str, *changes: Change, groups: Any = ()) -> Any:
    vco = vco_with(section, *(rule(section, change) for change in changes))
    vco.groups += groups
    answer = await (await opened(vco)).profile("ut1-spoke", section, match=match)
    return [row["name"] for row in table(answer) if row["#"][0] != "d"]


SPECIFIC: Final = both(
    at("match", "sip", value="192.0.2.1"), at("match", "dip", value="192.0.2.2")
)
FROM_ONE: Final = at("match", "sip", value="192.0.2.1")


async def test_a_service_group_does_not_restrict_the_addresses_of_a_side() -> None:
    services = group_row("web", "made-up-s", "port_group", [])
    found = await matching(
        "firewall",
        "to 10.99.1.1",
        named("by-service", at("match", "dPortGroup", value="made-up-s"), FROM_ONE),
        named("elsewhere", SPECIFIC),
        groups=[services],
    )
    assert found == ["by-service"]


async def test_an_address_keeps_what_it_cannot_be_compared_with() -> None:
    domains = group_row(
        "names",
        "made-up-d",
        "address_group",
        [{"domain": "login.example.com"}],
    )
    found = await matching(
        "business_policy",
        "to 10.99.1.1",
        named("to-names", at("match", "dAddressGroup", value="made-up-d")),
        named("to-nsd", at("match", "dip", value="dc:made-up-1")),
        named("elsewhere", SPECIFIC),
        groups=[domains],
    )
    assert found == ["to-names", "to-nsd"]


async def test_an_address_of_one_version_finds_a_side_that_is_any_in_it() -> None:
    dual = both(at("match", "ipVersion", value="IPv4v6"), SPECIFIC)
    half = both(dual, at("match", "sipV6", value="any"))
    found = await matching(
        "firewall",
        "from 2001:db8::1",
        named("half", half),
        named("ipv4", SPECIFIC, at("match", "sipV6", value="any")),
    )
    assert found == ["half"]


async def test_a_default_rule_without_an_ip_version_says_so() -> None:
    def drop(modules: Any) -> None:
        segment = modules["QOS"]["data"]["segments"][0]
        segment["rules"] = [rule("business_policy", plain)] * 5
        for row in segment["defaults"]:
            row["match"].pop("ipVersion", None)

    answer = await (await opened(lab(profile=drop))).profile(
        "ut1-spoke", "business_policy"
    )
    assert "IPv4 only unless service says" in answer.text
    services = [row["service"] for row in table(answer) if row["#"][0] == "d"]
    assert all(service.startswith("IP version not stated") for service in services)


@pytest.mark.parametrize(
    "odd",
    [
        at("match", "zones", value=[f"zone-{n}" for n in range(400)]),
        at("match", "zones", value={f"zone-{n}": n for n in range(400)}),
        at("action", "zones", value={f"zone-{n}": n for n in range(400)}),
    ],
)
async def test_one_rule_with_very_much_unknown_still_fits_a_page(odd: Change) -> None:
    answer = await shown("firewall", odd, plain)
    assert len(answer.text) <= LONGEST
    assert "zones" in answer.text
    [row, *_] = table(answer)
    assert "!" in row["name"] or "?" in row["action"]


async def test_an_unknown_list_is_one_field() -> None:
    answer = await shown("firewall", at("match", "zones", value=[1, {"a": 2}]))
    assert '!1: match.zones is [1, {"a": 2}]: 1' in answer.text.splitlines()


@pytest.mark.parametrize("match", ["tcp 443", "IPv4 and IPv6", "deny, logged"])
async def test_text_as_the_table_shows_it_is_matched(match: str) -> None:
    both_versions = at("match", "ipVersion", value="IPv4v6")
    logged = at("loggingEnabled", value=True)
    found = await matching(
        "firewall", match, named("it", TCP_443, both_versions, denied, logged), plain
    )
    assert found == ["it"]


async def test_the_text_of_a_default_rules_row_is_matched() -> None:
    view = await opened(lab())
    answer = await view.profile(
        "ut1-spoke", "business_policy", match="internet traffic only"
    )
    assert [row["#"] for row in table(answer)] == ["d1", "d2"]


@pytest.mark.parametrize("match", ["VLAN 20", "10.7.3.4"])
async def test_a_vlan_or_address_in_a_name_is_matched(match: str) -> None:
    found = await matching(
        "firewall", match, named(f"for {match} only", SPECIFIC), named("no", SPECIFIC)
    )
    assert found == [f"for {match} only"]


async def test_a_very_long_common_route_is_never_a_stated_default_cut_short() -> None:
    long = in_every_route(interface="p" * 300, wanlink="p" * 300)
    answer = await shown("business_policy", long, long, long)
    [shared] = [
        line for line in answer.text.splitlines() if line.startswith("all [profile]")
    ]
    assert "left out)" not in shared
    assert "blank route: usual" in shared
    rows = [row for row in table(answer) if row["#"][0] != "d"]
    assert all("port ppp" in row["route"] for row in rows)


async def test_the_common_action_of_a_long_firewall_is_an_understood_one() -> None:
    odd = at("action", "allow_or_deny", value="odd")
    answer = await shown("firewall", *[odd] * 50, *[plain] * 20)
    assert "only those that are not allow" in answer.text
    assert len(table(answer)) == 50
