import asyncio
from typing import Any

import pytest
from lab_vco import LabVco
from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.observe import read_edge
from pyvelo.manage.ownership import ObjectGroupKind
from pyvelo.manage.read import Observation, read_object_group
from pyvelo.manage.read import read_edge as edge_document
from pyvelo.manage.snapshot import EdgeWire
from pyvelo.view import Answer
from view_helpers import LONGEST, STACK, lab, opened, with_edges

HEAD = "tenant example  release 7.0.1.2  read 22:57:10 UTC"
RULE = "  1 block-x: to group ut1-dc-servers -> deny [profile]"


def groups_of(answer: Answer) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    heading = ""
    for line in answer.text.splitlines()[1:]:
        if line.startswith("  "):
            found[heading].append(line)
        else:
            heading = line
            found.setdefault(heading, [])
    return found


async def asked(vco: LabVco, text: str, **given: Any) -> Answer:
    return await (await opened(vco)).find(text, **given)


async def test_a_group_is_found_with_the_rules_that_use_it() -> None:
    answer = await asked(lab(), "ut1-dc-servers")
    assert answer.text.splitlines()[0] == HEAD
    found = groups_of(answer)
    assert found["[address groups]"] == ["  ut1-dc-servers: prefixes 10.99.0.0/16"]
    where = (
        "profile ut1-spoke  section=firewall"
        "  [Global Segment] outbound, first match wins"
    )
    assert found[where] == [RULE]


async def test_an_address_is_found_in_the_vlan_that_holds_it() -> None:
    found = groups_of(await asked(lab(), "10.2.10.7"))
    assert found["edge ut1-spoke-2  section=vlans"] == [
        "  corp: vlan_id 10, addressing per_edge [profile]; address 10.2.10.1/24 [edge]"
    ]
    assert not any("ut1-spoke-1" in where for where in found)


async def test_an_address_in_a_group_leads_to_the_rules_that_use_the_group() -> None:
    answer = await asked(lab(), "10.99.4.4")
    assert "  ut1-dc-servers: prefixes 10.99.0.0/16" in answer.text
    assert RULE in answer.text.splitlines()


async def test_a_prefix_matches_those_inside_it_and_those_around_it() -> None:
    inside = await asked(lab(), "10.2.0.0/16")
    assert "  corp: " in inside.text
    assert "  guest: " in inside.text
    around = await asked(lab(), "10.2.10.128/25")
    assert "  corp: " in around.text
    assert "  guest: " not in around.text


async def test_an_address_says_that_rules_for_any_address_are_left_out() -> None:
    assert (
        "rules that match any address are not listed"
        in (await asked(lab(), "10.2.10.7")).text
    )
    assert "any address" not in (await asked(lab(), "corp")).text


async def test_a_rule_that_cannot_be_read_is_still_found_by_its_group() -> None:
    def odd(modules: Any) -> None:
        rule = modules["firewall"]["data"]["segments"][0]["outbound"][0]
        rule["match"]["dscp"] = 46

    answer = await asked(lab(profile=odd), "ut1-dc-servers")
    assert "  1 block-x: cannot be shown: " in answer.text
    held = {one.where: one.reason for one in answer.unseen if one.kind == "held"}
    assert "were not searched" in held["profile ut1-spoke"]
    assert "profile ut1-hub" not in held


async def test_names_and_applications_are_found_in_any_case() -> None:
    names = groups_of(await asked(lab(), "UT1-SPOKE"))
    assert names["[profiles]"] == ["  ut1-spoke"]
    assert names["[edges]"] == [
        "  ut1-spoke-1: profile ut1-spoke, model edge6X0",
        "  ut1-spoke-2: profile ut1-spoke, model edge6X0",
    ]
    salesforce = groups_of(await asked(lab(), "salesforce"))
    assert salesforce["[applications]"] == [
        "  Salesforce: category Business Application"
    ]
    assert any(
        "section=business_policy" in where and "critical-app" in lines[0]
        for where, lines in salesforce.items()
    )


async def test_a_profile_line_is_given_once_and_not_for_each_edge() -> None:
    answer = await asked(lab(), "block-x")
    assert answer.text.count("block-x") == 1
    assert not any(where.startswith("edge ") for where in groups_of(answer))


async def test_an_edges_own_line_is_given_for_the_edge() -> None:
    def add(modules: Any) -> None:
        modules["deviceSettings"]["data"]["segments"][0]["routes"]["static"] = [
            {"destination": "10.50.0.0", "cidrPrefix": "16", "gateway": "10.2.10.9"}
        ]

    found = groups_of(await asked(lab(edge=add), "10.50.1.1"))
    assert found["edge ut1-spoke-2  section=routing  [Global Segment]"] == [
        "  static route: 10.50.0.0/16 via 10.2.10.9 [edge]"
    ]


async def test_nothing_found_says_what_was_searched() -> None:
    answer = await asked(lab(), "no-such-thing")
    assert "nothing found in 2 profiles and 3 edges" in answer.text


async def test_a_second_search_reads_nothing_again() -> None:
    vco = lab()
    view = await opened(vco)
    await view.find("corp")
    calls = len(vco.calls)
    assert calls == 9 + 2 + 3
    await view.find("guest")
    assert len(vco.calls) == calls


async def test_a_second_search_reads_no_document_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    documents: list[str] = []

    def counted(wire: EdgeWire, names: Names) -> Observation:
        documents.append(str(wire.record["name"]))
        return edge_document(wire, names)

    monkeypatch.setattr("pyvelo.view.layers.read_edge", counted)
    view = await opened(lab())
    first = await view.find("corp")
    assert len(documents) == 3
    assert await view.find("corp") == first
    await view.find("10.2.10.7")
    await view.edge("ut1-spoke-2")
    assert len(documents) == 3


async def test_a_second_search_reads_no_group_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    groups: list[ObjectGroupKind] = []

    def counted(kind: ObjectGroupKind, row: dict[str, Json], names: Names) -> Any:
        groups.append(kind)
        return read_object_group(kind, row, names)

    monkeypatch.setattr("pyvelo.view.search.read_object_group", counted)
    view = await opened(lab())
    first = await view.find("ut1-dc-servers")
    read = len(groups)
    assert read > 0
    assert await view.find("ut1-dc-servers") == first
    assert len(groups) == read


async def test_a_group_that_cannot_be_read_is_said_not_to_be_searched() -> None:
    vco = lab()
    [group] = [row for row in vco.groups if row["name"] == "ut1-dc-servers"]
    group["data"] = [{"ip": "10.99.0.0", "mask": "no mask", "rule_type": "prefix"}]
    answer = await asked(vco, "ut1-dc-servers")
    assert "  ut1-dc-servers: cannot be shown: " in answer.text
    held = {one.where: one.reason for one in answer.unseen if one.kind == "held"}
    assert "were not searched" in held["groups"]


async def test_a_failed_edge_is_unseen_and_the_search_goes_on() -> None:
    vco = lab()
    vco.failing.add((STACK, 7591))
    answer = await asked(vco, "10.2.10.7")
    assert "edge ut1-spoke-2  section=vlans" in answer.text
    [failed] = [one for one in answer.unseen if one.kind == "failed"]
    assert failed.where == "edge ut1-spoke-1"
    assert "read failed: edge ut1-spoke-1: " in answer.text


async def test_over_fifty_unread_edges_are_left_out_and_offered() -> None:
    vco = with_edges(lab(), 60)
    answer = await asked(vco, "10.2.10.7")
    assert vco.count(STACK) == 0
    assert "63 edges: not read" in answer.text
    assert "all_edges=True" in answer.text
    assert "section=vlans" not in answer.text


async def test_all_edges_are_read_when_asked_for() -> None:
    vco = with_edges(lab(), 60)
    view = await opened(vco)
    answer = await view.find("10.2.10.7", all_edges=True)
    assert vco.count(STACK) == 63
    assert len(answer.text) <= LONGEST
    assert answer.truncated
    assert "Next: text=10.2.10.7 all_edges=True offset=" in answer.text
    assert "not read" not in answer.text


async def test_edges_already_read_are_searched_however_many_are_not() -> None:
    vco = with_edges(lab(), 60)
    view = await opened(vco)
    await view.edge("ut1-spoke-2")
    answer = await view.find("10.2.10.7")
    assert "edge ut1-spoke-2  section=vlans" in answer.text
    assert vco.count(STACK) == 1


async def test_at_most_eight_edges_are_read_at_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    running, most = 0, 0

    async def counted(*given: Any) -> Any:
        nonlocal running, most
        running += 1
        most = max(most, running)
        await asyncio.sleep(0.001)
        try:
            return await read_edge(*given)
        finally:
            running -= 1

    monkeypatch.setattr("pyvelo.view.tenant.read_edge", counted)
    await asked(with_edges(lab(), 40), "corp")
    assert most == 8


async def test_an_empty_search_is_refused() -> None:
    with pytest.raises(ValueError, match="text"):
        await asked(lab(), "  ")


async def test_no_search_gives_a_secret_back() -> None:
    def add(modules: Any) -> None:
        modules["deviceSettings"]["data"]["segments"][0]["snmp"] = {
            "snmpv2c": {"enabled": True, "community": "public"}
        }

    answer = await asked(lab(edge=add, profile=add), "public")
    assert "SNMP" not in answer.text


async def test_an_address_late_in_a_long_group_is_found() -> None:
    vco = lab()
    [group] = [row for row in vco.groups if row["name"] == "ut1-dc-servers"]
    group["data"] = [
        {"ip": f"10.100.{n}.0", "mask": "255.255.255.0", "rule_type": "prefix"}
        for n in range(120)
    ]
    answer = await asked(vco, "10.100.70.4")
    assert "[address groups]" in groups_of(answer)
    assert RULE in answer.text.splitlines()


async def test_a_word_late_in_a_long_comment_is_found() -> None:
    def add(modules: Any) -> None:
        rule = modules["firewall"]["data"]["segments"][0]["outbound"][0]
        rule["comments"] = [
            {
                "author": "author@example.invalid",
                "date": "2026-12-19T16:40:45.883Z",
                "message": f"{'word ' * 25}CHG-4711{' word' * 20}",
            }
        ]

    assert "block-x" in (await asked(lab(profile=add), "chg-4711")).text


async def test_a_bgp_neighbor_is_found_by_its_address() -> None:
    answer = await asked(LabVco("05-hub-edge-ge4-bgp"), "192.0.2.1")
    assert "  BGP neighbor 192.0.2.1: " in answer.text


async def test_a_name_with_a_quote_is_found_as_it_is_written() -> None:
    def rename(modules: Any) -> None:
        rule = modules["firewall"]["data"]["segments"][0]["outbound"][0]
        rule["name"] = 'Block "bad" C:\\x'

    answer = await asked(lab(profile=rename), 'block "bad" c:\\x')
    assert "-> deny [profile]" in answer.text


async def test_every_search_says_which_settings_it_leaves_out() -> None:
    answer = await asked(lab(), "no-such-thing")
    [gap] = [one for one in answer.unseen if one.kind == "not_covered"]
    assert all(what in gap.where for what in ("NAT", "DNS", "inbound rules"))
    assert "not searched" in gap.reason
    assert gap.where in answer.text


async def test_edges_that_failed_are_not_counted_as_searched() -> None:
    vco = lab()
    vco.failing.add((STACK, 7591))
    answer = await asked(vco, "no-such-thing")
    assert "nothing found in 2 profiles and 2 edges" in answer.text


async def test_a_segment_is_found_by_its_name_in_each_section_that_has_it() -> None:
    found = groups_of(await asked(lab(), "global segment"))
    assert "profile ut1-spoke  section=vpn  [Global Segment]" in found
    assert any("section=firewall  [Global Segment]" in where for where in found)
