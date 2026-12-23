import re
from ipaddress import ip_network
from typing import Any, Final

import pytest
from lab_vco import LabVco
from pyvelo.view import Answer, RuleEnd, TenantView, VlanEnd
from test_view_partial_rules import (  # pyright: ignore[reportImplicitRelativeImport] (pytest puts this directory on the path)
    Change,
    at,
    both,
    rule,
    vco_with,
)
from test_view_rule_table import (  # pyright: ignore[reportImplicitRelativeImport] (pytest puts this directory on the path)
    denied,
    group_row,
    named,
    table,
)
from view_helpers import LONGEST, lab, opened

VLAN_20: Final = VlanEnd(20)
ONE: Final = ip_network("10.7.3.4/32")
V6: Final = ip_network("2001:db8::1/128")
MASK_16: Final = "255.255.0.0"


def source(ip: str, mask: str = "255.255.255.255") -> Change:
    return both(at("match", "sip", value=ip), at("match", "ssm", value=mask))


def target(ip: str, mask: str = "255.255.255.255") -> Change:
    return both(at("match", "dip", value=ip), at("match", "dsm", value=mask))


def vlan(number: Any) -> Change:
    return at("match", "svlan", value=number)


def source_group(name: str) -> Change:
    return at("match", "sAddressGroup", value=f"id-{name}")


def entry(ip: str, mask: str) -> dict[str, str]:
    return {"ip": ip, "mask": mask, "rule_type": "prefix"}


GROUPS: Final[dict[str, list[dict[str, str]]]] = {
    "wide": [entry("10.0.0.0", "255.0.0.0")],
    "open": [entry("10.0.0.0", "255.0.0.0"), entry("0.0.0.0", "0.0.0.0")],
    "halves": [entry("0.0.0.0", "128.0.0.0"), entry("128.0.0.0", "128.0.0.0")],
    "far": [entry("198.51.100.0", "255.255.255.0")],
    "names": [{"domain": "login.example.com"}],
    "mixed": [entry("10.7.0.0", MASK_16), {"odd": "x"}],
    "odd": [{"odd": "x"}],
    "empty": [],
}


def with_rules(*changes: Change, section: str = "firewall") -> LabVco:
    vco = vco_with(section, *(rule(section, change) for change in changes))
    vco.groups += [
        group_row(name, f"id-{name}", "address_group", data)
        for name, data in GROUPS.items()
    ]
    return vco


def with_vlan_20(vco: LabVco, address: str | None, **more: Any) -> LabVco:
    modules: Any = vco.edges["ut1-spoke-2"]["modules"]
    rows = modules["deviceSettings"]["data"]["lan"]["networks"]
    pattern = {**rows[0], **more}
    ip, _, length = (address or "").partition("/")
    rows[:] = [row for row in rows if row["vlanId"] != 20]
    rows.append(
        pattern
        | {
            "vlanId": 20,
            "name": "made-up",
            "cidrIp": ip or None,
            "cidrPrefix": int(length) if length else None,
        }
    )
    return vco


async def ask(vco: LabVco, *, edge: bool = False, **asked: Any) -> Answer:
    view = await opened(vco)
    section = asked.pop("section", "firewall")
    if edge:
        return await view.rules("edge", "ut1-spoke-2", section, **asked)
    return await view.rules("profile", "ut1-spoke", section, **asked)


def found(answer: Answer) -> dict[str, bool]:
    if "\n#|" not in answer.text:
        return {}
    unsure = re.findall(r"^d?\d+(~?)\|", answer.text, re.MULTILINE)
    unmarked = re.sub(r"^(d?\d+)~\|", r"\1|", answer.text, flags=re.MULTILINE)
    rows = table(Answer(unmarked, truncated=False, unseen=()))
    return {
        re.sub(r" !\d*$", "", row["name"]): bool(mark)
        for row, mark in zip(rows, unsure, strict=True)
        if row["#"][0] != "d"
    }


MIXED: Final = (
    named("any-any", denied),
    named("to-one", target("192.0.2.10")),
    named("vlan-20", vlan(20)),
    named("vlan-200", vlan(200)),
    named("VLAN 20", vlan(30)),
    named("odd-vlan", vlan("odd")),
    named("odd-key", at("match", "zone", value=5)),
    named("odd-protocol", at("match", "proto", value="odd")),
    named("net", source("10.7.0.0", MASK_16)),
    named("small-net", source("10.7.3.0", "255.255.255.0")),
    named("far-net", source("198.51.100.0", "255.255.255.0")),
    named("all-net", source("0.0.0.0", "0.0.0.0")),
    named("odd-net", source("junk")),
    named("scattered", source("10.0.3.4", "255.0.255.255")),
    *(named(f"group-{name}", source_group(name)) for name in GROUPS),
    named("port", at("match", "sInterface", value="GE3")),
    named(
        "ipv6",
        at("match", "ipVersion", value="IPv6"),
        at("match", "sipV6", value="any"),
        at("match", "dipV6", value="any"),
    ),
)

COULD: Final[dict[str, tuple[RuleEnd, set[str], set[str]]]] = {
    "a VLAN": (
        VLAN_20,
        {"vlan-200", "VLAN 20"},
        {
            *("odd-vlan", "odd-key", "net", "small-net", "far-net", "odd-net"),
            *("scattered", "group-wide", "group-far", "group-names", "group-mixed"),
            *("group-odd", "group-empty", "port"),
        },
    ),
    "an address": (
        ONE,
        {"far-net", "group-far", "ipv6"},
        {
            *("vlan-20", "vlan-200", "VLAN 20", "odd-vlan", "odd-key", "odd-net"),
            *("group-names", "group-odd", "group-empty", "port"),
        },
    ),
    "a prefix": (
        ip_network("10.7.0.0/16"),
        {"far-net", "group-far", "ipv6"},
        {
            *("vlan-20", "vlan-200", "VLAN 20", "odd-vlan", "odd-key", "odd-net"),
            *("small-net", "scattered"),
            *("group-names", "group-odd", "group-empty", "port"),
        },
    ),
}
NAMING: Final[dict[str, tuple[RuleEnd, set[str], str]]] = {
    "a VLAN": (VLAN_20, {"vlan-20"}, "3 more have a condition not understood"),
    "an address": (
        ONE,
        {"net", "small-net", "scattered", "group-wide", "group-mixed"},
        "5 more have a condition not understood",
    ),
    "a prefix": (
        ip_network("10.7.0.0/16"),
        {"net", "group-wide", "group-mixed"},
        "2 more cover part of it; 5 more have a condition not understood",
    ),
}


@pytest.mark.parametrize("case", COULD)
async def test_every_rule_that_could_apply_is_kept_and_marked_if_unsure(
    case: str,
) -> None:
    end, out, unsure = COULD[case]
    answer = await ask(with_rules(*MIXED), source=end)
    kept = found(answer)
    names = {re.sub(r" !\d*$", "", row["name"]) for row in table_of(MIXED)}
    assert names - set(kept) == out
    assert {name for name, marked in kept.items() if marked} == unsure
    assert f"{len(kept)} of {len(MIXED)} could apply from " in answer.text
    assert "; rules open to any are included" in answer.text
    assert sum(line.startswith("~") for line in answer.text.splitlines()) == 1


def table_of(changes: tuple[Change, ...]) -> list[dict[str, Any]]:
    return [rule("firewall", change) for change in changes]


@pytest.mark.parametrize("case", NAMING)
async def test_strict_keeps_only_the_rules_that_name_the_end(case: str) -> None:
    end, expected, counted = NAMING[case]
    answer = await ask(with_rules(*MIXED), source=end, strict=True)
    assert found(answer) == dict.fromkeys(expected, False)
    [line] = [n for n in answer.text.splitlines() if re.match(r"\d+ of \d+ names? ", n)]
    assert line.startswith(f"{len(expected)} of {len(MIXED)} name")
    assert "; rules open to any are left out" in line
    assert line.endswith(counted)


ENDS: Final[tuple[RuleEnd, ...]] = (
    VLAN_20,
    VlanEnd(200),
    ONE,
    V6,
    *map(
        ip_network,
        ("10.7.0.0/16", "10.0.0.0/8", "0.0.0.0/0", "::/0", "192.0.2.0/24"),
    ),
)


@pytest.mark.parametrize("end", ENDS, ids=str)
@pytest.mark.parametrize("side", ["source", "destination", "either_side"])
@pytest.mark.parametrize("edge", [False, True])
async def test_a_strict_answer_is_part_of_the_one_that_is_not(
    end: RuleEnd, side: str, *, edge: bool
) -> None:
    vco = with_vlan_20(with_rules(*MIXED), "10.7.3.1/24")
    wide = found(await ask(vco, edge=edge, **{side: end}))
    strict = found(await ask(vco, edge=edge, **{side: end}, strict=True))
    assert set(strict) <= set(wide)


VERSION_CASES: Final[dict[str, tuple[Change, RuleEnd, bool | None]]] = {
    "any in IPv6 only": (
        both(
            source("192.0.2.1"),
            at("match", "ipVersion", value="IPv4v6"),
            at("match", "sipV6", value="any"),
        ),
        V6,
        False,
    ),
    "an IPv4 rule": (at("match", "sipV6", value="any"), V6, None),
    "IPv6 not stated": (
        both(source("192.0.2.1"), at("match", "ipVersion", value="IPv4v6")),
        V6,
        True,
    ),
    "before NAT": (
        both(source("192.0.2.1"), at("match", "sip_prenat_enabled", value=1)),
        ONE,
        True,
    ),
}


@pytest.mark.parametrize("case", VERSION_CASES)
async def test_the_ip_version_and_nat_of_a_side_are_heeded(case: str) -> None:
    change, end, marked = VERSION_CASES[case]
    kept = found(await ask(with_rules(named("it", change)), source=end))
    assert kept == ({} if marked is None else {"it": marked})


LIMITED: Final = (
    named("in-group", source_group("wide")),
    named("out-group", source_group("far")),
    named("in-part", source("10.7.3.0", "255.255.255.128")),
    named("both-in", vlan(20), source("10.7.3.0", "255.255.255.0")),
    named("both-out", vlan(20), source("198.51.100.1")),
)


@pytest.mark.parametrize(
    ("address", "edge", "kept"),
    [
        (
            "10.7.3.1/24",
            True,
            {"in-group": False, "in-part": True, "both-in": False},
        ),
        (None, True, dict.fromkeys(("in-group", "out-group", "in-part"), True)),
        ("10.7.3.1/24", False, dict.fromkeys(("in-group", "out-group"), True)),
    ],
)
async def test_only_a_vlan_subnet_that_is_known_settles_a_rule(
    address: str | None, *, edge: bool, kept: dict[str, bool]
) -> None:
    vco = with_vlan_20(with_rules(*LIMITED), address)
    answer = found(await ask(vco, edge=edge, source=VLAN_20))
    if address is None or not edge:
        kept = dict.fromkeys(("in-group", "out-group", "in-part"), True)
        kept |= {"both-in": True, "both-out": True}
    assert answer == kept


async def test_a_group_can_win_over_the_vlan_and_address_beside_it() -> None:
    changes = (
        named("vlan", vlan(30), source_group("wide")),
        named("address", source("192.0.2.1"), source_group("wide")),
        named("outside", source("10.7.3.4"), source_group("far")),
    )
    vco = with_rules(*changes)
    assert found(await ask(vco, source=ONE)) == {"vlan": True, "address": True}
    assert found(await ask(vco, source=VLAN_20))["vlan"]
    strict = found(await ask(vco, source=ONE, strict=True))
    assert list(strict) == ["vlan", "address"]


async def test_what_has_no_address_to_compare_is_kept_but_never_named() -> None:
    wildcard = {"ip": "10.7.0.0", "mask": "0.0.255.255", "rule_type": "wildcard"}
    vco = with_rules(
        named("site", at("match", "dip", value="dc:made-up")),
        named("wild", at("match", "dAddressGroup", value="id-wild")),
        named("gone", at("match", "dAddressGroup", value="id-gone")),
        named("blank", at("match", "dAddressGroup", value="")),
    )
    vco.groups.append(group_row("wild", "id-wild", "address_group", [wildcard]))
    kept = found(await ask(vco, destination=ONE))
    assert kept == dict.fromkeys(("site", "wild", "gone", "blank"), True)
    strict = await ask(vco, destination=ONE, strict=True)
    assert found(strict) == {}
    assert "3 more have a condition not understood" in strict.text


FAR_24: Final = source("198.51.100.0", "255.255.255.0")
NEAR_16: Final = source("10.7.0.0", MASK_16)
UNSETTLED: Final[dict[str, Change]] = {
    "wildcard mask stored as typed": both(
        source("10.7.3.4", "0.0.255.255"),
        at("match", "s_rule_type", value="wildcard"),
    ),
    "odd mask type": both(FAR_24, at("match", "s_rule_type", value="odd")),
    "odd mask type that holds it": both(
        NEAR_16, at("match", "s_rule_type", value="odd")
    ),
    "odd group entry": source_group("odd-type"),
    "group entry with a domain too": source_group("both-kinds"),
    "group that is a number": both(FAR_24, at("match", "sAddressGroup", value=5)),
    "group before NAT": both(
        source_group("far"), at("match", "sip_prenat_enabled", value=1)
    ),
}


@pytest.mark.parametrize("case", UNSETTLED)
async def test_what_cannot_be_read_for_certain_settles_nothing(case: str) -> None:
    vco = with_rules(named("it", UNSETTLED[case]))
    odd = entry("198.51.100.0", "255.255.255.0")
    vco.groups += [
        group_row("t", "id-odd-type", "address_group", [odd | {"rule_type": "odd"}]),
        group_row("b", "id-both-kinds", "address_group", [odd | {"domain": "a.b"}]),
    ]
    assert found(await ask(vco, source=ONE)) == {"it": True}
    assert found(await ask(vco, source=ONE, strict=True)) == {}


async def test_a_group_entry_typed_as_a_wildcard_is_stored_as_a_netmask() -> None:
    typed = {"ip": "10.7.0.0", "mask": MASK_16, "rule_type": "wildcard"}
    vco = with_rules(named("it", source_group("typed")))
    vco.groups.append(group_row("typed", "id-typed", "address_group", [typed]))
    assert found(await ask(vco, source=ONE, strict=True)) == {"it": False}
    assert found(await ask(vco, source=ip_network("10.8.0.1/32"))) == {}


@pytest.mark.parametrize("section", ["firewall", "business_policy"])
async def test_a_rules_wildcard_mask_is_stored_as_a_netmask(section: str) -> None:
    stored = both(NEAR_16, at("match", "s_rule_type", value="wildcard"))
    vco = with_rules(named("it", stored), section=section)
    strict = await ask(vco, section=section, source=ONE, strict=True)
    assert found(strict) == {"it": False}
    assert "10.7.0.0 wildcard mask 0.0.255.255" in strict.text
    far = await ask(vco, section=section, source=ip_network("10.8.0.1/32"))
    assert "it" not in found(far)
    view = await opened(vco)
    assert "wildcard mask 0.0.255.255" in (await view.find("10.7.9.1")).text
    assert "wildcard mask" not in (await view.find("10.8.0.1")).text


async def test_a_vlan_before_nat_is_not_settled_by_its_subnet() -> None:
    before = both(vlan(20), at("match", "sip_prenat_enabled", value=1))
    vco = with_vlan_20(with_rules(named("it", before)), "10.7.3.1/24")
    end = ip_network("192.0.2.1/32")
    assert found(await ask(vco, edge=True, source=end)) == {"it": True}
    assert found(await ask(vco, edge=True, source=VlanEnd(30))) == {}


async def test_rules_of_a_segment_an_edges_vlan_is_not_in_cannot_apply() -> None:
    vco = with_vlan_20(with_rules(named("own-any"), named("own", vlan(20))), None)
    modules: Any = vco.profiles["ut1-spoke"]["modules"]
    guest = {"name": "guest", "segmentId": 77, "type": "REGULAR"}
    others = [rule("firewall", named("guest-any")), rule("firewall", vlan(20))]
    modules["firewall"]["data"]["segments"].append(
        {"segment": guest, "outbound": others}
    )
    assert list(found(await ask(vco, edge=True, source=VLAN_20))) == ["own-any", "own"]
    assert list(found(await ask(vco, edge=True, source=VLAN_20, strict=True))) == [
        "own"
    ]
    everywhere = await ask(vco, source=VLAN_20)
    assert list(found(everywhere)) == ["own-any", "own", "guest-any", "example"]


async def test_an_address_is_unsure_for_a_vlan_the_segment_does_not_have() -> None:
    vco = with_vlan_20(with_rules(named("own")), "10.7.3.1/24")
    modules: Any = vco.profiles["ut1-spoke"]["modules"]
    guest = {"name": "guest", "segmentId": 77, "type": "REGULAR"}
    modules["firewall"]["data"]["segments"].append(
        {"segment": guest, "outbound": [rule("firewall", named("it", vlan(20)))]}
    )
    assert found(await ask(vco, edge=True, source=ONE)) == {"own": False, "it": True}


@pytest.mark.parametrize(
    "more", [{"secondaryIp": ["198.51.100.1/24"]}, {"secondaryIp": 5}, {"disableV4": 1}]
)
async def test_a_vlan_whose_subnets_are_not_certain_settles_nothing(more: Any) -> None:
    vco = with_vlan_20(with_rules(*LIMITED), "10.7.3.1/24", **more)
    kept = found(await ask(vco, edge=True, source=VLAN_20))
    assert kept["in-group"]
    assert kept["out-group"]


async def test_an_odd_field_that_may_limit_a_side_makes_it_unsure() -> None:
    policy = with_rules(
        named("it", at("action", "routeType", value="odd")), section="business_policy"
    )
    answer = await ask(policy, section="business_policy", destination=ONE)
    assert found(answer) == {"it": True}
    typed = both(at("match", "dvlan", value=20), at("match", "vlan_type", value="odd"))
    kept = found(await ask(with_rules(named("it", typed)), destination=VLAN_20))
    assert kept == {"it": True}


async def test_text_with_an_end_says_what_unclear_rules_it_leaves_out() -> None:
    odd = named("b", at("match", "zone", value=5))
    answer = await ask(with_rules(named("alpha"), odd), text="alpha", source=ONE)
    assert "1 rule not listed is only partly understood" in answer.text


async def test_a_second_subnet_of_a_vlan_counts() -> None:
    second = [{"addressing": {"cidrIp": "198.51.100.1", "cidrPrefix": 24}}]
    vco = with_vlan_20(with_rules(*LIMITED), "10.7.3.1/24", secondaryIp=second)
    kept = found(await ask(vco, edge=True, source=VLAN_20))
    assert kept["out-group"]
    odd = with_vlan_20(with_rules(*LIMITED), "10.7.3.1/24", secondaryIp=[{"odd": 1}])
    assert found(await ask(odd, edge=True, source=VLAN_20))["out-group"]


async def test_an_address_outside_the_vlan_of_a_rule_leaves_it_out() -> None:
    vco = with_vlan_20(with_rules(named("v", vlan(20))), "10.7.3.1/24")
    assert found(await ask(vco, edge=True, source=ONE)) == {"v": False}
    elsewhere = ip_network("192.0.2.1/32")
    assert found(await ask(vco, edge=True, source=elsewhere)) == {}
    assert found(await ask(vco, edge=True, source=V6)) == {}
    assert found(await ask(vco, source=elsewhere)) == {"v": True}


@pytest.mark.parametrize("strict", [False, True])
async def test_both_ends_have_to_pass(*, strict: bool) -> None:
    changes = (
        named("both", vlan(20), target("192.0.2.10")),
        named("other-target", vlan(20), target("192.0.2.11")),
        named("other-source", vlan(30), target("192.0.2.10")),
    )
    end = ip_network("192.0.2.10/32")
    answer = await ask(
        with_rules(*changes), source=VLAN_20, destination=end, strict=strict
    )
    assert found(answer) == {"both": False}
    words = (
        "1 of 3 names VLAN 20 as source and 192.0.2.10 as destination"
        if strict
        else "1 of 3 could apply from VLAN 20 to 192.0.2.10"
    )
    assert words in answer.text


async def test_either_side_is_enough_for_either_side() -> None:
    changes = (
        named("from", source("10.7.0.0", MASK_16), target("192.0.2.1")),
        named("to", source("192.0.2.1"), target("10.7.0.0", MASK_16)),
        named("neither", source("192.0.2.1"), target("192.0.2.2")),
    )
    for strict in (False, True):
        answer = await ask(with_rules(*changes), either_side=ONE, strict=strict)
        assert list(found(answer)) == ["from", "to"]
        words = "name 10.7.3.4 on either side" if strict else "to or from 10.7.3.4"
        assert words in answer.text


async def test_text_is_only_text() -> None:
    commented = at("comments", value=[{"message": "asked for by the DC team"}])
    vco = with_rules(*MIXED, named("noted", commented))
    assert list(found(await ask(vco, text="vlan 20"))) == [
        *("vlan-20", "vlan-200", "VLAN 20")
    ]
    assert list(found(await ask(vco, text="10.7.3.4"))) == []
    assert list(found(await ask(vco, text="GROUP-FAR"))) == ["group-far"]
    assert list(found(await ask(vco, text="the dc TEAM"))) == ["noted"]
    assert list(found(await ask(vco, text="deny"))) == ["any-any"]
    both_filters = await ask(vco, text="group", source=VLAN_20, strict=True)
    assert found(both_filters) == {}
    assert "hold group" in both_filters.text


async def test_the_place_a_default_policy_rule_is_for_makes_it_unsure() -> None:
    answer = await ask(lab(), section="business_policy", destination=ONE)
    lines = answer.text.splitlines()
    assert [n.split("|")[0] for n in lines if n.startswith("d")] == [
        *("d1~", "d2~", "d3", "d4")
    ]


async def refused(view: TenantView, words: str, **asked: Any) -> None:
    with pytest.raises(ValueError, match=words):
        await view.rules("profile", "ut1-spoke", "firewall", **asked)


async def test_what_cannot_be_asked_is_refused_by_name() -> None:
    view = await opened(lab())
    await refused(view, r"either_side.*source", either_side=ONE, source=ONE)
    await refused(view, r"either_side.*destination", either_side=ONE, destination=ONE)
    await refused(view, r"source and destination.*IP", source=ONE, destination=V6)
    await refused(view, "strict needs source", strict=True)
    await refused(view, "strict needs source", strict=True, text="x")
    await refused(view, "text is empty", text=" ")
    for number in (0, 4095, -1):
        with pytest.raises(ValueError, match=f"number is {number}; give 1 to 4094"):
            VlanEnd(number)
    wrong: Any = "vlans"
    with pytest.raises(ValueError, match=r"section.*firewall, business_policy"):
        await view.rules("profile", "ut1-spoke", wrong)
    with pytest.raises(ValueError, match=r"kind.*edge, profile"):
        await view.rules(wrong, "ut1-spoke", "firewall")


@pytest.mark.parametrize("section", ["firewall", "business_policy"])
async def test_the_rules_have_a_method_of_their_own(section: Any) -> None:
    view = await opened(lab())
    for asking in (view.edge("ut1-spoke-2", section), view.profile("x", section)):
        with pytest.raises(ValueError, match=rf"{section}.*rules\(\)"):
            await asking
    assert "rules() lists" in (await view.edge("ut1-spoke-2")).text


@pytest.mark.parametrize("strict", [False, True])
async def test_each_rule_that_passes_is_on_one_page(*, strict: bool) -> None:
    changes = [
        named(f"r{n:03}", vlan(20 if n % 2 else 30), at("match", "sInterface", value=x))
        for n in range(1, 401)
        for x in ("GE3",)
    ]
    view = await opened(with_rules(*changes))
    offset, names = 0, list[str]()
    while True:
        answer = await view.rules(
            "profile", "ut1-spoke", "firewall", offset, source=VLAN_20, strict=strict
        )
        assert len(answer.text) <= LONGEST
        names += found(answer)
        if not answer.truncated:
            break
        assert re.search(r"Next: the same arguments with offset=\d+$", answer.text)
        offset = int(answer.text.rpartition("=")[2])
    assert names == [f"r{n:03}" for n in range(1, 401, 2)]
