from dataclasses import replace
from pathlib import Path, PurePosixPath
from typing import Final, get_args

import pytest
from config_strategies import Drawn, documents, targets
from drawn_documents import as_documents
from hypothesis import given
from pyvelo.manage.load import load_documents
from pyvelo.manage.markers import references
from pyvelo.manage.model import ResourceKey, Target
from pyvelo.manage.model.target import ListName
from pyvelo.manage.problems import DocumentError, Problem
from pyvelo.manage.validate import check, dangling, validate
from schedule_helpers import copy_hub_and_spokes, drop, edit, write

SPOKE_1 = PurePosixPath("edges/ut1-spoke-1.yaml")
SPOKE_2 = PurePosixPath("edges/ut1-spoke-2.yaml")
SPOKE = PurePosixPath("profiles/ut1-spoke.yaml")
HUB = PurePosixPath("profiles/ut1-hub.yaml")
HUB_1 = PurePosixPath("edges/ut1-hub-1.yaml")
TARGET = PurePosixPath("target.yaml")
LISTS = get_args(ListName.__value__)


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return copy_hub_and_spokes(tmp_path)


def list_objects(root: Path, name: str, field: str, names: str) -> None:
    with (root / TARGET).open("a") as file:
        _ = file.write(f"{name}:\n  {field}: [{names}]\n")


def found(root: Path) -> tuple[Problem, ...]:
    return validate(load_documents(root))


def test_hub_and_spokes_is_valid(root: Path) -> None:
    docs = load_documents(root)
    assert validate(docs) == ()
    assert check(docs) is docs


def test_references_of_a_profile(root: Path) -> None:
    docs = load_documents(root)
    assert references(docs.profiles["ut1-spoke"]) == {
        ResourceKey("AddressGroup", "ut1-dc-servers"),
        ResourceKey("Edge", "ut1-hub-1"),
    }
    assert references(docs.profiles["ut1-hub"]) == frozenset()


def test_references_of_an_edge(root: Path) -> None:
    docs = load_documents(root)
    assert references(docs.edges["ut1-spoke-1"]) == {
        ResourceKey("Profile", "ut1-spoke")
    }


def test_dangling_ignores_completeness(root: Path) -> None:
    edit(root, SPOKE_2, "  20: {address: 10.2.20.1/24}\n", "")
    docs = load_documents(root)
    assert dangling(docs) == ()
    assert len(validate(docs)) == 1


def test_unknown_hub_is_reported_where_it_is_named(root: Path) -> None:
    edit(root, SPOKE, "hubs: [ut1-hub-1]", "hubs: [ut1-hub-9]")
    [problem] = dangling(load_documents(root))
    assert problem.file == SPOKE
    assert problem.location == 'segments["Global Segment"].vpn.hubs'
    assert problem.message == (
        "no Edge named ut1-hub-9; name one of: ut1-hub-1, ut1-spoke-1, ut1-spoke-2"
    )


def test_a_rule_may_name_a_domain_only_group(root: Path) -> None:
    edit(
        root,
        "objects/address-groups/ut1-dc-servers.yaml",
        "prefixes: [10.99.0.0/16]",
        "domains: [login.example.com]",
    )
    docs = load_documents(root)
    assert docs.address_groups["ut1-dc-servers"].prefixes == ()
    assert validate(docs) == ()


def test_unknown_address_group_in_a_rule(root: Path) -> None:
    edit(root, SPOKE, "address_group: ut1-dc-servers", "address_group: nope")
    [problem] = dangling(load_documents(root))
    assert problem.file == SPOKE
    assert (
        problem.location
        == 'segments["Global Segment"].firewall.block-x.match.destination.address_group'
    )
    assert problem.message == "no AddressGroup named nope; name one of: ut1-dc-servers"


def test_unknown_profile(root: Path) -> None:
    edit(root, SPOKE_2, "profile: ut1-spoke", "profile: nope")
    [problem] = found(root)
    assert problem.file == SPOKE_2
    assert problem.location == "profile"
    assert problem.message.startswith("no Profile named nope; name one of: ")


def test_edge_vlan_unknown_to_its_profile(root: Path) -> None:
    edit(root, SPOKE_2, "  20:", "  25:")
    problems = found(root)
    assert (
        Problem(
            SPOKE_2,
            "vlans",
            "25 is not one of profile ut1-spoke's vlans; name one of: 10, 20, 30",
        )
        in problems
    )


def test_dangling_profile_reports_only_the_reference(root: Path) -> None:
    edit(root, SPOKE_2, "profile: ut1-spoke", "profile: nope")
    edit(root, SPOKE_2, "  20:", "  25:")
    [problem] = found(root)
    assert problem.location == "profile"


def test_per_edge_vlan_without_an_address(root: Path) -> None:
    edit(root, SPOKE_2, "  20: {address: 10.2.20.1/24}\n", "")
    assert found(root) == (
        Problem(
            SPOKE_2,
            "vlans.20",
            "VLAN 20 (guest) is per-edge on profile ut1-spoke, and GE2 carries it;"
            " state its address (the VCO refuses the edge's settings without one)",
        ),
    )


def test_per_edge_vlan_on_no_port_without_an_address(root: Path) -> None:
    edit(root, SPOKE, "vlans: [10, 20, 30]", "vlans: [10, 30]")
    edit(root, SPOKE_2, "  20: {address: 10.2.20.1/24}\n", "")
    assert found(root) == (
        Problem(
            SPOKE_2,
            "vlans.20",
            "VLAN 20 (guest) is per-edge on profile ut1-spoke; state its address",
        ),
    )


def test_an_edge_address_may_have_its_own_prefix_length(root: Path) -> None:
    edit(root, SPOKE_1, "10.1.10.1/24", "10.1.10.1/25")
    assert found(root) == ()


@pytest.mark.parametrize(
    ("dhcp", "refused"),
    [
        ("{mode: server, lease: 24h}", ()),
        ("{mode: relay, servers: [10.0.0.67]}", ("relay",)),
        ("{mode: off}", ("off",)),
    ],
)
def test_fixed_ips_need_the_profile_vlans_dhcp_server(
    root: Path, dhcp: str, refused: tuple[str, ...]
) -> None:
    per_edge = "    addressing: {mode: per_edge}\n    advertise: true\n    dhcp: "
    edit(root, SPOKE, per_edge + "{mode: server, lease: 24h}", per_edge + dhcp)
    edit(
        root,
        SPOKE_1,
        "10: {address: 10.1.10.1/24}",
        "10: {address: 10.1.10.1/24, fixed: [{mac: 00:00:5e:00:53:01,"
        " address: 10.1.10.20}]}",
    )
    assert found(root) == tuple(
        Problem(
            SPOKE_1,
            "vlans.10.fixed",
            f"VLAN 10 (corp)'s DHCP is {mode} on profile ut1-spoke;"
            " fixed IPs need the DHCP server, so remove them",
        )
        for mode in refused
    )


def test_shared_vlan_with_an_address(root: Path) -> None:
    edit(
        root,
        SPOKE_2,
        "20: {address: 10.2.20.1/24}",
        "30: {address: 1.1.1.1/24}\n  20: {address: 10.2.20.1/24}",
    )
    assert found(root) == (
        Problem(
            SPOKE_2,
            "vlans.30",
            "VLAN 30 (voice) is shared on profile ut1-spoke; remove its address",
        ),
    )


def test_profile_without_a_section_for_the_model(root: Path) -> None:
    docs = load_documents(root)
    spoke = docs.profiles["ut1-spoke"].model_copy(update={"models": {}})
    docs = replace(docs, profiles={**docs.profiles, "ut1-spoke": spoke})
    assert Problem(
        SPOKE_2,
        "model",
        "profile ut1-spoke has no settings for edge6X0; add models.edge6X0 to it",
    ) in validate(docs)


def test_static_port_without_an_address(root: Path) -> None:
    edit(root, HUB_1, "GE4: {address: 192.0.2.2/30}", "GE4: {}")
    assert found(root) == (
        Problem(
            HUB_1,
            "interfaces.GE4",
            "GE4 is static on profile ut1-hub; state its address",
        ),
    )


def test_address_on_a_port_that_is_not_static(root: Path) -> None:
    edit(root, HUB_1, "GE1: {}", "GE1: {address: 192.0.2.6/30}")
    assert found(root) == (
        Problem(
            HUB_1,
            "interfaces.GE1.address",
            "GE1 is not static on profile ut1-hub; remove its address",
        ),
    )


def test_edges_need_no_licence(root: Path) -> None:
    edit(root, TARGET, "licence: lab-licence", "")
    assert found(root) == ()


def test_hub_whose_profile_has_vpn_off(root: Path) -> None:
    edit(root, HUB, "    vpn: {}\n", "    firewall: []\n")
    assert found(root) == (
        Problem(
            SPOKE,
            'segments["Global Segment"].vpn.hubs',
            "Edge ut1-hub-1 is a hub but its profile ut1-hub has VPN off;"
            ' add segments["Global Segment"].vpn to ut1-hub',
        ),
        Problem(
            SPOKE,
            'segments["Global Segment"].vpn.backhaul',
            "Edge ut1-hub-1 is a backhaul hub but its profile ut1-hub has VPN off;"
            ' add segments["Global Segment"].vpn to ut1-hub',
        ),
    )


def test_a_backhaul_hub_must_be_a_hub(root: Path) -> None:
    edit(root, SPOKE, "hubs: [ut1-hub-1]", "hubs: []")
    edit(root, SPOKE, "      conditional_backhaul: true\n", "")
    assert found(root) == (
        Problem(
            SPOKE,
            'segments["Global Segment"].vpn.backhaul',
            "Edge ut1-hub-1 is a backhaul hub but not a hub;"
            ' add it to segments["Global Segment"].vpn.hubs',
        ),
    )


def test_check_raises_every_problem(root: Path) -> None:
    edit(root, SPOKE_2, "  20: {address: 10.2.20.1/24}\n", "")
    docs = load_documents(root)
    with pytest.raises(DocumentError) as caught:
        check(docs)
    assert caught.value.problems == validate(docs)


@given(targets(), documents())
def test_generated_documents_are_valid(target: Target, drawn: Drawn) -> None:
    docs = as_documents(target, drawn)
    assert validate(docs) == ()


def test_profile_segment_other_than_global(root: Path) -> None:
    edit(root, HUB, "  Global Segment:\n    vpn: {}", "  Branch:\n    vpn: {}")
    assert Problem(
        HUB,
        "segments.Branch",
        "segment Branch: only Global Segment is supported in this version",
    ) in found(root)


def test_a_profile_without_the_global_segment_is_refused(root: Path) -> None:
    edit(root, HUB, "segments:\n  Global Segment:\n    vpn: {}\n", "")
    assert Problem(
        HUB,
        "segments",
        'a profile needs the Global Segment; add segments["Global Segment"]',
    ) in found(root)


def test_edge_segment_other_than_global(root: Path) -> None:
    edit(root, HUB_1, "  Global Segment:", "  Branch:")
    assert found(root) == (
        Problem(
            HUB_1,
            "segments.Branch",
            "segment Branch: only Global Segment is supported in this version",
        ),
    )


def test_vlan_segment_other_than_global(root: Path) -> None:
    edit(
        root,
        SPOKE,
        "    name: guest\n    segment: Global Segment",
        "    name: guest\n    segment: Branch",
    )
    assert found(root) == (
        Problem(
            SPOKE,
            "vlans.20.segment",
            "segment Branch: only Global Segment is supported in this version",
        ),
    )


def test_lan_port_segment_other_than_global(root: Path) -> None:
    edit(root, HUB, "true, segment: Global Segment", "true, segment: Branch")
    assert found(root) == (
        Problem(
            HUB,
            "models.edge6X0.interfaces.GE4.segment",
            "segment Branch: only Global Segment is supported in this version",
        ),
    )


def test_hub_vpn_only_in_another_segment(root: Path) -> None:
    edit(root, HUB, "  Global Segment:\n    vpn: {}", "  Branch:\n    vpn: {}")
    assert found(root) == (
        Problem(
            SPOKE,
            'segments["Global Segment"].vpn.hubs',
            "Edge ut1-hub-1 is a hub but its profile ut1-hub has VPN off;"
            ' add segments["Global Segment"].vpn to ut1-hub',
        ),
        Problem(
            SPOKE,
            'segments["Global Segment"].vpn.backhaul',
            "Edge ut1-hub-1 is a backhaul hub but its profile ut1-hub has VPN off;"
            ' add segments["Global Segment"].vpn to ut1-hub',
        ),
        Problem(
            HUB,
            "segments",
            'a profile needs the Global Segment; add segments["Global Segment"]',
        ),
        Problem(
            HUB,
            "segments.Branch",
            "segment Branch: only Global Segment is supported in this version",
        ),
    )


def test_an_edge_file_on_an_abandoned_profile_is_invalid(root: Path) -> None:
    drop(root, SPOKE)
    drop(root, SPOKE_2)
    assert Problem(
        SPOKE_1,
        "profile",
        "no Profile named ut1-spoke; name one of: ut1-hub",
    ) in validate(load_documents(root))


@pytest.mark.parametrize(
    ("field", "file"),
    [
        ("profiles", "profiles/ut1-spoke.yaml"),
        ("address_groups", "objects/address-groups/ut1-dc-servers.yaml"),
    ],
)
@pytest.mark.parametrize("name", LISTS)
def test_a_listed_object_still_in_the_files_is_a_problem(
    root: Path, name: str, field: str, file: str
) -> None:
    list_objects(root, name, field, PurePosixPath(file).stem)
    message = f"listed under {name} and still in {file}; remove one"
    assert found(root) == (Problem(TARGET, f"{name}.{field}", message),)


@pytest.mark.parametrize("name", LISTS)
def test_a_listed_name_that_matches_nothing_is_accepted(root: Path, name: str) -> None:
    list_objects(root, name, "edges", "gone-1")
    assert found(root) == ()


def test_each_object_on_both_lists_is_a_problem(root: Path) -> None:
    list_objects(root, "retire", "edges", "gone-1, gone-2, gone-3")
    list_objects(root, "stop_managing", "edges", "gone-1, gone-2")
    message = "listed under both retire and stop_managing; remove one"
    assert found(root) == tuple(
        Problem(TARGET, f"stop_managing.edges.{gone}", message)
        for gone in ("gone-1", "gone-2")
    )


RULES = 'segments["Global Segment"]'
REFERENCES = (
    ("profiles", SPOKE, (f"{SPOKE_1} profile", f"{SPOKE_2} profile")),
    (
        "edges",
        HUB_1,
        (
            f"{SPOKE} {RULES}.vpn.hubs",
            f"{SPOKE} {RULES}.vpn.backhaul",
            f"{SPOKE} {RULES}.business_policy.web.action.backhaul_hubs",
        ),
    ),
    (
        "address_groups",
        PurePosixPath("objects/address-groups/ut1-dc-servers.yaml"),
        (
            f"{SPOKE} {RULES}.firewall.block-x.match.destination.address_group",
            f"{SPOKE} {RULES}.business_policy.web.match.destination.address_group",
        ),
    ),
    (
        "service_groups",
        PurePosixPath("objects/service-groups/web.yaml"),
        (
            f"{SPOKE} {RULES}.firewall.block-x.match.destination.service_group",
            f"{SPOKE} {RULES}.business_policy.web.match.destination.service_group",
        ),
    ),
)


@pytest.mark.parametrize("name", LISTS)
@pytest.mark.parametrize(
    ("field", "file", "referrers"), REFERENCES, ids=[r[0] for r in REFERENCES]
)
def test_an_object_other_files_still_name_cannot_be_listed(
    root: Path, name: str, field: str, file: PurePosixPath, referrers: tuple[str, ...]
) -> None:
    groups = "{address_group: ut1-dc-servers, service_group: web}"
    edit(root, SPOKE, "{address_group: ut1-dc-servers}", groups)
    edit(
        root,
        SPOKE,
        "    business_policy:\n",
        "    business_policy:\n"
        "      - name: web\n"
        f"        match: {{destination: {groups}}}\n"
        "        action: {scope: internet, priority: high, routes:"
        " {internet: backhaul}, backhaul_hubs: [ut1-hub-1]}\n",
    )
    write(
        root,
        "objects/service-groups/web.yaml",
        "kind: ServiceGroup\nname: web\ntcp: [443]\n",
    )
    assert found(root) == ()
    drop(root, file)
    list_objects(root, name, field, file.stem)
    unknown = [p for p in found(root) if f"named {file.stem};" in p.message]
    assert sorted(f"{p.file} {p.location}" for p in unknown) == sorted(referrers)


GROUP_FILE = PurePosixPath("objects/address-groups/ut1-dc-servers.yaml")


def rename(root: Path, file: PurePosixPath, name: str, old: str) -> None:
    edit(root, file, f"name: {name}\n", f"name: {name}\nrenamed_from: {old}\n")


def rename_problem(file: PurePosixPath, message: str) -> Problem:
    return Problem(file, "renamed_from", message)


def test_a_valid_rename_has_no_problem(root: Path) -> None:
    rename(root, SPOKE_1, "ut1-spoke-1", "ut1-spoke-old")
    rename(root, SPOKE, "ut1-spoke", "ut1-spoke-older")
    rename(root, GROUP_FILE, "ut1-dc-servers", "ut1-dc")
    assert found(root) == ()


@pytest.mark.parametrize("name", LISTS)
def test_a_valid_rename_beside_an_unrelated_list_has_no_problem(
    root: Path, name: str
) -> None:
    rename(root, SPOKE_1, "ut1-spoke-1", "ut1-spoke-old")
    list_objects(root, name, "edges", "gone-1")
    assert found(root) == ()


def test_a_rename_from_its_own_name_is_a_problem(root: Path) -> None:
    rename(root, SPOKE_1, "ut1-spoke-1", "ut1-spoke-1")
    assert found(root) == (
        rename_problem(
            SPOKE_1, "renamed_from is the resource's own name; drop renamed_from"
        ),
    )


def test_a_rename_from_a_self_renamed_resource_is_not_a_chain(root: Path) -> None:
    rename(root, SPOKE_1, "ut1-spoke-1", "ut1-spoke-1")
    rename(root, SPOKE_2, "ut1-spoke-2", "ut1-spoke-1")
    assert found(root) == (
        rename_problem(
            SPOKE_1, "renamed_from is the resource's own name; drop renamed_from"
        ),
        rename_problem(
            SPOKE_2,
            "edges/ut1-spoke-1.yaml still states ut1-spoke-1;"
            " remove it or drop renamed_from",
        ),
    )


def test_a_rename_from_a_name_the_files_still_state_is_a_problem(root: Path) -> None:
    rename(root, SPOKE_1, "ut1-spoke-1", "ut1-spoke-2")
    assert found(root) == (
        rename_problem(
            SPOKE_1,
            "edges/ut1-spoke-2.yaml still states ut1-spoke-2;"
            " remove it or drop renamed_from",
        ),
    )


def test_two_resources_renamed_from_one_name_are_a_problem(root: Path) -> None:
    rename(root, SPOKE_1, "ut1-spoke-1", "ut1-old")
    rename(root, SPOKE_2, "ut1-spoke-2", "ut1-old")
    message = "ut1-old is renamed to both ut1-spoke-1 and ut1-spoke-2"
    assert found(root) == (
        rename_problem(SPOKE_1, message),
        rename_problem(SPOKE_2, message),
    )


def test_three_resources_renamed_from_one_name_are_listed(root: Path) -> None:
    rename(root, SPOKE_1, "ut1-spoke-1", "ut1-old")
    rename(root, SPOKE_2, "ut1-spoke-2", "ut1-old")
    rename(root, HUB_1, "ut1-hub-1", "ut1-old")
    message = "ut1-old is renamed to ut1-hub-1, ut1-spoke-1 and ut1-spoke-2"
    assert found(root) == (
        rename_problem(HUB_1, message),
        rename_problem(SPOKE_1, message),
        rename_problem(SPOKE_2, message),
    )


def test_a_chain_of_renames_is_a_problem(root: Path) -> None:
    rename(root, SPOKE_2, "ut1-spoke-2", "ut1-older")
    rename(root, SPOKE_1, "ut1-spoke-1", "ut1-spoke-2")
    assert found(root) == (
        rename_problem(
            SPOKE_1,
            "ut1-spoke-2 is itself renamed from ut1-older; rename one step per change",
        ),
    )


@pytest.mark.parametrize("name", LISTS)
def test_a_rename_from_a_listed_name_is_a_problem(root: Path, name: str) -> None:
    rename(root, SPOKE_1, "ut1-spoke-1", "ut1-old")
    list_objects(root, name, "edges", "ut1-old")
    assert found(root) == (
        rename_problem(SPOKE_1, f"ut1-old is on the {name} list; remove one"),
    )


def test_wan_link_on_a_port_that_is_not_a_routed_wan_port(root: Path) -> None:
    with (root / SPOKE_2).open("a") as file:
        file.write(
            "wan_links:\n"
            "  isp-a: {mode: public, interfaces: [GE3]}\n"
            "  isp-b: {mode: public, interfaces: [GE1, GE4], source: 192.0.2.10,"
            " next_hop: 192.0.2.1}\n"
        )
    assert found(root) == (
        Problem(
            SPOKE_2,
            "wan_links.isp-b.interfaces",
            "GE1 is not a routed wan port on profile ut1-spoke; name one of:"
            " GE3, GE4, GE5, GE6, SFP1, SFP2",
        ),
    )


def override(root: Path, file: PurePosixPath, line: str, port: str) -> None:
    edit(root, file, line, "")
    with (root / file).open("a") as stream:
        stream.write(f"overrides:\n  interfaces:\n    {port}\n")


def test_a_wan_link_follows_the_role_an_override_gives_its_port(root: Path) -> None:
    edit(root, HUB_1, "  GE3: {}\n", "")
    override(
        root,
        HUB_1,
        "  GE4: {address: 192.0.2.2/30}\n",
        "GE4: {mode: wan, addressing: dhcp, advertise: false}\n"
        "    GE3: {mode: lan, addressing: dhcp, advertise: true}",
    )
    with (root / HUB_1).open("a") as file:
        file.write(
            "wan_links:\n"
            "  isp-a: {mode: public, interfaces: [GE4]}\n"
            "  isp-b: {mode: public, interfaces: [GE3]}\n"
        )
    assert found(root) == (
        Problem(
            HUB_1,
            "wan_links.isp-b.interfaces",
            "GE3 is not a routed wan port on this edge; name one of:"
            " GE1, GE2, GE4, GE5, GE6, SFP1, SFP2",
        ),
    )


def test_a_profile_static_port_overridden_needs_no_inherited_address(
    root: Path,
) -> None:
    line = "  GE4: {address: 192.0.2.2/30}\n"
    override(
        root,
        HUB_1,
        line,
        "GE4: {mode: wan, addressing: dhcp, advertise: false}",
    )
    assert found(root) == ()


def test_an_override_of_a_switched_profile_port_is_refused(root: Path) -> None:
    port = "GE1: {mode: lan, addressing: static, advertise: true, address: 10.0.0.1/24}"
    override(root, SPOKE_2, "  GE1: {}\n", port)
    assert found(root) == (
        Problem(
            SPOKE_2,
            "overrides.interfaces.GE1",
            "GE1 is access on profile ut1-spoke; overriding it as lan is not"
            " supported yet",
        ),
    )


def test_override_segment_other_than_global(root: Path) -> None:
    port = "GE3: {mode: lan, addressing: dhcp, advertise: true, segment: Branch}"
    override(root, HUB_1, "  GE3: {}\n", port)
    assert found(root) == (
        Problem(
            HUB_1,
            "overrides.interfaces.GE3.segment",
            "segment Branch: only Global Segment is supported in this version",
        ),
    )


USER_DEFINED_GE3: Final = (
    "GE3: {mode: wan, addressing: dhcp, advertise: false, overlay: user_defined}"
)
GE3_LINK: Final = "wan_links:\n  isp-a: {mode: public, interfaces: [GE3]}\n"


def link_ge3(root: Path, file: PurePosixPath) -> None:
    with (root / file).open("a") as stream:
        stream.write(GE3_LINK)


def test_a_profile_user_defined_port_needs_a_link_on_each_of_its_edges(
    root: Path,
) -> None:
    edit(
        root,
        SPOKE,
        "      GE3: {mode: wan, addressing: dhcp, advertise: false}\n",
        f"      {USER_DEFINED_GE3}\n",
    )
    link_ge3(root, SPOKE_2)
    message = (
        "GE3's overlay is user_defined on profile ut1-spoke;"
        " state a WAN link on GE3 in wan_links"
    )
    assert found(root) == (Problem(SPOKE_1, "wan_links", message),)


def test_an_override_with_a_user_defined_overlay_needs_a_link(root: Path) -> None:
    override(root, SPOKE_2, "  GE3: {}\n", USER_DEFINED_GE3)
    assert found(root) == (
        Problem(
            SPOKE_2,
            "overrides.interfaces.GE3.overlay",
            "GE3's overlay is user_defined on this edge;"
            " state a WAN link on GE3 in wan_links",
        ),
    )
    link_ge3(root, SPOKE_2)
    assert found(root) == ()


GUEST_OVERRIDE: Final = (
    "overrides:\n  vlans:\n    20: {address: 10.2.20.1/25, advertise: true}\n"
)
GUEST_ADDRESS: Final = "  20: {address: 10.2.20.1/24}\n"


def test_a_vlan_taken_over_needs_no_address_in_vlans(root: Path) -> None:
    edit(root, SPOKE_2, GUEST_ADDRESS, "")
    (root / SPOKE_2).write_text((root / SPOKE_2).read_text() + GUEST_OVERRIDE)
    assert found(root) == ()


def test_a_vlan_both_inherited_and_taken_over_is_refused(root: Path) -> None:
    (root / SPOKE_2).write_text((root / SPOKE_2).read_text() + GUEST_OVERRIDE)
    with pytest.raises(DocumentError, match=r"overrides\.vlans\.20: VLAN 20 is also"):
        load_documents(root)


LOCAL_GUEST: Final = "40: {name: Guest, address: 10.2.40.1/24, advertise: true}"
LOCAL_20: Final = "20: {name: cams, address: 10.2.40.1/24, advertise: true}"


@pytest.mark.parametrize(
    ("local", "where", "problem"),
    [
        (
            LOCAL_GUEST,
            "local_vlans.40.name",
            (
                "profile ut1-spoke has VLAN 20 (guest) in Global Segment;"
                " name the local VLAN otherwise"
            ),
        ),
        (
            LOCAL_20,
            "local_vlans.20",
            (
                "profile ut1-spoke has VLAN 20 (guest); give the local VLAN another ID,"
                " or take the profile's over in overrides.vlans"
            ),
        ),
    ],
)
def test_a_local_vlan_the_profile_has_is_refused(
    root: Path, local: str, where: str, problem: str
) -> None:
    (root / SPOKE_2).write_text(
        (root / SPOKE_2).read_text() + f"local_vlans:\n  {local}\n"
    )
    assert found(root) == (Problem(SPOKE_2, where, problem),)


def test_two_local_vlans_of_one_name_are_refused(root: Path) -> None:
    (root / SPOKE_2).write_text(
        (root / SPOKE_2).read_text()
        + "local_vlans:\n  40: {name: cams, address: 10.2.40.1/24, advertise: true}\n"
        "  41: {name: Cams, address: 10.2.41.1/24, advertise: true}\n"
    )
    with pytest.raises(DocumentError) as caught:
        load_documents(root)
    assert caught.value.problems == (
        Problem(
            SPOKE_2,
            "local_vlans.41.name",
            "local VLAN 40 and local VLAN 41 are both named cams in Global Segment;"
            " give each its own name",
        ),
    )


def test_a_profile_port_on_an_unknown_vlan_is_refused(root: Path) -> None:
    edit(root, SPOKE, "GE1: {mode: access, vlan: 10}", "GE1: {mode: access, vlan: 25}")
    with pytest.raises(DocumentError) as caught:
        load_documents(root)
    assert caught.value.problems == (
        Problem(
            SPOKE,
            "models.edge6X0.interfaces.GE1.vlan",
            "unknown VLAN 25; name one of the profile's vlans:"
            " 10 (corp), 20 (guest), 30 (voice)",
        ),
    )


def test_a_local_vlan_on_no_profile_vlan_is_valid(root: Path) -> None:
    (root / SPOKE_2).write_text(
        (root / SPOKE_2).read_text()
        + "local_vlans:\n  40: {name: cams, address: 10.2.40.1/26, advertise: true,"
        " pool: {start: 10, size: 20}, dhcp: {mode: server, lease: 4h}}\n"
    )
    assert found(root) == ()


def test_a_switched_override_names_profile_and_local_vlans(root: Path) -> None:
    override(root, SPOKE_2, "  GE2: {}\n", "GE2: {mode: trunk, vlans: [30, 40]}")
    with (root / SPOKE_2).open("a") as file:
        file.write(
            "local_vlans:\n  40: {name: cams, address: 10.2.40.1/26, advertise: true}\n"
        )
    assert found(root) == ()


def test_a_switched_override_naming_an_unknown_vlan_is_refused(root: Path) -> None:
    override(root, SPOKE_2, "  GE1: {}\n", "GE1: {mode: access, vlan: 40}")
    assert found(root) == (
        Problem(
            SPOKE_2,
            "overrides.interfaces.GE1.vlan",
            "unknown VLAN 40; name one of profile ut1-spoke's vlans or local_vlans:"
            " 10 (corp), 20 (guest), 30 (voice)",
        ),
    )


def test_a_profile_an_edge_still_uses_cannot_stop_being_managed(root: Path) -> None:
    drop(root, HUB)
    list_objects(root, "stop_managing", "profiles", HUB.stem)
    message = "no Profile named ut1-hub; name one of: ut1-spoke"
    assert Problem(HUB_1, "profile", message) in found(root)


OVER_GUEST: Final = (
    "overrides:\n  vlans:\n    20: {address: 10.2.10.129/25, advertise: true}\n"
)
CAMS_IN: Final = "local_vlans:\n  60: {{name: cams, address: {}, advertise: true}}\n"
VOICE: Final = "VLAN 30 (voice) in 172.16.30.0/24"
GUEST: Final = "VLAN 20 (guest) in"
CORP: Final = "VLAN 10 (corp) in 10.2.10.0/24"


@pytest.mark.parametrize(
    ("guest", "more", "at", "overlap"),
    [
        ("10.2.10.129/25", "", "vlans.20", f"{GUEST} 10.2.10.128/25 overlaps {CORP}"),
        ("10.2.10.9/24", "", "vlans.20", f"{GUEST} 10.2.10.0/24 overlaps {CORP}"),
        ("10.2.0.1/16", "", "vlans.10", f"{CORP} overlaps {GUEST} 10.2.0.0/16"),
        ("172.16.30.9/25", "", "vlans.20", f"{GUEST} 172.16.30.0/25 overlaps {VOICE}"),
        ("172.16.0.1/16", "", "vlans.20", f"{GUEST} 172.16.0.0/16 overlaps {VOICE}"),
        (
            None,
            OVER_GUEST,
            "overrides.vlans.20",
            f"{GUEST} 10.2.10.128/25 overlaps {CORP}",
        ),
    ],
    ids=["part", "same", "around", "in a shared", "around a shared", "taken over"],
)
def test_two_vlans_of_an_edge_in_overlapping_networks_are_refused(
    root: Path, guest: str | None, more: str, at: str, overlap: str
) -> None:
    row = "" if guest is None else f"  20: {{address: {guest}}}\n"
    edit(root, SPOKE_2, "  20: {address: 10.2.20.1/24}\n", row)
    with (root / SPOKE_2).open("a") as file:
        _ = file.write(more)
    assert found(root) == (
        Problem(
            SPOKE_2,
            f"{at}.address",
            f"{overlap}, which the VCO refuses; use networks that do not overlap",
        ),
    )


@pytest.mark.parametrize(
    ("network", "other"),
    [("10.2.20.9/24", "VLAN 20 (guest) in 10.2.20.0/24"), ("172.16.30.9/24", VOICE)],
)
def test_a_local_vlan_in_the_network_of_a_profile_vlan_is_refused(
    root: Path, network: str, other: str
) -> None:
    with (root / SPOKE_2).open("a") as file:
        _ = file.write(CAMS_IN.format(network))
    [problem] = found(root)
    assert problem.location == "local_vlans.60.address"
    assert f"overlaps {other}" in problem.message


def test_every_vlan_inside_the_network_of_another_is_named(root: Path) -> None:
    edit(root, SPOKE_2, "10.2.10.1/24", "10.2.0.1/16")
    with (root / SPOKE_2).open("a") as file:
        _ = file.write(CAMS_IN.format("10.2.60.1/24"))
    assert [p.location for p in found(root)] == [
        "vlans.20.address",
        "local_vlans.60.address",
    ]


@pytest.mark.parametrize("edges", [(SPOKE_1, SPOKE_2), ()], ids=["used", "unused"])
def test_two_shared_vlans_in_overlapping_networks_are_refused_once(
    root: Path, edges: tuple[PurePosixPath, ...]
) -> None:
    for file in {SPOKE_1, SPOKE_2} - {*edges}:
        drop(root, file)
    edit(root, SPOKE, "vlans: [10, 20, 30]", "vlans: [10, 20, 30, 40]")
    phones = (
        "  40:\n    name: phones\n    segment: Global Segment\n"
        "    addressing: {mode: shared, address: 172.16.30.129/25}\n"
        "    advertise: false\n    dhcp: {mode: off}\nmodels:\n"
    )
    edit(root, SPOKE, "models:\n", phones)
    assert found(root) == (
        Problem(
            SPOKE,
            "vlans.40.addressing.address",
            f"VLAN 40 (phones) in 172.16.30.128/25 overlaps {VOICE}, which the VCO"
            " refuses; use networks that do not overlap",
        ),
    )


def test_networks_of_different_segments_may_overlap(root: Path) -> None:
    edit(root, SPOKE_2, "10.2.20.1/24", "10.2.10.9/24")
    guest = "    name: guest\n    segment: "
    edit(root, SPOKE, f"{guest}Global Segment", f"{guest}Branch")
    assert not [p for p in found(root) if "overlaps" in p.message]
