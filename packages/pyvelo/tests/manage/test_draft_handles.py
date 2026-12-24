from ipaddress import IPv4Network
from itertools import permutations

import draft_handles
import pytest
from config_strategies import Drawn, documents
from hypothesis import given
from pyvelo.manage.draft import DraftError, EdgeHandle, ProfileHandle
from pyvelo.manage.draft.building import edited, object_node
from pyvelo.manage.draft.handles import FirewallRulesHandle
from pyvelo.manage.draft.nodes import Section
from pyvelo.manage.model import Edge, Profile
from pyvelo.manage.model.common import lan_ports
from pyvelo.manage.model.edge_overrides import EdgeInterface
from pyvelo.manage.model.profile import GroupRef

_PROFILE = Profile.model_validate(
    {
        "kind": "Profile",
        "name": "Branch",
        "segments": {
            "Global Segment": {
                "firewall": [
                    {"name": "block-a", "match": {}, "action": "deny"},
                    {
                        "name": "allow-b",
                        "match": {"source": "10.0.0.0/8"},
                        "action": "allow",
                    },
                ]
            }
        },
    }
)
_PORTS = {name: EdgeInterface() for name in lan_ports("edge6X0")}
_NO_BGP = Edge(
    kind="Edge", name="Site", profile="Branch", model="edge6X0", interfaces=_PORTS
)
_BGP = Edge.model_validate(
    {
        **dict(_NO_BGP),
        "segments": {
            "Global Segment": {
                "bgp": {
                    "local_as": 65000,
                    "neighbors": {"192.0.2.1": {"remote_as": 65100}},
                    "filters": {"corp": [{"prefix": "10.0.0.0/8", "action": "permit"}]},
                }
            }
        },
    }
)


@pytest.fixture
def profile() -> Section:
    return object_node("profile Branch", _PROFILE)


@pytest.fixture
def branch(profile: Section) -> ProfileHandle:
    return ProfileHandle(profile)


@pytest.fixture
def site() -> Section:
    return object_node("edge Site", _BGP)


@pytest.fixture
def edge(site: Section) -> EdgeHandle:
    return EdgeHandle(site)


def test_the_handles_are_written_from_the_models_as_they_are_now() -> None:
    assert draft_handles.TARGET.read_text(encoding="utf-8") == draft_handles.source()


@given(drawn=documents())
def test_what_is_not_edited_is_unchanged(drawn: Drawn) -> None:
    node = object_node("profile", drawn.profile)
    _ = ProfileHandle(node).firewall.names()
    assert edited(node, Profile) == drawn.profile
    for value in drawn.edges:
        node = object_node("edge", value)
        _ = EdgeHandle(node).bgp.is_on
        assert edited(node, Edge) == value


def test_one_setting_changes_and_nothing_else(
    branch: ProfileHandle, profile: Section
) -> None:
    branch.firewall["allow-b"].source = "10.20.0.0/16"
    before = _PROFILE.model_dump(mode="json")
    before["segments"]["Global Segment"]["firewall"][1]["match"]["source"] = (
        "10.20.0.0/16"
    )
    assert edited(profile, Profile).model_dump(mode="json") == before


def test_rules_are_added_where_asked(branch: ProfileHandle) -> None:
    rules = branch.firewall
    _ = rules.add_first("first", action="deny")
    _ = rules.add_last("last", action="deny")
    _ = rules.add_before("allow-b", "before-b", action="deny")
    _ = rules.add_after("block-a", "after-a", action="deny")
    assert rules.names() == (
        "first",
        "block-a",
        "after-a",
        "before-b",
        "allow-b",
        "last",
    )
    rules.remove("block-a")
    assert "block-a" not in rules
    assert [rule.name for rule in rules] == list(rules.names())


def test_a_setting_reads_as_its_type_however_it_was_written(
    branch: ProfileHandle,
) -> None:
    rule = branch.firewall.add_first("a", action="deny", source="10.20.0.0/16")
    assert rule.source == IPv4Network("10.20.0.0/16")
    rule.source = {"address_group": "guests"}
    assert rule.source == GroupRef(address_group="guests")
    rule.source = None
    assert rule.source is None


def test_two_handles_to_one_rule_see_each_others_edits(branch: ProfileHandle) -> None:
    rule = branch.segment("Global Segment").firewall["block-a"]
    rule.action = "allow"
    assert branch.firewall["block-a"].action == "allow"
    assert branch.firewall["block-a"] == rule


def test_a_handle_follows_its_rule_through_moves_and_a_rename(
    branch: ProfileHandle,
) -> None:
    rule = branch.firewall["block-a"]
    _ = branch.firewall.add_first("new", action="deny")
    rule.name = "block-c"
    rule.action = "allow"
    assert branch.firewall["block-c"].action == "allow"
    with pytest.raises(DraftError, match="has no 'block-a'; there is: new, block-c"):
        _ = branch.firewall["block-a"]


def test_a_removed_rule_refuses_edits_even_when_its_name_is_used_again(
    branch: ProfileHandle,
) -> None:
    rule = branch.firewall["block-a"]
    branch.firewall.remove("block-a")
    _ = branch.firewall.add_first("block-a", action="allow")
    with pytest.raises(DraftError, match=r'"block-a"\] was removed'):
        rule.action = "allow"
    with pytest.raises(DraftError, match="was removed from the draft"):
        _ = rule.action


def test_a_name_in_use_is_refused_and_nothing_changes(
    branch: ProfileHandle, profile: Section
) -> None:
    with pytest.raises(DraftError, match="already has 'allow-b'"):
        _ = branch.firewall.add_first("allow-b", action="deny")
    with pytest.raises(DraftError, match="already has 'allow-b'"):
        branch.firewall["block-a"].name = "allow-b"
    with pytest.raises(DraftError, match="source"):
        _ = branch.firewall.add_first("c", action="deny", source="10.0.0.1/8")
    assert edited(profile, Profile) == _PROFILE


def test_a_bad_value_is_refused_on_its_line_and_names_the_setting(
    edge: EdgeHandle, site: Section
) -> None:
    with pytest.raises(DraftError, match=r"edge Site: .*bgp\.local_as: .*less than"):
        edge.bgp.local_as = 5_000_000_000
    with pytest.raises(DraftError, match="IPv4"):
        _ = edge.bgp.neighbors["not an address"]
    assert edited(site, Edge) == _BGP


def test_related_settings_can_be_changed_in_any_order(
    edge: EdgeHandle, site: Section
) -> None:
    edge.bgp.neighbors["192.0.2.1"].inbound = ["guest"]
    with pytest.raises(DraftError, match="unknown filter guest"):
        _ = edited(site, Edge)
    _ = edge.bgp.filters.add("guest").add_last(prefix="10.9.0.0/16", action="deny")
    bgp = edited(site, Edge).segments["Global Segment"].bgp
    assert bgp is not None
    assert [str(rule.prefix) for rule in bgp.filters["guest"]] == ["10.9.0.0/16"]


def test_neighbors_and_filter_rules_are_added_and_removed(edge: EdgeHandle) -> None:
    neighbors = edge.bgp.neighbors
    added = neighbors.add("192.0.2.9", remote_as=65200)
    neighbors.remove("192.0.2.1")
    assert neighbors.items() == [("192.0.2.9", added)]
    rules = edge.bgp.filters["corp"]
    _ = rules.add_first(prefix="10.1.0.0/16", action="deny")
    rules.remove(1)
    assert [str(rule.prefix) for rule in rules] == ["10.1.0.0/16"]
    with pytest.raises(DraftError, match="none at 1"):
        _ = rules[1]


def test_bgp_turns_on_with_its_first_setting_and_off_when_asked() -> None:
    node = object_node("edge Site", _NO_BGP)
    bgp = EdgeHandle(node).bgp
    assert not bgp.is_on
    with pytest.raises(DraftError, match="bgp is off, so local_as has no value"):
        _ = bgp.local_as
    bgp.local_as = 65001
    neighbor = bgp.neighbors.add("192.0.2.1", remote_as=65100)
    assert bgp.is_on
    bgp.turn_off()
    with pytest.raises(DraftError, match="was removed from the draft"):
        neighbor.remote_as = 65200
    assert edited(node, Edge) == _NO_BGP


def test_another_segment_is_refused_until_it_can_be_edited(
    branch: ProfileHandle,
) -> None:
    with pytest.raises(DraftError, match="only Global Segment can be edited"):
        _ = branch.segment("Guest")


def test_two_rules_swap_places_and_keep_their_settings(branch: ProfileHandle) -> None:
    rules = branch.firewall
    kept = rules["allow-b"]
    rules["block-a"], rules["allow-b"] = rules["allow-b"], rules["block-a"]
    assert rules.names() == ("allow-b", "block-a")
    assert rules["allow-b"] == kept
    assert kept.source == IPv4Network("10.0.0.0/8")


@pytest.mark.parametrize("order", list(permutations("abcd")))
def test_rules_take_any_order_in_one_statement_or_one_by_one(
    branch: ProfileHandle, order: tuple[str, ...]
) -> None:
    rules = branch.firewall
    rules.remove("block-a")
    rules.remove("allow-b")
    held = {name: rules.add_last(name, action="deny") for name in "abcd"}
    for name, other in zip("abcd", order, strict=True):
        rules[name] = held[other]
    assert rules.names() == order
    rules["a"], rules["b"] = rules["b"], rules["a"]
    swap = {"a": "b", "b": "a"}
    assert rules.names() == tuple(swap.get(name, name) for name in order)


def test_half_a_swap_is_refused_and_names_the_rule_without_a_place(
    branch: ProfileHandle, profile: Section
) -> None:
    rules = branch.firewall
    first = rules["block-a"]
    rules["block-a"] = rules["allow-b"]
    for use in (rules.names, lambda: edited(profile, Profile), lambda: len(rules)):
        with pytest.raises(DraftError, match="block-a has no place"):
            _ = use()
    rules["allow-b"] = first
    assert rules.names() == ("allow-b", "block-a")


def test_only_a_rule_of_the_same_list_can_take_a_place(branch: ProfileHandle) -> None:
    other = ProfileHandle(object_node("profile Other", _PROFILE))
    with pytest.raises(DraftError, match="not in this list"):
        branch.firewall["block-a"] = other.firewall["allow-b"]
    assert branch.firewall.names() == ("block-a", "allow-b")


def test_entries_of_a_filter_swap_by_position(edge: EdgeHandle) -> None:
    rules = edge.bgp.filters["corp"]
    _ = rules.add_last(prefix="10.9.0.0/16", action="deny")
    rules[0], rules[1] = rules[1], rules[0]
    assert [str(rule.prefix) for rule in rules] == ["10.9.0.0/16", "10.0.0.0/8"]
    rules[0], rules[-1] = rules[-1], rules[0]
    assert [str(rule.prefix) for rule in rules] == ["10.0.0.0/8", "10.9.0.0/16"]


@pytest.fixture
def lettered(branch: ProfileHandle) -> FirewallRulesHandle:
    rules = branch.firewall
    for name in "abcde":
        _ = rules.add_last(name, action="deny")
    rules.remove("block-a")
    rules.remove("allow-b")
    return rules


@pytest.mark.parametrize(
    ("name", "position", "order"),
    [
        ("d", 2, "adbce"),
        ("b", 4, "acdbe"),
        ("e", 1, "eabcd"),
        ("a", 5, "bcdea"),
        ("c", 3, "abcde"),
    ],
)
def test_a_rule_moves_to_the_position_it_is_given(
    lettered: FirewallRulesHandle, name: str, position: int, order: str
) -> None:
    rule = lettered[name]
    rule.position = position
    assert "".join(lettered.names()) == order
    assert (rule.name, rule.position) == (name, position)


@pytest.mark.parametrize(("name", "other"), [("b", "e"), ("e", "b")])
def test_positions_of_two_rules_can_be_swapped(
    lettered: FirewallRulesHandle, name: str, other: str
) -> None:
    one, two = lettered[name], lettered[other]
    one.position, two.position = two.position, one.position
    assert "".join(lettered.names()) == "aecdb"


@pytest.mark.parametrize("position", [0, -1, 6, True, "2"])
def test_a_position_outside_the_list_is_refused(
    lettered: FirewallRulesHandle, position: int
) -> None:
    with pytest.raises(DraftError, match=r"position .* a whole number from 1 to 5"):
        lettered["b"].position = position
    assert "".join(lettered.names()) == "abcde"


def test_a_removed_rule_has_no_position(lettered: FirewallRulesHandle) -> None:
    rule = lettered["b"]
    lettered.remove("b")
    with pytest.raises(DraftError, match="was removed"):
        _ = rule.position
    with pytest.raises(DraftError, match="was removed"):
        rule.position = 1


def test_an_error_names_a_setting_as_code_writes_it(
    branch: ProfileHandle, edge: EdgeHandle
) -> None:
    rule = branch.firewall["block-a"]
    assert repr(rule) == '<profile Branch: firewall["block-a"]>'
    with pytest.raises(DraftError) as refused:
        rule.source = "nowhere"
    assert str(refused.value).startswith('profile Branch: firewall["block-a"].source: ')
    with pytest.raises(DraftError, match=r"^edge Site: bgp\.local_as: "):
        edge.bgp.local_as = -1
