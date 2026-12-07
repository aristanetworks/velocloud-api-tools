from typing import Any, Final

import pytest
from hub_helpers import (
    CLUSTER,
    HUB_A,
    HUB_B,
    backhaul_entry,
    backhaul_rule,
    ds_with_vpn,
)
from pyvelo.engine import requires
from pyvelo.engine.facts import ClusterFact, EdgeFact, Facts, SegmentFact
from pyvelo.engine.json import Json
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.places import Scope, field_place, root_place
from pyvelo.engine.requires import (
    Bindings,
    EdgeKnown,
    Exists,
    Fact,
    HubListed,
    RoleEnabled,
    SegmentOn,
    SetMember,
    TemplateError,
    Unbound,
    _Walk,  # pyright: ignore[reportPrivateUsage] (walks one list not entered from the root)
    fact_order,
    holds,
    marks,
    parse_template,
    requirements,
    shown,
)
from pyvelo.engine.roles import RoleKey
from pyvelo.engine.schedule import SimState
from pyvelo.engine.schema import MODULE_ROOTS, List, Object, schema_of
from pyvelo.engine.validate import located
from segment_helpers import GLOBAL, GUEST, qos_entry

CONFIG: Final = 100
OTHER: Final = 200
EDGE_HUB: Final = "edges[$item].profile -> device_settings.segments[$segment]"
HUB_ROLE: Final = "hub_roles[$value, $config, $segment, hub]"
FACTS: Final = Facts(
    segments={
        GLOBAL[0]: SegmentFact(GLOBAL[3], GLOBAL[1], GLOBAL[2]),
        GUEST[0]: SegmentFact(GUEST[3], GUEST[1], GUEST[2]),
    },
    edges={
        HUB_A.logical_id: EdgeFact(HUB_A.id, HUB_A.name, profile=OTHER),
        HUB_B.logical_id: EdgeFact(HUB_B.id, HUB_B.name, profile=CONFIG),
    },
    clusters={CLUSTER.logical_id: ClusterFact(CLUSTER.id, CLUSTER.name)},
    profile_segments={OTHER: frozenset({GLOBAL[0]}), CONFIG: frozenset()},
)


def state(*segments: Json, roles: tuple[RoleKey, ...] = ()) -> SimState:
    unit: Json = {
        "id": 10,
        "version": 1,
        "configurationId": CONFIG,
        "data": {"segments": list(segments)},
    }
    return SimState(
        {"deviceSettings": unit}, dict.fromkeys(roles, None), FACTS, "profile"
    )


def edge_hub(item: str, segment: int) -> Bindings:
    return Bindings(item=item, value=None, segment=segment, config=CONFIG)


def test_a_template_follows_an_edges_profile() -> None:
    template = parse_template(EDGE_HUB)
    now = state(ds_with_vpn(GLOBAL), ds_with_vpn(GUEST))
    assert holds(now, template, edge_hub(HUB_A.logical_id, GLOBAL[0]))
    assert not holds(now, template, edge_hub(HUB_A.logical_id, GUEST[0]))
    assert holds(now, template, edge_hub(HUB_B.logical_id, GUEST[0]))
    assert not holds(
        state(ds_with_vpn(GLOBAL)), template, edge_hub(HUB_B.logical_id, 2)
    )
    assert not holds(now, template, edge_hub("not-an-edge", GLOBAL[0]))


def test_a_cluster_hub_needs_no_edge() -> None:
    template = parse_template(EDGE_HUB)
    assert holds(state(), template, edge_hub(CLUSTER.logical_id, GUEST[0]))


def test_a_hub_role_template_reads_the_roles() -> None:
    template = parse_template(HUB_ROLE)
    key = RoleKey(HUB_A.logical_id, CONFIG, GLOBAL[0], "hub")
    bound = Bindings(
        item=None, value=HUB_A.logical_id.upper(), segment=0, config=CONFIG
    )
    assert holds(state(roles=(key,)), template, bound)
    assert not holds(state(), template, bound)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "edges[$item].profile -> ",
        "edges[$thing]",
        "edges[$item].profile -> device_settings.segments[$config]",
        "hub_roles[$value, $config, $segment]",
        "routes[$item]",
        "edges[$item] -> device_settings.segments[$segment]",
        "edges[$item].profile..x",
        "edges[$item]",
        "device_settings.segments[$segment]",
    ],
)
def test_unknown_bindings_are_refused(text: str) -> None:
    with pytest.raises(TemplateError):
        _ = parse_template(text)
    assert issubclass(TemplateError, ValueError)


def test_a_template_keeps_its_text() -> None:
    assert parse_template(HUB_ROLE).text == HUB_ROLE


HUB_KEY: Final = RoleKey(HUB_A.logical_id, CONFIG, 2, "hub")
SERVICE: Final = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


@pytest.mark.parametrize(
    ("fact", "text"),
    [
        (SetMember("backhaul_hub", 2, "e1"), "backhaul_hub[2, e1]"),
        (SetMember("segment", None, 4), "segment[None, 4]"),
        (SegmentOn(CONFIG, 2), f"configurations[{CONFIG}].device_settings.segments[2]"),
        (HubListed(HUB_KEY), f"hub_lists[{HUB_A.logical_id}, {CONFIG}, 2, hub]"),
        (RoleEnabled(HUB_KEY), f"hub_roles[{HUB_A.logical_id}, {CONFIG}, 2, hub]"),
        (EdgeKnown("e1"), "edges[e1]"),
        (Unbound(HUB_ROLE, "$segment", Path(())), HUB_ROLE),
    ],
)
def test_each_fact_renders_as_the_path_a_plan_prints(fact: Fact, text: str) -> None:
    assert shown(fact) == text


def test_fact_order_matches_the_old_tuple_order() -> None:
    facts: list[Fact] = [
        SetMember("s", 2, "a"),
        SegmentOn(CONFIG, 2),
        SetMember("s", 10, "a"),
        HubListed(HUB_KEY),
        RoleEnabled(HUB_KEY),
        EdgeKnown("e1"),
        SegmentOn(CONFIG, 10),
    ]
    assert sorted(facts, key=fact_order) == [
        EdgeKnown("e1"),
        RoleEnabled(HUB_KEY),
        HubListed(HUB_KEY),
        SegmentOn(CONFIG, 10),
        SegmentOn(CONFIG, 2),
        SetMember("s", 10, "a"),
        SetMember("s", 2, "a"),
    ]


def qos_rules() -> list[dict[str, Any]]:
    return [backhaul_rule("Backhaul", backhaul_entry(HUB_A, SERVICE))]


def qos_data() -> dict[str, Any]:
    return {"segments": [qos_entry(GLOBAL, rules=qos_rules())]}


def test_a_rule_through_a_hub_points_at_its_hub_and_backhaul_roles() -> None:
    found = marks("QOS", qos_data(), CONFIG, FACTS, "profile")
    hub = RoleKey(HUB_A.logical_id, CONFIG, GLOBAL[0], "hub")
    backhaul = RoleKey(HUB_A.logical_id, CONFIG, GLOBAL[0], "backhaul")
    assert [fact for fact, _ in found.needs_before] == [RoleEnabled(hub)]
    ((_, path),) = found.needs_before
    assert (RoleEnabled(hub), path) in found.points_at
    assert (RoleEnabled(backhaul), path) in found.points_at


def test_a_segment_binds_only_inside_a_list_that_enters_one() -> None:
    (entered,) = requirements("QOS", qos_data(), CONFIG, "profile")
    assert entered.bindings.segment == GLOBAL[0]
    segments = schema_of(MODULE_ROOTS["QOS"]).field("segments").node
    assert isinstance(segments, List)
    segment = segments.item
    assert isinstance(segment, Object)
    rules = field_place(root_place(segment), segment.field("rules"))
    walk = _Walk(Scope("profile", "QOS"), CONFIG)
    held: list[Json] = [*qos_rules()]
    walk.value(rules, held, Path((FieldStep("rules"),)), None)
    (elsewhere,) = walk.found
    assert elsewhere.template == entered.template
    assert elsewhere.bindings.segment is None


def test_a_reference_points_at_its_member_and_needs_it_at_write() -> None:
    found = marks("QOS", qos_data(), CONFIG, FACTS, "profile")
    member = SetMember("backhaul_hub", GLOBAL[0], HUB_A.logical_id)
    ((fact, path),) = found.needs_at_write
    assert fact == member
    assert (member, path) in found.points_at
    assert path.steps[-1] == FieldStep("edgeLogicalId")


def test_a_set_member_exists_when_a_target_creates_it() -> None:
    exists = Exists(state(ds_with_vpn(GLOBAL, backhaul=(HUB_A,))), CONFIG)
    assert exists(SetMember("backhaul_hub", GLOBAL[0], HUB_A.logical_id))
    assert exists(SetMember("segment", None, GLOBAL[0]))
    assert not exists(SetMember("backhaul_hub", GLOBAL[0], HUB_B.logical_id))
    assert not exists(SetMember("backhaul_hub", GUEST[0], HUB_A.logical_id))
    assert not Exists(state(), CONFIG)(
        SetMember("backhaul_hub", GLOBAL[0], HUB_A.logical_id)
    )


def test_a_footprint_walks_its_module_once(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = [0]

    def counted(*args: Any, **kwargs: Any) -> Any:
        calls[0] += 1
        return located(*args, **kwargs)

    monkeypatch.setattr(requires, "located", counted)
    marks("QOS", qos_data(), CONFIG, FACTS, "profile")
    assert calls[0] == 1
