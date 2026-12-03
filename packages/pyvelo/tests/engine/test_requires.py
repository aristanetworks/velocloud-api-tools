from typing import Final

import pytest
from hub_helpers import CLUSTER, HUB_A, HUB_B, ds_with_vpn
from pyvelo.engine.facts import ClusterFact, EdgeFact, Facts, SegmentFact
from pyvelo.engine.json import Json
from pyvelo.engine.requires import (
    Bindings,
    TemplateError,
    holds,
    parse_template,
)
from pyvelo.engine.roles import RoleKey
from pyvelo.engine.schedule import SimState
from segment_helpers import GLOBAL, GUEST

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
    return SimState({"deviceSettings": unit}, dict.fromkeys(roles, None), FACTS)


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
