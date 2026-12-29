from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from edge_port_helpers import LAN, LINK, USER_DEFINED, WAN, Ports, edge_data, link
from lag_helpers import joined, lag, with_lags
from model_problems import problems
from pydantic import ValidationError
from pyvelo.core.json import Json
from pyvelo.manage.model import Edge
from pyvelo.manage.model.edge_overrides import LagLan, LagWan
from pyvelo.manage.model.profile import Disabled
from pyvelo.manage.problems import DocumentError
from schedule_helpers import HUB_AND_SPOKES


def lag_data(lags: Ports, overrides: Ports | None = None) -> dict[str, Any]:
    stated: Json = {name: dict(one) for name, one in lags.items()}
    return edge_data(HUB_AND_SPOKES, overrides, joined(lags), lags=stated)


def refusals(
    lags: Mapping[str, Mapping[str, Json]],
    *,
    interfaces: Mapping[str, Json] | None = None,
    overrides: Mapping[str, Mapping[str, Json]] | None = None,
) -> list[str]:
    data = lag_data(lags, overrides)
    data["interfaces"] |= interfaces or {}
    return problems(Edge, data)


def test_an_edge_states_lags_and_their_members_in_one_place() -> None:
    lags: dict[str, Mapping[str, Json]] = {
        "LAG1": lag("GE4", "GE3"),
        "LAG2": {**LAN, "members": ["GE1"]},
    }
    edge = Edge.model_validate(lag_data(lags))
    first, second = edge.lags["LAG1"], edge.lags["LAG2"]
    assert isinstance(first, LagWan)
    assert isinstance(second, LagLan)
    assert (first.members, second.members) == (("GE3", "GE4"), ("GE1",))


def test_a_bandwidth_problem_is_at_the_path_the_file_has() -> None:
    links: Json = {"isp": {**LINK, "interfaces": ["GE3"], "bandwidth": {"up_mbps": 10}}}
    assert problems(Edge, edge_data(HUB_AND_SPOKES, wan_links=links)) == [
        "wan_links.isp.bandwidth.down_mbps: Field required"
    ]


@pytest.mark.parametrize(
    ("link", "path"),
    [
        ({"bandwidth": {"up_mbps": "fast", "down_mbps": 1}}, "bandwidth.up_mbps"),
        (
            {"static_sla": {"latency_ms": 1, "jitter_ms": 1, "loss_pct": "low"}},
            "static_sla.loss_pct",
        ),
    ],
    ids=["bandwidth", "loss"],
)
def test_text_where_a_number_belongs_is_one_problem(
    link: Mapping[str, Json], path: str
) -> None:
    links: Json = {"mpls": {**LINK, "mode": "private", "interfaces": ["GE3"], **link}}
    assert problems(Edge, edge_data(HUB_AND_SPOKES, wan_links=links)) == [
        (
            f"wan_links.mpls.{path}: Input should be a valid number,"
            " unable to parse string as a number"
        )
    ]


def test_a_lag_without_members_and_a_disabled_one_are_stated() -> None:
    lags = {"LAG1": WAN, "LAG2": {"mode": "disabled"}}
    edge = Edge.model_validate(lag_data(lags))
    assert edge.lags == {
        "LAG1": LagWan(mode="wan", addressing="dhcp", advertise=False, members=()),
        "LAG2": Disabled(mode="disabled"),
    }


@pytest.mark.parametrize(
    ("one", "problem"),
    [
        (
            {"mode": "disabled", "members": ["GE3"]},
            "lags.LAG1.members: Extra inputs are not permitted",
        ),
        (
            {**LAN, "address": None, "members": ["GE3"]},
            "lags.LAG1.address: a static port needs an address; state address",
        ),
    ],
    ids=["disabled with members", "static without an address"],
)
def test_a_lag_that_cannot_be_is_refused(one: Mapping[str, Json], problem: str) -> None:
    assert refusals({"LAG1": one}) == [problem]


def test_a_lag_is_no_switched_port() -> None:
    [problem] = refusals({"LAG1": {"mode": "access", "vlan": "corp"}})
    assert "does not match any of the expected tags: 'wan', 'lan', 'disabled'" in (
        problem
    )


def test_a_member_is_stated_nowhere_else() -> None:
    lags = {"LAG1": lag("GE3"), "LAG2": lag("GE4")}
    [inherited] = refusals(lags, interfaces={"GE3": {}})
    assert inherited.startswith("lags.LAG1.members.GE3: GE3 is also in interfaces;")
    [overridden] = refusals(lags, overrides={"GE3": WAN})
    assert overridden.startswith("lags.LAG1.members.GE3: GE3 is also in overrides")
    [twice] = refusals({"LAG1": lag("GE3"), "LAG2": lag("GE3")})
    assert twice.startswith("lags.LAG2.members.GE3: GE3 is also in lags.LAG1.members;")


def test_a_port_in_no_place_is_missing_and_a_lag_is_no_member() -> None:
    data = lag_data({"LAG1": lag("GE3", "LAG2")})
    del data["interfaces"]["GE4"]
    with pytest.raises(ValidationError, match="missing GE4; unknown LAG2;"):
        _ = Edge.model_validate(data)


def test_a_lag_the_model_lacks_is_refused() -> None:
    assert refusals({"LAG7": WAN}) == ["lags: unknown LAG7; name one of: LAG1, LAG2"]


def test_a_link_is_on_a_lag_with_members_and_on_no_member(tmp_path: Path) -> None:
    user = {"LAG1": lag("GE3", **USER_DEFINED)}

    docs = with_lags(tmp_path, user, wan_links=link("LAG1"))
    assert docs.edges["ut1-spoke-2"].wan_links is not None
    with pytest.raises(DocumentError, match="GE3 is not a routed wan port on this ed"):
        _ = with_lags(tmp_path, user, wan_links=link("GE3"))
    with pytest.raises(DocumentError, match="LAG1 is not a routed wan port on this e"):
        _ = with_lags(tmp_path, {"LAG1": WAN}, wan_links=link("LAG1"))
    with pytest.raises(DocumentError, match=r"lags\.LAG1\.overlay: LAG1's overlay"):
        _ = with_lags(tmp_path, user)
