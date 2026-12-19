from ipaddress import IPv4Interface
from typing import Any, Final

import pytest
import yaml
from pydantic import ValidationError
from pyvelo.config.load import validation_problems
from pyvelo.config.model import Edge
from pyvelo.config.model.edge_overrides import RoutedOverride
from schedule_helpers import HUB_AND_SPOKES

LAN_STATIC: Final = {"mode": "routed", "role": "lan", "addressing": "static"}
WAN_DHCP: Final = {"mode": "routed", "role": "wan", "addressing": "dhcp"}
ADDRESS: Final = {"address": "192.0.2.9/29"}


def hub_edge(overrides: dict[str, dict[str, Any]], *, keep: bool = False) -> Edge:
    data = yaml.safe_load((HUB_AND_SPOKES / "edges/ut1-hub-1.yaml").read_text())
    if not keep:
        for port in overrides:
            data["interfaces"].pop(port, None)
    return Edge.model_validate(data | {"overrides": {"interfaces": overrides}})


def refusals(overrides: dict[str, dict[str, Any]], *, keep: bool = False) -> list[str]:
    with pytest.raises(ValidationError) as caught:
        _ = hub_edge(overrides, keep=keep)
    return [str(p) for p in validation_problems(caught.value, None)]


def test_an_edge_file_without_overrides_overrides_nothing() -> None:
    assert hub_edge({}).overrides is None
    assert hub_edge({}).port_overrides == {}


def test_a_static_lan_override_takes_the_global_segment_by_default() -> None:
    gateway = {"gateway": "192.0.2.10"}
    port = hub_edge({"GE3": LAN_STATIC | ADDRESS | gateway}).port_overrides["GE3"]
    assert port.segment == "Global Segment"
    assert port.address == IPv4Interface("192.0.2.9/29")


def test_a_dhcp_wan_override_of_a_profile_static_port_is_valid() -> None:
    assert hub_edge({"GE4": WAN_DHCP}).port_overrides["GE4"] == RoutedOverride(
        mode="routed", role="wan", addressing="dhcp"
    )


NEEDS: Final = "a static port needs an address; state address"
DROP: Final = "a dhcp port takes its {} from the link; drop it"
OUTSIDE: Final = (
    "198.51.100.1 is outside 192.0.2.8/29; write a gateway in the address's network"
)
WAN_SEGMENT: Final = "a wan port belongs to no segment; drop segment"
LATER: Final = "overriding a port as {} is not supported yet"
OUTSIDE_GATEWAY: Final = {"gateway": "198.51.100.1"}
REFUSED: Final[list[tuple[dict[str, Any], str, str]]] = [
    (LAN_STATIC, "address", NEEDS),
    (LAN_STATIC | {"gateway": "192.0.2.1"}, "address", NEEDS),
    (LAN_STATIC | ADDRESS | OUTSIDE_GATEWAY, "gateway", OUTSIDE),
    (WAN_DHCP | ADDRESS, "address", DROP.format("address")),
    (WAN_DHCP | {"gateway": "192.0.2.1"}, "gateway", DROP.format("gateway")),
    (WAN_DHCP | {"segment": "Global Segment"}, "segment", WAN_SEGMENT),
    (
        LAN_STATIC | ADDRESS | {"overlay": "user_defined"},
        "overlay",
        "a lan port carries no WAN links; drop overlay",
    ),
    ({"mode": "access", "vlan": "corp"}, "mode", LATER.format("access")),
    ({"mode": "trunk", "vlans": ["corp"]}, "mode", LATER.format("trunk")),
    ({"mode": "disabled"}, "mode", LATER.format("disabled")),
]


@pytest.mark.parametrize(("port", "field", "message"), REFUSED)
def test_an_override_port_is_refused(
    port: dict[str, Any], field: str, message: str
) -> None:
    assert refusals({"GE3": port}) == [f"overrides.interfaces.GE3.{field}: {message}"]


def test_a_port_both_inherited_and_overridden_is_refused() -> None:
    assert refusals({"GE3": WAN_DHCP}, keep=True) == [
        (
            "overrides.interfaces.GE3: GE3 is also in interfaces; state it once:"
            " in interfaces to inherit the profile's port or here to take it over"
        )
    ]


def test_every_port_is_listed_in_interfaces_or_overrides() -> None:
    data = yaml.safe_load((HUB_AND_SPOKES / "edges/ut1-hub-1.yaml").read_text())
    del data["interfaces"]["GE3"]
    with pytest.raises(ValidationError) as caught:
        _ = Edge.model_validate(data | {"overrides": {"interfaces": {}}})
    assert "missing GE3" in str(caught.value)


def test_an_override_port_the_model_lacks_is_refused() -> None:
    [problem] = refusals({"GE9": WAN_DHCP})
    assert problem.startswith("interfaces: unknown GE9;")
