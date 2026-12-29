from collections.abc import Mapping
from ipaddress import IPv4Interface
from typing import Final

import pytest
import yaml
from pydantic import ValidationError
from pyvelo.core.json import Json
from pyvelo.manage.load import validation_problems
from pyvelo.manage.model import Edge
from pyvelo.manage.model.edge_overrides import RoutedLanOverride, RoutedWanOverride
from pyvelo.manage.model.edge_vlans import Pool
from schedule_helpers import HUB_AND_SPOKES

LAN_STATIC: Final[dict[str, Json]] = {
    "mode": "lan",
    "addressing": "static",
    "advertise": True,
}
WAN_DHCP: Final[dict[str, Json]] = {
    "mode": "wan",
    "addressing": "dhcp",
    "advertise": False,
}
ADDRESS: Final[dict[str, Json]] = {"address": "192.0.2.9/29"}


def hub_edge(
    overrides: Mapping[str, Mapping[str, Json]], *, keep: bool = False
) -> Edge:
    data = yaml.safe_load((HUB_AND_SPOKES / "edges/ut1-hub-1.yaml").read_text())
    if not keep:
        for port in overrides:
            data["interfaces"].pop(port, None)
    return Edge.model_validate(data | {"overrides": {"interfaces": overrides}})


def refusals(
    overrides: Mapping[str, Mapping[str, Json]], *, keep: bool = False
) -> list[str]:
    with pytest.raises(ValidationError) as caught:
        _ = hub_edge(overrides, keep=keep)
    return [str(p) for p in validation_problems(caught.value, None)]


def test_an_edge_file_without_overrides_overrides_nothing() -> None:
    assert hub_edge({}).overrides is None
    assert hub_edge({}).port_overrides == {}


def test_a_static_lan_override_takes_the_global_segment_by_default() -> None:
    gateway = {"gateway": "192.0.2.10"}
    port = hub_edge({"GE3": LAN_STATIC | ADDRESS | gateway}).port_overrides["GE3"]
    assert isinstance(port, RoutedLanOverride)
    assert port.segment == "Global Segment"
    assert port.address == IPv4Interface("192.0.2.9/29")


def test_a_dhcp_wan_override_of_a_profile_static_port_is_valid() -> None:
    assert hub_edge({"GE4": WAN_DHCP}).port_overrides["GE4"] == RoutedWanOverride(
        mode="wan", addressing="dhcp", advertise=False
    )


NEEDS: Final = "a static port needs an address; state address"
DROP: Final = "a dhcp port takes its {} from the link; drop it"
OUTSIDE: Final = (
    "198.51.100.1 is outside 192.0.2.8/29; write a gateway in the address's network"
)
NO_MODE: Final[dict[str, Json]] = {"addressing": "dhcp", "advertise": False}
NOT_A_FIELD: Final = "Extra inputs are not permitted"
UNKNOWN_MODE: Final = (
    "Input tag 'routed' found using 'mode' does not match any of the expected tags:"
    " 'wan', 'lan', 'access', 'trunk', 'disabled'"
)
OUTSIDE_GATEWAY: Final[dict[str, Json]] = {"gateway": "198.51.100.1"}
REFUSED: Final[list[tuple[Mapping[str, Json], str, str]]] = [
    (LAN_STATIC, ".lan.address", NEEDS),
    (LAN_STATIC | {"gateway": "192.0.2.1"}, ".lan.address", NEEDS),
    (LAN_STATIC | ADDRESS | OUTSIDE_GATEWAY, ".lan.gateway", OUTSIDE),
    (WAN_DHCP | ADDRESS, ".wan.address", DROP.format("address")),
    (WAN_DHCP | {"gateway": "192.0.2.1"}, ".wan.gateway", DROP.format("gateway")),
    (WAN_DHCP | {"segment": "Global Segment"}, ".wan.segment", NOT_A_FIELD),
    (
        LAN_STATIC | ADDRESS | {"overlay": "user_defined"},
        ".lan.overlay",
        NOT_A_FIELD,
    ),
    (NO_MODE, "", "Unable to extract tag using discriminator 'mode'"),
    (WAN_DHCP | {"mode": "routed"}, "", UNKNOWN_MODE),
    (
        {"mode": "trunk", "vlans": ["corp"], "untagged": "guest"},
        ".trunk.untagged",
        "'guest' is not one of the trunk's vlans; write drop or one of corp",
    ),
]


@pytest.mark.parametrize(("port", "field", "message"), REFUSED)
def test_an_override_port_is_refused(
    port: Mapping[str, Json], field: str, message: str
) -> None:
    assert refusals({"GE3": port}) == [f"overrides.interfaces.GE3{field}: {message}"]


@pytest.mark.parametrize(
    "port",
    [
        {"mode": "access", "vlan": "cams"},
        {"mode": "trunk", "vlans": ["corp", "cams"], "untagged": "cams"},
        {"mode": "disabled"},
    ],
)
def test_a_switched_override_states_the_profiles_port_modes(
    port: Mapping[str, Json],
) -> None:
    assert hub_edge({"GE1": port}).port_overrides["GE1"].mode == port["mode"]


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


def spoke_edge(extra: Mapping[str, Json]) -> Edge:
    data = yaml.safe_load((HUB_AND_SPOKES / "edges/ut1-spoke-2.yaml").read_text())
    return Edge.model_validate(data | extra)


def spoke_refusals(extra: Mapping[str, Json]) -> list[str]:
    with pytest.raises(ValidationError) as caught:
        _ = spoke_edge(extra)
    return [str(p) for p in validation_problems(caught.value, None)]


CAMS: Final[dict[str, Json]] = {
    "vlan_id": 40,
    "address": "10.2.40.1/26",
    "advertise": True,
}


TWO_HOURS: Final[dict[str, Json]] = {"mode": "server", "lease": "2h"}
LEASE_REFUSED: Final = "a lease of 2h is refused by the VCO; write one of 15m, 1h,"
FIXED_9: Final[list[Json]] = [{"mac": "00:00:5e:00:53:01", "address": "10.2.40.9"}]


@pytest.mark.parametrize(
    ("extra", "refused"),
    [
        (
            {
                "overrides": {
                    "vlans": {"corp": {"address": "10.2.10.1/24", "advertise": True}}
                }
            },
            "overrides.vlans.corp: corp is also in vlans; state it once",
        ),
        (
            {"local_vlans": {"cams": CAMS, "cams2": CAMS}},
            "local_vlans: VLAN ID 40 is used by cams, cams2",
        ),
        (
            {"local_vlans": {"cams": CAMS | {"pool": {"start": 50, "size": 20}}}},
            "local_vlans.cams.pool: the pool ends at offset 69, past the last host",
        ),
        (
            {"local_vlans": {"cams": CAMS | {"pool": {"start": 13, "size": 50}}}},
            "local_vlans.cams.pool: the pool is the one a /26 takes; leave pool out",
        ),
        (
            {
                "local_vlans": {
                    "cams": CAMS | {"dhcp": {"mode": "off"}, "fixed": FIXED_9}
                }
            },
            "local_vlans.cams.fixed: DHCP is off; fixed IPs need the DHCP server",
        ),
        (
            {
                "overrides": {
                    "vlans": {
                        "guest": {
                            "address": "10.2.20.1/24",
                            "advertise": True,
                            "dhcp": TWO_HOURS,
                        }
                    }
                }
            },
            f"overrides.vlans.guest.dhcp.server.lease: {LEASE_REFUSED}",
        ),
        (
            {"local_vlans": {"cams": CAMS | {"dhcp": TWO_HOURS}}},
            f"local_vlans.cams.dhcp.server.lease: {LEASE_REFUSED}",
        ),
    ],
)
def test_an_edge_vlan_stated_wrongly_is_refused(
    extra: Mapping[str, Json], refused: str
) -> None:
    [problem] = spoke_refusals(extra)
    assert refused in problem


def test_an_edge_states_its_vlans_whole_with_any_prefix_and_pool() -> None:
    pool: dict[str, Json] = {"start": 10, "size": 20}
    edge = spoke_edge(
        {
            "vlans": {"corp": {"address": "10.2.10.1/25", "pool": pool}},
            "overrides": {
                "vlans": {"guest": {"address": "10.2.20.1/25", "advertise": True}}
            },
            "local_vlans": {"cams": CAMS},
        }
    )
    assert edge.vlans["corp"].pool == Pool(start=10, size=20)
    assert edge.vlan_overrides["guest"].address == IPv4Interface("10.2.20.1/25")
    assert edge.local_vlans["cams"].vlan_id == 40
