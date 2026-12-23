import copy
import dataclasses
from ipaddress import IPv4Address, IPv4Network
from typing import Any, Final
from uuid import UUID

import pytest
from lab_stages import WRITE_CHECKS, edge_at, edited, readable
from put_context import desired_at
from pyvelo.manage.bindings.bgp_get import BGP
from pyvelo.manage.bindings.desired import Desired, PutError
from pyvelo.manage.bindings.put_helpers import stamped
from pyvelo.manage.bindings.puts import BGP_PUT, EDGE_SEGMENT_PUTS
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.edge import Bgp, FilterRule, Neighbor
from pyvelo.manage.snapshot import EdgeWire
from wire_approx import differences

PROVISIONED: Final = "04-hub-edge-provisioned"
HUB_BGP: Final = "05-hub-edge-ge4-bgp"
LATER: Final = "1800000000000"
PEER: Final = IPv4Address("192.0.2.1")
DENY_ALL: Final = (FilterRule(prefix=IPv4Network("0.0.0.0/0"), action="deny"),)
SHORT_BLOCK: Final = {
    "asn": None,
    "enabled": False,
    "neighbors": [],
    "v6Detail": {
        "connectedRoutes": True,
        "defaultRoute": {"advertise": "CONDITIONAL", "enabled": False},
        "disableASPathCarryOver": False,
        "neighbors": [],
        "networks": [],
        "ospf": {"enabled": False, "metric": 20},
        "overlayPrefix": True,
        "propagateUplink": False,
    },
}


def hub_1(stage: str = HUB_BGP) -> EdgeWire:
    return edge_at(stage, "ut1-hub-1")[0]


def read(wire: EdgeWire, stage: str = HUB_BGP) -> Any:
    return readable(BGP.get(wire, edge_at(stage, "ut1-hub-1")[1]))


def entry(wire: EdgeWire) -> Any:
    data: Any = wire.modules["deviceSettings"]["data"]
    return next(e for e in data["segments"] if e["segment"]["name"] == GLOBAL_SEGMENT)


def block(wire: EdgeWire) -> Any:
    return entry(wire)["bgp"]


def later(stage: str = HUB_BGP) -> Desired:
    return dataclasses.replace(desired_at(stage), version=LATER)


def put(wire: EdgeWire, value: Bgp | None, ctx: Desired) -> EdgeWire:
    return BGP_PUT.put(wire, {GLOBAL_SEGMENT: value}, ctx)


def current() -> Bgp:
    return read(hub_1())[GLOBAL_SEGMENT]


def test_edge_segment_puts_are_registered() -> None:
    assert EDGE_SEGMENT_PUTS == (BGP_PUT,)


def test_bgp_put_writes_ASN_as_text() -> None:  # noqa: N802 (the VCO key is the point of the test)
    written = put(hub_1(PROVISIONED), Bgp(local_as=65000), desired_at(PROVISIONED))
    assert block(written)["ASN"] == "65000"


def test_bgp_put_migrates_a_lowercase_asn() -> None:
    def lowercase(modules: Any) -> None:
        found = modules["deviceSettings"]["data"]["segments"][0]["bgp"]
        found |= {"asn": "65000", "ASN": None}

    wire = edited(hub_1(), lowercase)
    written = put(wire, read(wire)[GLOBAL_SEGMENT], desired_at(HUB_BGP))
    assert block(written)["ASN"] == "65000"
    assert "asn" not in block(written)
    assert read(written)[GLOBAL_SEGMENT].local_as == 65000


def test_bgp_put_keeps_a_null_asn() -> None:
    written = put(hub_1(), current(), desired_at(HUB_BGP))
    assert "asn" in block(written)
    assert block(written)["asn"] is None


def test_new_filter_is_referenced_by_its_new_id() -> None:
    value = current()
    neighbor = value.neighbors[PEER].model_copy(
        update={"inbound": ("allow-dc", "deny-all")}
    )
    value = value.model_copy(
        update={
            "filters": value.filters | {"deny-all": DENY_ALL},
            "neighbors": {PEER: neighbor},
        }
    )
    written = put(hub_1(), value, later())
    old, new = block(written)["filters"]
    assert new["name"] == "deny-all"
    assert new["version"] == LATER
    assert UUID(new["id"]) != UUID(old["id"])
    assert block(written)["neighbors"][0]["inboundFilter"]["ids"] == [
        old["id"],
        new["id"],
    ]
    assert entry(written)["routeMapsVersion"] == LATER
    assert read(written)[GLOBAL_SEGMENT] == value


def test_unchanged_filters_keep_id_and_version() -> None:
    value = current()
    added = Neighbor(remote_as=65200, outbound=("allow-dc",))
    value = value.model_copy(
        update={"neighbors": value.neighbors | {IPv4Address("192.0.2.9"): added}}
    )
    written = put(hub_1(), value, later())
    assert block(written)["filters"] == block(hub_1())["filters"]
    assert entry(written)["routeMapsVersion"] == entry(hub_1())["routeMapsVersion"]
    first, second = block(written)["neighbors"]
    assert first == block(hub_1())["neighbors"][0]
    assert second["outboundFilter"]["ids"] == [first["inboundFilter"]["ids"][0]]
    assert read(written)[GLOBAL_SEGMENT] == value


def test_a_changed_filter_keeps_its_id() -> None:
    value = current()
    value = value.model_copy(update={"filters": value.filters | {"allow-dc": DENY_ALL}})
    written = put(hub_1(), value, later())
    (before,), (after,) = block(hub_1())["filters"], block(written)["filters"]
    assert after["id"] == before["id"]
    assert after["version"] == LATER
    assert read(written)[GLOBAL_SEGMENT] == value


def test_a_neighbor_naming_no_filter_is_refused() -> None:
    value = current()
    neighbor = Neighbor(remote_as=65100, inbound=("missing",))
    value = value.model_copy(update={"neighbors": {PEER: neighbor}})
    with pytest.raises(PutError, match="no filter named missing"):
        put(hub_1(), value, later())


def short_block(modules: Any) -> None:
    modules["deviceSettings"]["data"]["segments"][0]["bgp"] = copy.deepcopy(SHORT_BLOCK)


def test_bgp_on_over_a_short_block_writes_the_whole_default_block() -> None:
    wire = edited(hub_1(PROVISIONED), short_block)
    value = Bgp(local_as=65000)
    written = put(wire, value, desired_at(PROVISIONED))
    assert block(written) == stamped("bgp_block", neighbors=[], filters=[])
    assert read(written, PROVISIONED)[GLOBAL_SEGMENT] == value


def test_bgp_on_over_a_short_block_keeps_what_the_block_holds() -> None:
    def tuned(modules: Any) -> None:
        short_block(modules)
        found = modules["deviceSettings"]["data"]["segments"][0]["bgp"]
        found["v6Detail"]["ospf"]["metric"] = 30

    written = put(edited(hub_1(PROVISIONED), tuned), current(), later(PROVISIONED))
    assert block(written)["v6Detail"]["ospf"] == {"enabled": False, "metric": 30}
    assert block(written)["v6Detail"]["defaultRoute"]["defaultRouteFilterIds"] == [
        "sameAsOutbound"
    ]
    assert read(written, PROVISIONED)[GLOBAL_SEGMENT] == current()


def test_bgp_off_on_a_missing_block_writes_nothing() -> None:
    wire = hub_1(PROVISIONED)
    written = put(wire, None, desired_at(PROVISIONED))
    assert written.modules["deviceSettings"] == wire.modules["deviceSettings"]


def test_bgp_off_writes_the_stored_shape() -> None:
    def chk_14(step: str) -> EdgeWire:
        return edge_at(f"14-bgp-off.{step}", "chk-14-h", WRITE_CHECKS)[0]

    written = put(
        chk_14("0-setup"), None, desired_at("14-bgp-off.0-setup", WRITE_CHECKS)
    )
    stored = chk_14("1-bgp-off-only").modules["deviceSettings"]
    assert differences(stored, written.modules["deviceSettings"]) == []
    assert block(written)["enabled"] is False


def kept_as_stored(change: Any) -> None:
    wire = edited(hub_1(), change)
    written = put(wire, read(wire)[GLOBAL_SEGMENT], later())
    assert entry(written) == entry(wire)


def test_a_filter_rule_stored_without_exact_match_is_kept_as_stored() -> None:
    def no_exact_match(modules: Any) -> None:
        del modules["deviceSettings"]["data"]["segments"][0]["bgp"]["filters"][0][
            "rules"
        ][0]["match"]["exactMatch"]

    kept_as_stored(no_exact_match)


def test_a_neighbor_stored_with_its_address_as_an_int_is_kept_as_stored() -> None:
    def int_address(modules: Any) -> None:
        neighbor = modules["deviceSettings"]["data"]["segments"][0]["bgp"]["neighbors"]
        neighbor[0]["neighborIp"] = int(PEER)

    kept_as_stored(int_address)


def test_a_neighbor_as_stored_with_a_leading_zero_is_kept_as_stored() -> None:
    def leading_zero(modules: Any) -> None:
        neighbor = modules["deviceSettings"]["data"]["segments"][0]["bgp"]["neighbors"]
        neighbor[0]["neighborAS"] = "065100"

    kept_as_stored(leading_zero)


def test_removing_a_neighbor_drops_only_its_row() -> None:
    value = current()
    added = Neighbor(remote_as=65200, inbound=("allow-dc",))
    both = value.neighbors | {IPv4Address("192.0.2.3"): added}
    two = put(hub_1(), value.model_copy(update={"neighbors": both}), later())
    kept = {k: v for k, v in both.items() if k != PEER}
    written = put(two, value.model_copy(update={"neighbors": kept}), later())
    assert block(written)["neighbors"] == block(two)["neighbors"][1:]
    assert block(written)["filters"] == block(two)["filters"]
    assert read(written)[GLOBAL_SEGMENT].neighbors == kept
