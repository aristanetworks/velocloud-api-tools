import copy
from datetime import timedelta
from ipaddress import IPv4Network
from pathlib import Path
from typing import Any, cast

import pytest
import yaml
from pydantic import BaseModel, TypeAdapter, ValidationError
from pyvelo.config.flatten import flatten
from pyvelo.config.model import (
    AddressGroup,
    Edge,
    Profile,
    Target,
    json_schemas,
)
from pyvelo.config.model.common import Duration, SortedSet
from pyvelo.config.model.profile import PerEdge

DATA = Path(__file__).parent / "hub_and_spokes"
KINDS: dict[str, type[BaseModel]] = {
    "Target": Target,
    "AddressGroup": AddressGroup,
    "Profile": Profile,
    "Edge": Edge,
}


def load(name: str) -> dict[str, Any]:
    return cast("dict[str, Any]", yaml.safe_load((DATA / name).read_text()))


def refused(model: type[BaseModel], data: dict[str, Any]) -> str:
    with pytest.raises(ValidationError) as caught:
        model.model_validate(data)
    return str(caught.value)


@pytest.mark.parametrize(
    "name", sorted(str(p.relative_to(DATA)) for p in DATA.rglob("*.yaml"))
)
def test_hub_and_spokes_file_validates(name: str) -> None:
    data = load(name)
    resource = KINDS[data["kind"]].model_validate(data)
    assert (
        resource.model_dump(mode="json", exclude_defaults=True)["name"]
        == (data["name"])
    )


def test_spoke_profile_reads_as_written() -> None:
    profile = Profile.model_validate(load("profiles/ut1-spoke.yaml"))
    assert profile.vlans["guest"].dhcp.lease == timedelta(hours=4)
    trunk = profile.models["edge6X0"].interfaces["GE2"]
    assert trunk.model_dump(mode="json") == {
        "mode": "trunk",
        "vlans": ["corp", "guest", "voice"],
        "untagged": "drop",
    }
    assert flatten(profile).leaves[("vlans", "corp", "dhcp", "lease")] == "24h"


def test_json_schemas_cover_each_kind_with_field_docs() -> None:
    schemas = json_schemas()
    assert set(schemas) == {"Target", "AddressGroup", "Profile", "Edge"}
    texts = {kind: repr(schema) for kind, schema in schemas.items()}
    edge = cast("dict[str, Any]", schemas["Edge"])
    assert edge["properties"]["profile"]["description"]
    assert edge["properties"]["model"]["description"]
    assert all("description" in text for text in texts.values())


def test_duplicate_vlan_id_refused() -> None:
    data = load("profiles/ut1-spoke.yaml")
    data["vlans"]["guest"]["vlan_id"] = 10
    message = refused(Profile, data)
    assert "vlans" in message
    assert "corp, guest" in message


def test_unknown_port_in_model_section_refused() -> None:
    data = load("profiles/ut1-hub.yaml")
    data["models"]["edge6X0"]["interfaces"]["GE9"] = {"mode": "disabled"}
    message = refused(Profile, data)
    assert "models.edge6X0.interfaces" in message
    assert "unknown GE9" in message


def test_missing_port_in_model_section_refused() -> None:
    data = load("profiles/ut1-hub.yaml")
    del data["models"]["edge6X0"]["interfaces"]["SFP2"]
    message = refused(Profile, data)
    assert "models.edge6X0.interfaces" in message
    assert "missing SFP2" in message


def test_usb_port_in_model_section_refused() -> None:
    data = load("profiles/ut1-hub.yaml")
    data["models"]["edge6X0"]["interfaces"]["USB1"] = {"mode": "disabled"}
    assert "unknown USB1" in refused(Profile, data)


def test_edge_missing_port_refused() -> None:
    data = load("edges/ut1-spoke-1.yaml")
    del data["interfaces"]["GE5"]
    message = refused(Edge, data)
    assert "interfaces" in message
    assert "missing GE5" in message


def test_access_on_routed_only_port_refused() -> None:
    data = load("profiles/ut1-spoke.yaml")
    data["models"]["edge6X0"]["interfaces"]["LAG1"] = {
        "mode": "access",
        "vlan": "corp",
    }
    message = refused(Profile, data)
    assert "models.edge6X0.interfaces.LAG1" in message
    assert "routed" in message


def test_trunk_naming_unknown_vlan_refused() -> None:
    data = load("profiles/ut1-spoke.yaml")
    data["models"]["edge6X0"]["interfaces"]["GE2"]["vlans"] = ["corp", "lab"]
    message = refused(Profile, data)
    assert "models.edge6X0.interfaces.GE2.vlans" in message
    assert "lab" in message


def test_untagged_outside_trunk_vlans_refused() -> None:
    data = load("profiles/ut1-spoke.yaml")
    data["models"]["edge6X0"]["interfaces"]["GE2"] = {
        "mode": "trunk",
        "vlans": ["corp", "voice"],
        "untagged": "guest",
    }
    message = refused(Profile, data)
    assert "models.edge6X0.interfaces.GE2.untagged" in message
    assert "guest" in message


def test_repeated_firewall_rule_name_within_a_segment_refused() -> None:
    data = load("profiles/ut1-spoke.yaml")
    rules = data["segments"]["Global Segment"]["firewall"]
    rules.append(copy.deepcopy(rules[0]))
    message = refused(Profile, data)
    assert 'segments["Global Segment"].firewall' in message
    assert "block-x" in message


def test_wan_routed_port_stating_a_segment_refused() -> None:
    data = load("profiles/ut1-hub.yaml")
    data["models"]["edge6X0"]["interfaces"]["GE3"]["segment"] = "Global Segment"
    message = refused(Profile, data)
    assert "models.edge6X0.interfaces.GE3" in message
    assert "segment" in message


def test_lan_routed_port_without_a_segment_dumps_global_segment() -> None:
    data = load("profiles/ut1-hub.yaml")
    del data["models"]["edge6X0"]["interfaces"]["GE4"]["segment"]
    port = Profile.model_validate(data).models["edge6X0"].interfaces["GE4"]
    assert port.model_dump(mode="json", exclude_defaults=True) == {
        "mode": "routed",
        "role": "lan",
        "addressing": "static",
        "segment": "Global Segment",
    }


def test_neighbor_inbound_naming_no_filter_refused() -> None:
    data = load("edges/ut1-hub-1.yaml")
    bgp = data["segments"]["Global Segment"]["bgp"]
    bgp["neighbors"]["192.0.2.1"]["inbound"] = ["allow-lab"]
    message = refused(Edge, data)
    assert 'segments["Global Segment"].bgp.neighbors["192.0.2.1"].inbound' in message
    assert "allow-lab" in message


def test_gateway_outside_address_network_refused() -> None:
    data = load("edges/ut1-hub-1.yaml")
    data["interfaces"]["GE4"]["gateway"] = "198.51.100.1"
    assert "interfaces.GE4.gateway" in refused(Edge, data)


def test_per_edge_vlan_states_its_prefix_length() -> None:
    assert PerEdge(mode="per_edge").prefix_length == 24
    data = load("profiles/ut1-spoke.yaml")
    for length in (0, 33):
        data["vlans"]["corp"]["addressing"]["prefix_length"] = length
        assert "prefix_length" in refused(Profile, data)


def test_zero_lease_refused() -> None:
    data = load("profiles/ut1-spoke.yaml")
    data["vlans"]["corp"]["dhcp"]["lease"] = 0
    assert "lease" in refused(Profile, data)


@pytest.mark.parametrize("text", ["1:30", "0h", "-4h", "4w", True])
def test_duration_refuses_other_forms(text: object) -> None:
    with pytest.raises(ValidationError):
        TypeAdapter(Duration).validate_python(text)


@pytest.mark.parametrize(
    ("written", "seconds", "shown"),
    [("4h", 14400, "4h"), (14400, 14400, "4h"), ("90m", 5400, "90m"), (45, 45, "45s")],
)
def test_duration_round_trips(written: object, seconds: int, shown: str) -> None:
    adapter = TypeAdapter(Duration)
    value = adapter.validate_python(written)
    assert value == timedelta(seconds=seconds)
    assert adapter.dump_python(value, mode="json") == shown
    assert adapter.validate_python(shown) == value


def test_sorted_set_sorts_and_refuses_duplicates() -> None:
    adapter = TypeAdapter(SortedSet[IPv4Network])
    assert adapter.validate_python(["10.2.0.0/16", "10.1.0.0/16"]) == (
        IPv4Network("10.1.0.0/16"),
        IPv4Network("10.2.0.0/16"),
    )
    with pytest.raises(ValidationError, match=r"10\.1\.0\.0/16"):
        adapter.validate_python(["10.1.0.0/16", "10.1.0.0/16"])


def test_markers_reach_flatten() -> None:
    edge = flatten(Edge.model_validate(load("edges/ut1-hub-1.yaml")))
    assert edge.fixed == frozenset({("model",)})
    group = flatten(
        AddressGroup.model_validate(load("objects/address-groups/ut1-dc-servers.yaml"))
    )
    assert group.leaves[("prefixes", "10.99.0.0/16")] is True


def test_interface_modes_are_required_in_the_schema() -> None:
    defs = cast("dict[str, Any]", json_schemas()["Profile"])["$defs"]
    for name in ("Access", "Trunk", "Routed", "Disabled"):
        assert "mode" in defs[name]["required"]
