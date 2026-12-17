import copy
import dataclasses
from ipaddress import IPv4Interface, IPv4Network

from lab_stages import categories, snapshot
from pyvelo.config.bindings.base import Names, Unrepresentable
from pyvelo.config.bindings.helpers import (
    cidr,
    expect,
    module_data,
    refs,
    segment_name,
)
from pyvelo.config.bindings.resources_get import (
    EDGE_LICENCE,
    EDGE_MODEL,
    EDGE_PROFILE,
    address_group_prefixes,
)
from pyvelo.config.model import Edge
from pyvelo.config.model.common import lan_ports
from pyvelo.config.model.edge import EdgeInterface, EdgeVlan
from pyvelo.config.read import observed_flat, read_address_group, read_edge
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import Json

GROUP = "ut1-dc-servers"


def group_row() -> dict[str, Json]:
    return copy.deepcopy(snapshot("01-address-group").address_groups[GROUP])


def group_names() -> Names:
    return Names.of(snapshot("01-address-group"))


def entry(row: dict[str, Json]) -> dict[str, Json]:
    data = row["data"]
    assert isinstance(data, list)
    assert isinstance(data[0], dict)
    return data[0]


def identity(wire: EdgeWire, names: Names) -> dict[str, object]:
    return {
        b.field: b.get(wire, names) for b in (EDGE_PROFILE, EDGE_MODEL, EDGE_LICENCE)
    }


def test_address_group_reads_its_prefixes() -> None:
    row = group_row()
    assert row["data"] == [
        {"ip": "10.99.0.0", "mask": "255.255.0.0", "rule_type": "prefix"}
    ]
    observation = read_address_group(row, group_names())
    assert observation.value.model_dump() == {
        "kind": "AddressGroup",
        "version": 1,
        "name": GROUP,
        "prefixes": (IPv4Network("10.99.0.0/16"),),
    }
    assert observation.held == {}


def test_address_group_with_a_range_rule_type_is_unrepresentable() -> None:
    row = group_row()
    entry(row)["rule_type"] = "range"
    assert address_group_prefixes(row) == Unrepresentable(
        "address group 'ut1-dc-servers' entry 10.99.0.0/255.255.0.0:"
        ' rule_type is "range", not "prefix"'
    )
    observation = read_address_group(row, group_names())
    assert observation.held == {
        ("prefixes",): "address group 'ut1-dc-servers' entry 10.99.0.0/255.255.0.0:"
        ' rule_type is "range", not "prefix"'
    }


def test_address_group_with_host_bits_in_ip_is_unrepresentable() -> None:
    row = group_row()
    entry(row)["ip"] = "10.99.0.1"
    assert address_group_prefixes(row) == Unrepresentable(
        "address group 'ut1-dc-servers' entry 10.99.0.1/255.255.0.0:"
        " the address has host bits set"
    )


def test_address_group_with_empty_data_holds_its_prefixes() -> None:
    row = group_row()
    row["data"] = []
    observation = read_address_group(row, group_names())
    assert observation.held == {
        ("prefixes",): "Value should have at least 1 item after validation, not 0"
    }
    assert observed_flat(observation).leaves == {
        ("kind",): "AddressGroup",
        ("version",): 1,
        ("name",): GROUP,
    }


def test_edge_identity() -> None:
    hub = snapshot("04-hub-edge-provisioned")
    licence = hub.edges["ut1-hub-1"].record["licenses"]
    assert isinstance(licence, list)
    assert len(licence) == 1
    assert isinstance(licence[0], dict)
    assert identity(hub.edges["ut1-hub-1"], Names.of(hub)) == {
        "profile": "ut1-hub",
        "model": "edge6X0",
        "licence": licence[0]["name"],
    }
    activated = snapshot("19-spoke1-activated")
    spoke = activated.edges["ut1-spoke-1"]
    assert spoke.record["modelNumber"] == "edge620"
    assert EDGE_MODEL.get(spoke, Names.of(activated)) == "edge6X0"
    observation = read_edge(spoke, Names.of(activated))
    assert observation.held == {}
    assert observation.value == Edge(
        kind="Edge",
        name="ut1-spoke-1",
        profile="ut1-spoke",
        model="edge6X0",
        licence=str(licence[0]["name"]),
        vlans={
            "corp": EdgeVlan(address=IPv4Interface("10.1.10.1/24")),
            "guest": EdgeVlan(address=IPv4Interface("10.1.20.1/24")),
        },
        interfaces=dict.fromkeys(lan_ports("edge6X0"), EdgeInterface()),
    )


def test_edge_with_no_licenses_reads_no_licence() -> None:
    stage = snapshot("04-hub-edge-provisioned")
    wire = stage.edges["ut1-hub-1"]
    record = {**wire.record, "licenses": []}
    edge = EdgeWire(record, wire.modules, wire.profile)
    assert EDGE_LICENCE.get(edge, Names.of(stage)) is None


def test_edge_with_two_licenses_holds_its_whole_identity() -> None:
    stage = snapshot("04-hub-edge-provisioned")
    wire = stage.edges["ut1-hub-1"]
    record: dict[str, Json] = {
        **wire.record,
        "licenses": [{"id": 1, "name": "A"}, {"id": 2, "name": "B"}],
    }
    edge = EdgeWire(record, wire.modules, wire.profile)
    reason = "edge 'ut1-hub-1': licenses 'A', 'B'; the files state one"
    assert set(identity(edge, Names.of(stage)).values()) == {Unrepresentable(reason)}
    assert read_edge(edge, Names.of(stage)).held == {
        ("profile",): reason,
        ("model",): reason,
        ("licence",): reason,
    }


def test_edge_with_unknown_model_number_holds_its_whole_identity() -> None:
    stage = snapshot("04-hub-edge-provisioned")
    wire = stage.edges["ut1-hub-1"]
    edge = EdgeWire(
        {**wire.record, "modelNumber": "edge9999"}, wire.modules, wire.profile
    )
    reason = "edge 'ut1-hub-1': modelNumber 'edge9999' is no known family"
    assert set(identity(edge, Names.of(stage)).values()) == {Unrepresentable(reason)}


def test_names_of_a_snapshot() -> None:
    stage = snapshot("19-spoke1-activated")
    names = Names.of(stage)
    assert (names.categories[5], names.categories[19]) == (
        "Business Collaboration",
        "Web",
    )
    assert names == Names(
        edges={
            "492a67e5-ba42-5b39-b989-7307e2761e1f": "ut1-hub-1",
            "e2edf7e2-e475-54f4-bcdb-11a658a58c4a": "ut1-spoke-1",
            "e8ef2ac3-31fb-555c-a720-def885f72e56": "ut1-spoke-2",
        },
        address_groups={"98be9510-8085-537f-aff0-830bccf0e98d": GROUP},
        applications={1465: "Speedtest", 183: "Skype", 767: "Box", 844: "Salesforce"},
        categories=categories(),
        application_categories={1465: 7, 183: 5, 767: 7, 844: 4},
        hub_roles={
            "6af6f14a-a252-5673-a8df-674443f70b9c": {
                "backHaulEdge": True,
                "edgeHub": True,
                "edgeToEdgeBridge": False,
            }
        },
        edge_families=dict.fromkeys(
            ("ut1-hub-1", "ut1-spoke-1", "ut1-spoke-2"), "edge6X0"
        ),
    )


def test_module_data_is_the_module_data() -> None:
    hub = snapshot("04-hub-edge-provisioned").profiles["ut1-hub"]
    assert module_data(hub, "deviceSettings") is hub.modules["deviceSettings"]["data"]


def test_refs_reads_one_row_or_a_list() -> None:
    hub = snapshot("04-hub-edge-provisioned").profiles["ut1-hub"]
    rows = refs(hub, "deviceSettings", "deviceSettings:segment")
    assert [row["name"] for row in rows] == ["Global Segment"]
    assert refs(hub, "deviceSettings", "deviceSettings:none") == []
    bare = dataclasses.replace(hub, modules={})
    assert refs(bare, "deviceSettings", "deviceSettings:segment") == []


def test_expect_names_the_first_differing_key() -> None:
    row: dict[str, Json] = {"a": 1, "b": True}
    assert expect("item", row, {"a": 1, "b": True}) is None
    assert expect("item", row, {"a": 1, "b": 1}) == Unrepresentable(
        "item: b is true, not 1"
    )
    assert expect("item", row, {"c": "x"}) == Unrepresentable(
        'item: c is absent, not "x"'
    )


def test_cidr_takes_a_length_or_a_dotted_mask() -> None:
    assert cidr("10.1.10.1", 24) == IPv4Interface("10.1.10.1/24")
    assert cidr("10.1.10.1", "255.255.255.0") == IPv4Interface("10.1.10.1/24")


def test_segment_name_reads_the_embedded_segment() -> None:
    hub = snapshot("04-hub-edge-provisioned").profiles["ut1-hub"]
    segments = module_data(hub, "deviceSettings")["segments"]
    assert isinstance(segments, list)
    assert isinstance(segments[0], dict)
    assert segment_name(segments[0]) == "Global Segment"


def test_address_group_reads_a_prefix_length_mask() -> None:
    row = group_row()
    entry(row)["mask"] = 24
    assert address_group_prefixes(row) == (IPv4Network("10.99.0.0/24"),)


def test_address_group_entry_without_an_ip_is_unrepresentable() -> None:
    row = group_row()
    del entry(row)["ip"]
    assert address_group_prefixes(row) == Unrepresentable(
        "address group 'ut1-dc-servers' entry None/255.255.0.0: ip: Field required"
    )


def hub_with(**record: Json) -> tuple[EdgeWire, Names]:
    stage = snapshot("04-hub-edge-provisioned")
    wire = stage.edges["ut1-hub-1"]
    return EdgeWire({**wire.record, **record}, wire.modules, wire.profile), Names.of(
        stage
    )


def test_edge_identity_reads_whatever_licence_id_or_edge_name_it_states() -> None:
    edge, names = hub_with(licenses=[{"id": "7", "name": "x"}], name=7)
    assert identity(edge, names) == {
        "profile": "ut1-hub",
        "model": "edge6X0",
        "licence": "x",
    }


def test_edge_with_a_null_licence_name_reads_no_licence() -> None:
    edge, names = hub_with(licenses=[{"id": 1, "name": None}])
    assert identity(edge, names) == {
        "profile": "ut1-hub",
        "model": "edge6X0",
        "licence": None,
    }


def test_edge_record_of_another_shape_holds_its_whole_identity() -> None:
    edge, names = hub_with(modelNumber=7)
    reason = "edge 'ut1-hub-1': modelNumber: Input should be a valid string"
    assert set(identity(edge, names).values()) == {Unrepresentable(reason)}
