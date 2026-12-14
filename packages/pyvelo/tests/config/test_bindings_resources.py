import copy
from ipaddress import IPv4Interface, IPv4Network

from lab_stages import snapshot
from pyvelo.config.bindings.base import Names, Unrepresentable
from pyvelo.config.bindings.helpers import (
    cidr,
    expect,
    module_data,
    refs,
    segment_name,
)
from pyvelo.config.bindings.resources import EdgeIdentity, address_group_prefixes
from pyvelo.config.model import Edge
from pyvelo.config.read import read_address_group, read_edge
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import Json

GROUP = "ut1-dc-servers"


def group_row() -> dict[str, Json]:
    return copy.deepcopy(snapshot("01-address-group").address_groups[GROUP])


def identity(wire: EdgeWire, names: Names) -> dict[str, object]:
    return {
        f: EdgeIdentity(f).get(wire, names) for f in ("profile", "model", "licence")
    }


def test_address_group_reads_its_prefixes() -> None:
    row = group_row()
    assert row["data"] == [
        {"ip": "10.99.0.0", "mask": "255.255.0.0", "rule_type": "prefix"}
    ]
    observation = read_address_group(GROUP, row)
    assert observation.value.model_dump() == {
        "kind": "AddressGroup",
        "version": 1,
        "name": GROUP,
        "prefixes": (IPv4Network("10.99.0.0/16"),),
    }
    assert observation.held == {}


def test_address_group_with_a_range_rule_type_is_unrepresentable() -> None:
    row = group_row()
    row["data"] = [{"ip": "10.99.0.0", "mask": "255.255.0.0", "rule_type": "range"}]
    assert address_group_prefixes(row) == Unrepresentable(
        "address group 'ut1-dc-servers' entry 10.99.0.0/255.255.0.0:"
        ' rule_type is "range", not "prefix"'
    )
    assert set(read_address_group(GROUP, row).held) == {("prefixes",)}


def test_address_group_with_host_bits_in_ip_is_unrepresentable() -> None:
    row = group_row()
    row["data"] = [{"ip": "10.99.0.1", "mask": "255.255.0.0", "rule_type": "prefix"}]
    assert address_group_prefixes(row) == Unrepresentable(
        "address group 'ut1-dc-servers' entry 10.99.0.1/255.255.0.0:"
        " the address has host bits set"
    )


def test_address_group_with_empty_data_holds_the_whole_group() -> None:
    row = group_row()
    row["data"] = []
    observation = read_address_group(GROUP, row)
    assert observation.held == {
        (): "prefixes: Value should have at least 1 item after validation, not 0"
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
    assert EdgeIdentity("model").get(spoke, Names.of(activated)) == "edge6X0"
    observation = read_edge("ut1-spoke-1", spoke, Names.of(activated))
    assert isinstance(observation.value, Edge)
    assert observation.value.model == "edge6X0"
    assert observation.value.profile == "ut1-spoke"


def test_edge_with_no_licenses_reads_no_licence() -> None:
    stage = snapshot("04-hub-edge-provisioned")
    wire = stage.edges["ut1-hub-1"]
    record = {**wire.record, "licenses": []}
    edge = EdgeWire(record, wire.modules, wire.profile)
    assert EdgeIdentity("licence").get(edge, Names.of(stage)) is None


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
    held = read_edge("ut1-hub-1", edge, Names.of(stage)).held
    assert {p: held[p] for p in [("profile",), ("model",), ("licence",)]} == {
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
    assert names.edges["e2edf7e2-e475-54f4-bcdb-11a658a58c4a"] == "ut1-spoke-1"
    assert names.address_groups == {"98be9510-8085-537f-aff0-830bccf0e98d": GROUP}
    assert names.applications[844] == "Salesforce"


def test_module_data_of_a_missing_module_is_empty() -> None:
    hub = snapshot("04-hub-edge-provisioned").profiles["ut1-hub"]
    assert module_data(hub, "missing") == {}
    assert "segments" in module_data(hub, "deviceSettings")


def test_refs_reads_one_row_or_a_list() -> None:
    hub = snapshot("04-hub-edge-provisioned").profiles["ut1-hub"]
    rows = refs(hub, "deviceSettings", "deviceSettings:segment")
    assert [row["name"] for row in rows] == ["Global Segment"]
    assert refs(hub, "deviceSettings", "deviceSettings:none") == []
    assert refs(hub, "missing", "deviceSettings:segment") == []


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
