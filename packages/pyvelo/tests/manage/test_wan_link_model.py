import shutil
from pathlib import Path
from typing import Any, Final

import pytest
import yaml
from pydantic import TypeAdapter, ValidationError
from pyvelo.manage.flatten import flatten
from pyvelo.manage.load import load_documents
from pyvelo.manage.model import Edge
from pyvelo.manage.model.wan_link import ManualBandwidth, StaticSla, WanLink
from pyvelo.manage.owned import owned
from pyvelo.manage.problems import DocumentError
from schedule_helpers import HUB_AND_SPOKES

SLA: Final = {"latency_ms": 50, "jitter_ms": 10, "loss_pct": 1}
PRIVATE: Final[dict[str, Any]] = {
    "mode": "private",
    "interfaces": ["GE4", "GE3"],
    "description": "LTE backup",
    "access": "wireless",
    "source": "192.0.2.10",
    "next_hop": "192.0.2.1",
    "vlan": 104,
    "bandwidth": {"up_mbps": 50, "down_mbps": 1.5},
    "link_mode": "backup",
    "min_active_links": 2,
    "sdwan_reachable": True,
    "backup_reachable": False,
    "classes_of_service": {
        "strict_ip_precedence": True,
        "classes": {
            "voice": {
                "dscp": ["EF"],
                "bandwidth_pct": 30,
                "static_sla": SLA,
            },
            "data": {
                "dscp": ["AF12", "AF11"],
                "bandwidth_pct": 70,
                "default": True,
                "policing": True,
                "static_sla": {"latency_ms": 80, "jitter_ms": 20, "loss_pct": 0.5},
            },
        },
    },
    "mtu": 1400,
    "path_mtu_discovery": False,
    "overhead_bytes": 28,
    "dynamic_bandwidth": True,
    "udp_hole_punching": True,
}
PUBLIC: Final[dict[str, Any]] = {"mode": "public", "interfaces": ["GE3"]}
VOICE: Final = ("classes_of_service", "classes", "voice")


@pytest.mark.parametrize(
    ("stated", "shown"),
    [(10, "10"), (10.0, "10.0"), (2.5, "2.5"), ("10", "10"), ("2.5", "2.5")],
)
def test_a_number_is_kept_as_it_is_stated(stated: float | str, shown: str) -> None:
    bandwidth = ManualBandwidth.model_validate({"up_mbps": stated, "down_mbps": 1})
    assert bandwidth.model_dump_json() == f'{{"up_mbps":{shown},"down_mbps":1}}'


def test_the_schema_takes_a_whole_number_or_a_fraction_as_a_number() -> None:
    schema = TypeAdapter(StaticSla).json_schema()
    assert schema["properties"]["loss_pct"]["$ref"] == "#/$defs/Number"
    assert schema["$defs"]["Number"] == {"type": "number"}


def edge(wan_links: dict[str, Any] | None) -> dict[str, Any]:
    data = yaml.safe_load((HUB_AND_SPOKES / "edges/ut1-spoke-1.yaml").read_text())
    return data if wan_links is None else data | {"wan_links": wan_links}


def changed(base: dict[str, Any], path: tuple[str, ...], *, to: Any) -> dict[str, Any]:
    if not path:
        return to
    head, *rest = path
    inner = base.get(head, {})
    return base | {head: changed(inner, tuple(rest), to=to)}


def refused(wan_links: dict[str, Any]) -> str:
    with pytest.raises(ValidationError) as caught:
        Edge.model_validate(edge(wan_links))
    return str(caught.value)


def test_a_link_reads_as_written_with_ports_and_tags_sorted() -> None:
    link = WanLink.model_validate(PRIVATE)
    dumped = link.model_dump(mode="json", exclude_defaults=True)
    assert dumped == PRIVATE | {
        "interfaces": ["GE3", "GE4"],
        "classes_of_service": changed(
            PRIVATE["classes_of_service"],
            ("classes", "data", "dscp"),
            to=["AF11", "AF12"],
        ),
    }


def test_a_public_link_states_only_mode_and_ports() -> None:
    link = WanLink.model_validate(PUBLIC)
    assert link.model_dump(mode="json", exclude_defaults=True) == PUBLIC
    assert link.bandwidth.model_dump() == {"measured": "slow_start"}
    assert link.mtu == 1500


def test_wan_links_absent_is_none_and_stated_empty_is_empty() -> None:
    assert Edge.model_validate(edge(None)).wan_links is None
    assert Edge.model_validate(edge({})).wan_links == {}


@pytest.mark.parametrize(
    ("links", "message"),
    [
        (
            {"a": PUBLIC | {"interfaces": []}},
            "wan_links.a.interfaces\n  Value should have at least 1 item",
        ),
        (
            {"a": PUBLIC | {"source": "192.0.2.10"}},
            "wan_links.a: state source and next_hop together, or neither",
        ),
        (
            {"a": PUBLIC | {"source": "192.0.2.1", "next_hop": "192.0.2.1"}},
            "wan_links.a.next_hop: next_hop must differ from source",
        ),
        (
            {"a": PUBLIC | {"min_active_links": 2}},
            "wan_links.a.min_active_links: only a backup or hot_standby link",
        ),
        (
            {"a": PUBLIC | {"link_mode": "standby"}},
            "wan_links.a.link_mode\n  Input should be 'active', 'backup' or",
        ),
        (
            {"a": PUBLIC | {"sdwan_reachable": True}},
            "wan_links.a.sdwan_reachable: only a private link has sdwan_reachable",
        ),
        (
            {"a": changed(PRIVATE, ("sdwan_reachable",), to=False)},
            "wan_links.a.backup_reachable: backup_reachable applies only with",
        ),
        (
            {"a": PUBLIC | {"static_sla": SLA}},
            "wan_links.a.static_sla: only a private link has static_sla",
        ),
        (
            {"a": PUBLIC | {"classes_of_service": PRIVATE["classes_of_service"]}},
            "wan_links.a.classes_of_service: only a private link has",
        ),
        (
            {"a": PRIVATE | {"static_sla": SLA}},
            "wan_links.a.static_sla: with classes_of_service, state static_sla on each",
        ),
        (
            {"a": changed(PRIVATE, (*VOICE, "default"), to=True)},
            (
                "wan_links.a.classes_of_service.classes: exactly one class is the"
                " default; found 2"
            ),
        ),
        (
            {"a": changed(PRIVATE, (*VOICE, "dscp"), to=["EF", "AF11"])},
            "classes: DSCP tag AF11 is in more than one class",
        ),
        (
            {"a": changed(PRIVATE, (*VOICE, "static_sla"), to=None)},
            "classes: state static_sla on every class or on none",
        ),
        (
            {"a": changed(PRIVATE, (*VOICE, "bandwidth_pct"), to=101)},
            "bandwidth_pct\n  Input should be less than or equal to 100",
        ),
        (
            {"a": changed(PRIVATE, (*VOICE, "dscp"), to=["XX"])},
            "dscp.0\n  Input should be 'CS0'",
        ),
        (
            {
                "a": changed(
                    PRIVATE,
                    ("classes_of_service", "classes"),
                    to={
                        f"c{n}": {"dscp": [f"CS{n}"], "bandwidth_pct": 1}
                        | {"default": n == 0}
                        for n in range(8)
                    }
                    | {"c8": {"dscp": ["EF"], "bandwidth_pct": 1}},
                )
            },
            "classes: state 1 to 8 classes, not 9",
        ),
        (
            {"a": PUBLIC, "b": PUBLIC},
            "wan_links: GE3 carries more than one link without source and next_hop",
        ),
        (
            {"a": PUBLIC | {"vlan": 104}, "b": PUBLIC | {"vlan": 104}},
            "wan_links: GE3 VLAN 104 carries more than one link without source",
        ),
        (
            {"a": PUBLIC | {"renamed_from": "a"}},
            "wan_links.a.renamed_from: renamed_from is the resource's own name",
        ),
        (
            {"a": PUBLIC | {"renamed_from": "b"}, "b": PRIVATE},
            "wan_links.a.renamed_from: wan_links still states b; remove it or drop",
        ),
        (
            {
                "a": PUBLIC | {"renamed_from": "old"},
                "b": PRIVATE | {"renamed_from": "old"},
            },
            "wan_links.b.renamed_from: old is renamed to both a and b",
        ),
        (
            {"a": PUBLIC | {"overhead_bytes": 129}},
            "overhead_bytes\n  Input should be less than or equal to 128",
        ),
        (
            {"a": PUBLIC | {"vlan": 1}},
            "wan_links.a.vlan\n  Input should be greater than or equal to 2",
        ),
    ],
)
def test_wan_link_refusals(links: dict[str, Any], message: str) -> None:
    assert message in refused(links)


@pytest.mark.parametrize(
    "links",
    [
        {"a": PUBLIC, "b": PUBLIC | {"source": "192.0.2.10", "next_hop": "192.0.2.1"}},
        {"a": PUBLIC | {"vlan": 104}, "b": PUBLIC | {"vlan": 105}},
        {
            "a": PUBLIC,
            "b": PRIVATE | {"interfaces": ["GE4"], "source": None, "next_hop": None},
        },
        {"a": PUBLIC | {"renamed_from": "old"}},
    ],
)
def test_wan_links_accepted(links: dict[str, Any]) -> None:
    assert Edge.model_validate(edge(links)).wan_links is not None


def test_a_stated_mtu_compares_and_an_absent_one_reads_as_1500() -> None:
    observed = Edge.model_validate(edge({"a": PUBLIC | {"mtu": 1500}}))
    mtu = ("wan_links", "a", "mtu")
    for stated_mtu in (1400, None):
        link = PUBLIC if stated_mtu is None else PUBLIC | {"mtu": stated_mtu}
        stated = Edge.model_validate(edge({"a": link}))
        found = owned(Edge, None, flatten(stated), flatten(observed), stand_in=False)
        assert found.verdict(mtu) == "compare"
    link = Edge.model_validate(edge({"a": PUBLIC})).wan_links
    assert link is not None
    assert link["a"].mtu == 1500


def test_absent_wan_links_are_left_to_the_vco() -> None:
    observed = Edge.model_validate(edge({"a": PUBLIC}))
    absent = Edge.model_validate(edge(None))
    found = owned(Edge, None, flatten(absent), flatten(observed), stand_in=False)
    assert found.verdict(("wan_links", "a", "mode")) == "nothing"


@pytest.mark.parametrize("bandwidth", ["burst", "5", "null"])
def test_a_bandwidth_that_is_not_a_mapping_is_a_document_problem(
    tmp_path: Path, bandwidth: str
) -> None:
    root = tmp_path / "docs"
    shutil.copytree(HUB_AND_SPOKES, root)
    file = root / "edges" / "ut1-spoke-1.yaml"
    stated = "wan_links:\n  a:\n    mode: public\n    interfaces: [GE3]\n"
    _ = file.write_text(
        f"{file.read_text(encoding='utf-8')}{stated}    bandwidth: {bandwidth}\n",
        encoding="utf-8",
    )
    with pytest.raises(DocumentError) as raised:
        _ = load_documents(root)
    assert any("wan_links.a.bandwidth" in p.location for p in raised.value.problems)


def test_a_partial_manual_bandwidth_names_the_missing_field() -> None:
    text = refused({"a": PUBLIC | {"bandwidth": {"up_mbps": 10}}})
    assert "down_mbps" in text
    assert "measured" not in text


def test_no_classes_report_only_the_class_count() -> None:
    text = refused({"a": changed(PRIVATE, ("classes_of_service", "classes"), to={})})
    assert "state 1 to 8 classes, not 0" in text
    assert "exactly one class" not in text
