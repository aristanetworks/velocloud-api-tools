from collections.abc import Mapping
from typing import Any, Final

import pytest
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.contracts import ModuleStep
from pyvelo.engine.document import plan_edits, read_document
from pyvelo.engine.export import named
from pyvelo.engine.facts import Facts, SegmentFact
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.records import Context
from pyvelo.engine.schedule import Plan
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from segment_helpers import GLOBAL, qos_entry

from .engine.document_support import profile_for
from .test_new_item_ids import (
    RULES,
    SHOWN_BGP,
    STORED_FILTER_ID,
    UUID,
    bgp_document,
    ds_stored,
    neighbor,
    new_filter,
    plan,
    save,
    sent_bgp,
    store,
    text,
)

type Raw = dict[str, Any]

DS: Final = schema_of(MODULE_ROOTS["deviceSettings"])
QOS: Final = schema_of(MODULE_ROOTS["QOS"])
WAN: Final = schema_of(MODULE_ROOTS["WAN"])
CONFIG: Final = 100
IDS: Final = {"deviceSettings": 10, "QOS": 11, "WAN": 13}
FACTS: Final = Facts(
    segments={GLOBAL[0]: SegmentFact(GLOBAL[3], GLOBAL[1], GLOBAL[2])},
    models={CONFIG: "edge6X0"},
)
PROFILE: Final[Raw] = {"deviceSettings": ds_stored({})}
GOLD: Final = "00000000-0000-4000-8000-0000000000c1"
LINK: Final = "00000000-0000-4000-8000-0000000000a1"
OTHER_LINK: Final = "00000000-0000-4000-8000-0000000000a2"
OTHER_GOLD: Final = "00000000-0000-4000-8000-0000000000c2"
SEGMENT: Final = GLOBAL[1]
UNKNOWN_ID: Final = "0bad0bad-0000-4000-8000-0000000000ff"


def cos(name: str, class_id: str | None = None) -> Raw:
    held: Raw = {"name": name, "dscpTags": [], "bandwidthPct": 50}
    return held if class_id is None else {**held, "id": class_id}


def wan(*classes: Raw) -> Raw:
    link = {
        "logicalId": "logical-MPLS",
        "internalId": LINK,
        "addressingVersion": "IPv4",
        "discovery": "USER_DEFINED",
        "mode": "PRIVATE",
        "type": "WIRED",
        "name": "MPLS",
        "interfaces": ["GE3"],
        "classesOfService": {"classesOfService": list(classes)},
    }
    return {"links": [link], "networks": []}


def via(class_ref: str, link: str = LINK) -> Raw:
    action = {"linkInternalLogicalId": link, "linkCosLogicalId": class_ref}
    return {
        "name": "Via",
        "match": {},
        "action": {"routeType": "edge2Cloud", "edge2CloudRouteAction": action},
    }


def edge(*classes: Raw, rules: list[Raw] | None = None) -> Raw:
    return {
        "deviceSettings": ds_stored({}),
        "QOS": {"segments": [qos_entry(GLOBAL, rules=rules)]},
        "WAN": wan(*classes),
    }


def plan_edge(stored: Mapping[str, Any], documents: Mapping[str, Any]) -> Plan:
    units = {m: Unit(m, IDS[m], 5, data, {}) for m, data in stored.items()}
    return plan_configuration(
        "edge",
        CONFIG,
        units,
        documents,
        FACTS,
        Context(route_services=FACTS),
        profile=PROFILE,
    )


def written(planned: Plan, module: str) -> Any:
    (data,) = [
        s.data
        for each in planned.rounds
        for s in each
        if isinstance(s, ModuleStep) and s.module == module
    ]
    return data


def rounds(planned: Plan) -> list[list[str]]:
    assert refusals(planned.findings) == ()
    return [
        [s.module for s in each if isinstance(s, ModuleStep)] for each in planned.rounds
    ]


def add_rule(class_ref: str, link: str = LINK) -> Raw:
    added = {"_op": "add", **via(class_ref, link)}
    return {"segments": {SEGMENT: {"rules": {"Via": added}}}}


def rule_class(planned: Plan) -> object:
    (segment,) = written(planned, "QOS")["segments"]
    (rule,) = [r for r in segment["rules"] if r["name"] == "Via"]
    return rule["action"]["edge2CloudRouteAction"]["linkCosLogicalId"]


def class_ids(planned: Plan) -> dict[str, object]:
    (link,) = written(planned, "WAN")["links"]
    return {
        c["name"]: c.get("id") for c in link["classesOfService"]["classesOfService"]
    }


NAMED: Final = bgp_document(
    {
        "filters": {"to-hub": new_filter()},
        "neighbors": {
            "192.0.2.1": neighbor("to-hub", defaultRouteFilterIds=["to-hub"])
        },
    }
)


def test_a_neighbor_naming_a_new_filter_plans_with_its_token_and_saves() -> None:
    client = store({"deviceSettings": ds_stored({})})
    reviewed = plan(client, "profile", NAMED)
    fresh = plan(client, "profile", NAMED)

    shown = text(fresh, "profile")
    assert shown == text(reviewed, "profile")
    assert not UUID.search(shown)
    assert shown.count(f"<new: {SHOWN_BGP}.filters[to-hub]>") >= 3
    assert save(client, "profile", fresh, reviewed).ok
    bgp = sent_bgp(client)
    (made,) = bgp["filters"]
    (item,) = bgp["neighbors"]
    assert UUID.fullmatch(made["id"])
    assert item["inboundFilter"]["ids"] == [made["id"]]
    assert item["defaultRouteFilterIds"] == [made["id"]]


def test_a_neighbor_naming_a_stored_filter_refers_to_its_stored_id() -> None:
    held = {"id": STORED_FILTER_ID, "name": "kept", "rules": RULES}
    client = store({"deviceSettings": ds_stored({"filters": [held]})})
    documents = bgp_document({"neighbors": {"192.0.2.1": neighbor("kept")}})

    planned = plan(client, "profile", documents)
    assert save(client, "profile", planned, planned).ok
    (item,) = sent_bgp(client)["neighbors"]
    assert item["inboundFilter"]["ids"] == [STORED_FILTER_ID]


def test_a_neighbor_naming_a_filter_renamed_in_the_same_document_keeps_its_id() -> None:
    held = {"id": STORED_FILTER_ID, "name": "old", "rules": RULES}
    client = store({"deviceSettings": ds_stored({"filters": [held]})})
    renamed = {"id": STORED_FILTER_ID, "name": "new", "rules": RULES}
    documents = bgp_document(
        {"filters": [renamed], "neighbors": {"192.0.2.1": neighbor("new")}}
    )

    planned = plan(client, "profile", documents)
    assert save(client, "profile", planned, planned).ok
    bgp = sent_bgp(client)
    assert [f["name"] for f in bgp["filters"]] == ["new"]
    (item,) = bgp["neighbors"]
    assert item["inboundFilter"]["ids"] == [STORED_FILTER_ID]


def test_a_name_matching_no_filter_is_refused() -> None:
    documents = bgp_document({"neighbors": {"192.0.2.1": neighbor("nowhere")}})
    units = {"deviceSettings": Unit("deviceSettings", 11, "1", ds_stored({}), {})}

    planned = plan_configuration(
        "profile", CONFIG, units, documents, Facts(), Context()
    )

    (found,) = refusals(planned.findings)
    assert found.rule == "names"
    assert found.data["text"] == "nowhere"


def test_an_id_matching_no_filter_is_refused_naming_the_list() -> None:
    documents = bgp_document({"neighbors": {"192.0.2.1": neighbor(UNKNOWN_ID)}})
    units = {"deviceSettings": Unit("deviceSettings", 11, "1", ds_stored({}), {})}

    planned = plan_configuration(
        "profile", CONFIG, units, documents, Facts(), Context()
    )

    (found,) = refusals(planned.findings)
    assert found.rule == "reference_unknown"
    assert found.data["value"] == UNKNOWN_ID
    assert found.data["list"] == "segments[].bgp.filters"


def test_a_rule_naming_a_new_class_goes_a_round_after_it_with_its_id() -> None:
    added = {"Silver": {"_op": "add", **cos("Silver")}}
    planned = plan_edge(
        edge(cos("Gold", GOLD)),
        {
            "WAN": {
                "links": {"MPLS": {"classesOfService": {"classesOfService": added}}}
            },
            "QOS": add_rule("Silver"),
        },
    )

    assert rounds(planned) == [["WAN"], ["QOS"]]
    made = class_ids(planned)["Silver"]
    assert isinstance(made, str)
    assert UUID.fullmatch(made)
    assert rule_class(planned) == made


def test_a_rule_naming_a_stored_class_refers_to_its_id() -> None:
    planned = plan_edge(edge(cos("Gold", GOLD)), {"QOS": add_rule("Gold")})

    assert rounds(planned) == [["QOS"]]
    assert rule_class(planned) == GOLD


def test_a_rule_naming_no_class_of_its_link_is_refused() -> None:
    planned = plan_edge(edge(cos("Gold", GOLD)), {"QOS": add_rule("Platinum")})

    (found,) = refusals(planned.findings)
    assert found.rule == "names"
    assert found.data["text"] == "Platinum"


PROVIDER: Final = "00000000-0000-4000-8000-0000000000e1"
SITE: Final = "00000000-0000-4000-8000-0000000000e2"


def edge_direct_ds(default_filters: Any) -> Json:
    peer = {
        "id": "0bad0bad-0000-4000-8000-000000000003",
        "neighborIp": "192.0.2.2",
        "neighborAS": 64512,
        "inboundFilter": {"ids": [STORED_FILTER_ID]},
        "defaultRouteFilterIds": default_filters,
    }
    tunnel = {"nvsPublicIp": "203.0.113.1", "bgpNeighbor": [peer]}
    site = {
        "logicalId": SITE,
        "data": {"linkInternalLogicalId": LINK, "primaryTunnel": tunnel},
    }
    provider = {
        "config": {"enabled": True, "useAllPublicWanLinks": True},
        "logicalId": PROVIDER,
        "sites": [site],
    }
    held = {"id": STORED_FILTER_ID, "name": "kept", "rules": RULES}
    stored: Any = ds_stored({"filters": [held]})
    stored["segments"][0]["edgeDirect"] = {"enabled": True, "providers": [provider]}
    return stored


def edge_direct_peer(planned: Plan) -> Any:
    (segment,) = written(planned, "deviceSettings")["segments"]
    (provider,) = segment["edgeDirect"]["providers"]
    (site,) = provider["sites"]
    (peer,) = site["data"]["primaryTunnel"]["bgpNeighbor"]
    return peer


def plan_edge_direct(default_filters: Any) -> Plan:
    stored = edge_direct_ds([])
    document: Any = named(
        DS, edge_direct_ds(default_filters), Scope("profile", "deviceSettings")
    )
    units = {"deviceSettings": Unit("deviceSettings", 11, "1", stored, {})}
    return plan_configuration(
        "profile", CONFIG, units, {"deviceSettings": document}, Facts(), Context()
    )


def test_an_edge_direct_default_route_filter_naming_a_filter_refers_to_its_id() -> None:
    planned = plan_edge_direct(["kept"])

    assert refusals(planned.findings) == ()
    assert edge_direct_peer(planned)["defaultRouteFilterIds"] == [STORED_FILTER_ID]


def test_an_edge_direct_default_route_filter_naming_no_filter_is_refused() -> None:
    planned = plan_edge_direct(["nowhere"])

    (found,) = refusals(planned.findings)
    assert found.rule == "names"
    assert found.data["text"] == "nowhere"


@pytest.mark.parametrize("held", [["sameAsOutbound"], [STORED_FILTER_ID]])
def test_an_edge_direct_default_route_filter_takes_same_as_outbound_or_a_filter(
    held: list[str],
) -> None:
    planned = plan_edge_direct(held)

    assert refusals(planned.findings) == ()
    assert edge_direct_peer(planned)["defaultRouteFilterIds"] == held


@pytest.mark.parametrize("layer", ["profile", "edge"])
def test_a_document_naming_its_stored_filters_reads_as_nothing_to_change(
    layer: Layer,
) -> None:
    held = {"id": STORED_FILTER_ID, "name": "kept", "rules": RULES}
    item = {
        "neighborIp": "192.0.2.1",
        "neighborAS": "65000",
        "inboundFilter": {"ids": [STORED_FILTER_ID]},
        "defaultRouteFilterIds": [STORED_FILTER_ID],
    }
    stored = ds_stored({"filters": [held], "neighbors": [item]})
    scope = Scope(layer, "deviceSettings")
    ctx = Context(scope, profile=profile_for(scope))

    document: Any = named(DS, stored, scope, profile=ctx.profile)
    (segment,) = document["segments"]
    (shown,) = segment["bgp"]["neighbors"]
    assert shown["inbound_filter"]["ids"] == [STORED_FILTER_ID]
    shown["inbound_filter"]["ids"] = ["kept"]
    shown["default_route_filter_ids"] = ["kept"]
    reading = read_document(DS, document, stored, ctx=ctx)
    assert plan_edits(DS, stored, reading, scope) == ()


def two_links() -> Raw:
    stored = edge(cos("Gold", GOLD))
    (link,) = stored["WAN"]["links"]
    other = {
        **link,
        "logicalId": "logical-INET",
        "internalId": OTHER_LINK,
        "name": "INET",
        "interfaces": ["GE4"],
        "classesOfService": {"classesOfService": [cos("Gold", OTHER_GOLD)]},
    }
    stored["WAN"]["links"].append(other)
    return stored


@pytest.mark.parametrize(("link", "made"), [(LINK, GOLD), (OTHER_LINK, OTHER_GOLD)])
def test_a_rule_naming_a_class_gets_the_class_of_its_own_link(
    link: str, made: str
) -> None:
    planned = plan_edge(two_links(), {"QOS": add_rule("Gold", link)})

    assert rounds(planned) == [["QOS"]]
    assert rule_class(planned) == made


def test_a_rule_on_any_link_naming_a_class_two_links_hold_is_refused() -> None:
    planned = plan_edge(two_links(), {"QOS": add_rule("Gold", "auto")})

    (found,) = refusals(planned.findings)
    assert found.rule == "names"
    assert found.data["text"] == "Gold"
