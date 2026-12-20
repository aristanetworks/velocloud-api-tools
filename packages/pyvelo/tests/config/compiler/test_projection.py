from dataclasses import replace
from ipaddress import IPv4Interface
from uuid import UUID

import pytest
from compiler_readings import TENANT, consistent_reader
from pyvelo.config.bindings.helpers import as_object, rows_at
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.keys import External, Facet, Field, Layer, Member, Slot
from pyvelo.config.compiler.observe import observe
from pyvelo.config.compiler.projection import explain, project
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.resolver_view import resolver_view
from pyvelo.config.compiler.values import Known, Unknown
from pyvelo.core.identity import EdgeId, ProfileId
from pyvelo.core.json import Json
from pyvelo.wire.families import family_of


def _port(data: dict[str, Json], name: str) -> dict[str, Json]:
    return next(row for row in rows_at(data, "routedInterfaces") if row["name"] == name)


async def _observed() -> tuple[Graph, External, External]:
    reader = consistent_reader()
    store = reader.fake.store
    eid, stack = next(
        (eid, s)
        for eid, s in store.stacks.items()
        if eid is not None
        and rows_at(
            store.module_row(s.edge, "deviceSettings"), "data", "lan", "networks"
        )
    )
    family = family_of(store.edges[eid]["modelNumber"])
    profile: dict[str, Json] = store.module_row(stack.profile, "deviceSettings")[
        "data"
    ]["models"][family]
    local: dict[str, Json] = store.module_row(stack.edge, "deviceSettings")["data"]
    switched = next(
        x for x in rows_at(profile, "lan", "interfaces") if x["name"] == "GE1"
    )
    as_object(local["lan"])["interfaces"] = [
        switched | {"override": False, "disabled": True},
        {"name": "unknown", "portMode": "access"},
    ]
    inherited = _port(profile, "GE3")
    routed = _port(local, "GE3")
    inherited["addressing"] = {"type": "STATIC"}
    routed.update(
        override=False,
        addressing={"type": "DHCP", "cidrIp": "192.0.2.5", "cidrPrefix": 24},
    )
    inherited["subinterfaces"] = [{"subinterfaceId": 1, "addressing": {"type": "DHCP"}}]
    routed["subinterfaces"] = [
        {
            "subinterfaceId": 1,
            "override": True,
            "addressing": {"type": "STATIC", "cidrIp": "192.0.2.8", "cidrPrefix": 24},
        }
    ]
    firewall: dict[str, Json] = store.module_row(stack.profile, "firewall")["data"]
    firewall["firewall_enabled"] = False
    firewall["stateful_firewall_enabled"] = True
    firewall["firewall_logging_enabled"] = True
    segment = rows_at(firewall, "segments")[0]
    original = rows_at(segment, "outbound")[0]
    original["action"] = {"allow_or_deny": "deny"}
    rule: dict[str, Json] = {
        "name": "local",
        "match": {},
        "action": {"allow_or_deny": "allow"},
        "ruleLogicalId": str(UUID(int=5)),
    }
    store.module_row(stack.edge, "firewall")["data"] = {
        "firewall_enabled": True,
        "firewall_logging_enabled": False,
        "segments": [{"segment": segment["segment"], "outbound": [rule]}],
    }
    reading = await observe(reader, inventory_needs(TENANT))
    assert reading.coverage_complete
    view = resolver_view(TENANT, reading.inventory, reader.client)
    return (
        decode(reading, view),
        External(TENANT, view.edges.lookup_key(EdgeId(eid))),
        External(TENANT, view.profiles.lookup_key(ProfileId(stack.profile))),
    )


async def test_projection() -> None:
    graph, edge, profile = await _observed()
    projected = project(graph, frozenset({profile}))
    local = next(
        s
        for s in graph.collections
        if s.owner == edge and s.path[-1] == Field("outbound")
    )
    parent = replace(local, owner=profile, layer=Layer.PROFILE)
    effective = replace(local, layer=Layer.EFFECTIVE)
    assert projected.collections[effective] == (
        *graph.collections[local],
        *graph.collections[parent],
    )
    assert [
        graph.facts[replace(r, path=(*r.path, Field("action")), facet=Facet.VALUE)]
        for r in projected.collections[effective][:2]
    ] == [Known("allow"), Known("drop")]
    assert projected.facts[
        Slot(edge, Layer.EFFECTIVE, (Field("firewall"), Field("enabled")), Facet.VALUE)
    ] == Known(value=False)
    assert any(
        r.role == "effective" and r.activity == "dormant"
        for r in projected.outgoing(edge)
    )
    assert not any(s.layer == Layer.EFFECTIVE for s in graph.facts)
    assert project(projected, frozenset({edge})) == projected


async def test_presence_and_routed_selectors_and_local_vlan_evidence() -> None:
    graph, edge, _ = await _observed()
    result = project(graph, frozenset({edge}))
    switched = Slot(
        edge,
        Layer.EFFECTIVE,
        (Field("ports"), Member("GE1"), Field("disabled")),
        Facet.VALUE,
    )
    assert result.facts[switched] == Known(value=True)
    routed = (Field("ports"), Member("GE3"))
    assert result.facts[
        Slot(edge, Layer.EFFECTIVE, (*routed, Field("mode")), Facet.VALUE)
    ] == Known("STATIC")
    assert result.facts[
        Slot(edge, Layer.EFFECTIVE, (*routed, Field("address")), Facet.VALUE)
    ] == Known(IPv4Interface("192.0.2.5/24"))
    sub = (*routed, Field("subinterfaces"), Member("1"))
    assert result.facts[
        Slot(edge, Layer.EFFECTIVE, (*sub, Field("mode")), Facet.VALUE)
    ] == Known("STATIC")
    unknown = Slot(
        edge, Layer.EFFECTIVE, (Field("ports"), Member("unknown")), Facet.MEMBER
    )
    assert isinstance(result.facts[unknown], Unknown)
    local = next(
        s
        for s in graph.facts
        if s.owner == edge
        and s.path[:1] == (Field("vlans"),)
        and s.facet == Facet.MEMBER
    )
    effective = replace(local, layer=Layer.EFFECTIVE)
    assert result.facts[effective] == graph.facts[local]
    origins = explain(result, effective)
    assert graph.derivations[local].evidence[0] in origins
    assert any(
        result.evidence[k].path == ("configuration", "enterprise", "id")
        for k in origins
    )


async def test_missing_parent_cannot_leave_stale_derived_values() -> None:
    graph, edge, profile = await _observed()
    result = project(graph, frozenset({profile}))
    without = replace(
        result, facts={s: v for s, v in result.facts.items() if s.owner != profile}
    )
    recomputed = project(without, frozenset({profile}))
    effective = [
        v
        for s, v in recomputed.facts.items()
        if s.owner == edge and s.layer == Layer.EFFECTIVE
    ]
    assert effective
    assert all(isinstance(v, Unknown) for v in effective)


async def test_switching_shadows_routed_children_and_an_ambiguous_mode_is_unknown() -> (
    None
):
    graph, edge, _ = await _observed()
    facts = dict(graph.facts)
    switched = Slot(edge, Layer.LOCAL, (Field("ports"), Member("GE3")), Facet.MEMBER)
    facts[switched] = Known("switched")
    collision = replace(switched, path=(Field("ports"), Member("GE1")))
    facts[collision] = Known("routed")
    facts[replace(collision, facet=Facet.SELECTOR)] = Known(value=True)
    result = project(replace(graph, facts=facts), frozenset({edge}))
    child = Slot(
        edge,
        Layer.EFFECTIVE,
        (*switched.path, Field("subinterfaces"), Member("1"), Field("mode")),
        Facet.VALUE,
    )
    assert child not in result.facts
    assert isinstance(result.facts[replace(collision, layer=Layer.EFFECTIVE)], Unknown)


async def test_reenabling_firewall_recomputes_rule_activity() -> None:
    graph, edge, profile = await _observed()
    flag = Slot(
        profile, Layer.PROFILE, (Field("firewall"), Field("enabled")), Facet.VALUE
    )
    updated = replace(graph, facts={**graph.facts, flag: Known(value=True)})
    result = project(updated, frozenset({profile}))
    assert any(
        r.role == "effective" and r.activity == "active" for r in result.outgoing(edge)
    )


async def test_a_failed_stack_never_implies_inheritance() -> None:
    reader = consistent_reader()
    reader.fake.fail_next("edge/getEdgeConfigurationStack")
    reading = await observe(reader, inventory_needs(TENANT))
    view = resolver_view(TENANT, reading.inventory, reader.client)
    edge = External(TENANT, view.edges.identities()[0])
    projected = project(decode(reading, view), frozenset({edge}))
    effective = [
        v
        for s, v in projected.facts.items()
        if s.owner == edge and s.layer == Layer.EFFECTIVE
    ]
    assert effective
    assert all(isinstance(v, Unknown) for v in effective)


async def test_individual_settings_select_local_false_and_inherit_missing_values() -> (
    None
):
    graph, edge, _ = await _observed()
    result = project(graph, frozenset({edge}))
    logging = Slot(
        edge, Layer.EFFECTIVE, (Field("firewall"), Field("logging")), Facet.VALUE
    )
    stateful = replace(logging, path=(Field("firewall"), Field("stateful")))
    assert result.facts[logging] == Known(value=False)
    assert result.facts[stateful] == Known(value=True)
    assert {result.evidence[e].path for e in explain(result, logging)} >= {
        ("data", "firewall_logging_enabled")
    }


@pytest.mark.parametrize("outbound", [{}, {"outbound": None}, {"outbound": []}])
async def test_no_local_rules_leave_the_profile_order_intact(
    outbound: dict[str, Json],
) -> None:
    reader = consistent_reader()
    store = reader.fake.store
    eid, stack = next((eid, s) for eid, s in store.stacks.items() if eid is not None)
    row = store.module_row(stack.edge, "firewall")
    parent = store.module_row(stack.profile, "firewall")
    segment = rows_at(parent, "data", "segments")[0]["segment"]
    row["data"] = {"segments": [{"segment": segment, **outbound}]}
    reading = await observe(reader, inventory_needs(TENANT))
    view = resolver_view(TENANT, reading.inventory, reader.client)
    edge = External(TENANT, view.edges.lookup_key(EdgeId(eid)))
    profile = External(TENANT, view.profiles.lookup_key(ProfileId(stack.profile)))
    graph = decode(reading, view)
    projected = project(graph, frozenset({edge}))
    base = next(
        slot
        for slot in graph.collections
        if slot.owner == profile and slot.path[-1] == Field("outbound")
    )
    assert (
        projected.collections[replace(base, owner=edge, layer=Layer.EFFECTIVE)]
        == graph.collections[base]
    )


async def test_unreadable_local_sections_do_not_appear_inherited() -> None:
    reader = consistent_reader()
    store = reader.fake.store
    eid, stack = next((eid, s) for eid, s in store.stacks.items() if eid is not None)
    store.module_row(stack.edge, "firewall")["data"] = {"segments": {}}
    reading = await observe(reader, inventory_needs(TENANT))
    view = resolver_view(TENANT, reading.inventory, reader.client)
    edge = External(TENANT, view.edges.lookup_key(EdgeId(eid)))
    result = project(decode(reading, view), frozenset({edge}))
    slot = next(
        s
        for s in result.facts
        if s.owner == edge
        and s.layer == Layer.EFFECTIVE
        and s.path[-1:] == (Field("outbound"),)
    )
    assert isinstance(result.facts[slot], Unknown)
    assert slot not in result.collections
