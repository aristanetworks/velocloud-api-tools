from dataclasses import replace

import pytest
from compiler_readings import TENANT, consistent_reader
from pyvelo.config.compiler import read_registry, registry
from pyvelo.config.compiler.coverage import Family
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.envelopes import Module
from pyvelo.config.compiler.graph import (
    Blockers,
    Composition,
    Observations,
    Proof,
    prove_unused,
)
from pyvelo.config.compiler.keys import External, Facet, Field, Layer, Slot
from pyvelo.config.compiler.observe import observe
from pyvelo.config.compiler.projection import explain, project
from pyvelo.config.compiler.queries import inventory_needs, module_need
from pyvelo.config.compiler.read_contract import ReadFeature
from pyvelo.config.compiler.resolver_view import ResolverView, resolver_view
from pyvelo.config.compiler.values import Known
from pyvelo.core.identity import ProfileId


def _observe_module(
    obs: Observations, view: ResolverView, owner: External, layer: Layer, module: Module
) -> None:
    if owner.tenant == view.tenant and layer == Layer.LOCAL:
        slot = Slot(owner, layer, (Field("tag"),), Facet.VALUE)
        evidence = obs.witness(module.coverage, module.unit.module_id, (), module.unit)
        obs.record(slot, Known(module.unit.module_id), evidence)


def _inherit_tag(ctx: Composition) -> None:
    source = Slot(ctx.edge, Layer.LOCAL, (Field("tag"),), Facet.VALUE)
    ctx.derive(
        replace(source, layer=Layer.EFFECTIVE),
        ctx.graph.facts[source],
        "local",
        (source,),
    )


async def test_added_reader_contributes_stored_and_effective_evidence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    features = read_registry.read_features()
    reader = consistent_reader()
    reading = await observe(reader, inventory_needs(TENANT))
    identities = resolver_view(TENANT, reading.inventory, reader.client)
    extra = ReadFeature(module=_observe_module, project=_inherit_tag)
    monkeypatch.setattr(read_registry, "read_features", lambda: (*features, extra))

    graph = decode(reading, identities)
    edge = External(TENANT, identities.edges.identities()[0])
    stored = Slot(edge, Layer.LOCAL, (Field("tag"),), Facet.VALUE)
    assert explain(graph, stored)
    result = project(graph, frozenset({edge}))
    effective = replace(stored, layer=Layer.EFFECTIVE)
    assert result.facts[effective] == graph.facts[stored]
    assert set(explain(graph, stored)) <= set(explain(result, effective))


def test_only_declared_populations_and_families_are_requested(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    addresses = read_registry.inventory_reader("AddressGroup")
    feature = ReadFeature(inventory=(addresses,), families=frozenset({"qos"}))
    monkeypatch.setattr(read_registry, "read_features", lambda: (feature,))

    needs = inventory_needs(TENANT)
    assert len(needs) == 1
    need = needs[0]
    assert need.population == "address_groups"
    assert need.fields == {"identity", "entries"}
    assert module_need(TENANT, ProfileId(1)).families == {"qos"}


async def test_unused_proof_requires_explicit_population_support(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reader = consistent_reader()
    reading = await observe(reader, inventory_needs(TENANT))
    identities = resolver_view(TENANT, reading.inventory, reader.client)
    graph = decode(reading, identities)
    segment = External(TENANT, identities.segments.identities()[0])
    assert isinstance(prove_unused(graph, segment, ()), Blockers)

    eligible = replace(
        read_registry.inventory_reader("Segment"),
        proof_families=frozenset({"firewall", "qos"}),
    )
    features = tuple(
        replace(
            feature,
            inventory=tuple(
                eligible if item.kind == "Segment" else item
                for item in feature.inventory
            ),
        )
        for feature in read_registry.read_features()
    )
    monkeypatch.setattr(read_registry, "read_features", lambda: features)
    assert isinstance(prove_unused(graph, segment, ()), Blockers)
    fresh = decode(reading, identities)
    assert isinstance(prove_unused(fresh, segment, ()), Proof)


@pytest.mark.parametrize("other_family", [None, "lan", "firewall", "qos"])
async def test_nonuse_needs_a_scanner_for_each_reference_family(
    monkeypatch: pytest.MonkeyPatch,
    other_family: Family | None,
) -> None:
    reader = consistent_reader()
    reading = await observe(reader, inventory_needs(TENANT))
    identities = resolver_view(TENANT, reading.inventory, reader.client)
    group = External(TENANT, identities.address_groups.identities()[0])
    assert decode(reading, identities).incoming(group)

    profile = registry.FEATURES.by_kind["Profile"]
    edge = registry.FEATURES.by_kind["Edge"]
    incomplete = replace(profile, read=replace(profile.read, scan=None))
    other = (
        replace(
            edge,
            read=replace(
                edge.read, scan=_observe_module, families=frozenset({other_family})
            ),
        )
        if other_family
        else edge
    )
    configured = registry.Registry(
        (registry.FEATURES.by_kind["AddressGroup"], incomplete, other)
    )
    monkeypatch.setattr(registry, "FEATURES", configured)
    graph = decode(reading, identities)
    assert not graph.incoming(group)
    assert isinstance(prove_unused(graph, group, ()), Blockers)
