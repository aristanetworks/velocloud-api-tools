from dataclasses import replace
from uuid import UUID

import pytest
from compiler_readings import TENANT, RecordedReader, consistent_reader
from pyvelo.config.bindings.helpers import as_object, rows_at
from pyvelo.config.bindings.rules_get import ADDRESS_GROUP_REF
from pyvelo.config.compiler.coverage import invalidate
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.graph import Blockers, Graph, Proof, prove_unused
from pyvelo.config.compiler.keys import External
from pyvelo.config.compiler.observe import observe
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.resolver_view import resolver_view
from pyvelo.core.json import Json, is_dict


def _policy(reader: RecordedReader) -> dict[str, Json]:
    return next(
        row
        for row in reader.fake.store.rows.values()
        if ADDRESS_GROUP_REF in as_object(row.get("refs"))
    )


async def _graph(reader: RecordedReader) -> tuple[Graph, External]:
    reading = await observe(reader, inventory_needs(TENANT))
    assert reading.coverage_complete, reading.issues
    view = resolver_view(TENANT, reading.inventory, reader.client)
    group = External(TENANT, view.address_groups.identities()[0])
    return decode(reading, view), group


async def test_reference_evidence() -> None:
    reader = consistent_reader()
    graph, group = await _graph(reader)
    assert not graph.issues
    incoming = graph.incoming(group)
    assert len(incoming) == 2
    assert {r.role for r in incoming} == {"rule", "association"}
    assert len({r.evidence for r in incoming}) == 2
    assert all(r in graph.outgoing(r.source.owner) for r in incoming)
    assert isinstance(prove_unused(graph, group, ()), Blockers)
    assert isinstance(prove_unused(replace(graph, coverage=()), group, ()), Blockers)


async def test_mismatched_rule_and_association_keep_both_targets() -> None:
    reader = consistent_reader()
    row = _policy(reader)
    refs = as_object(row["refs"])
    ref = refs[ADDRESS_GROUP_REF]
    assert is_dict(ref)
    number = 999999
    logical = str(UUID(int=number))
    reader.fake.store.objects[number] = dict(
        next(
            obj
            for obj in reader.fake.store.objects.values()
            if obj["type"] == "address_group"
        ),
        id=number,
        logicalId=logical,
        name="other",
    )
    refs[ADDRESS_GROUP_REF] = [
        ref | {"enterpriseObjectId": number, "logicalId": logical}
    ]
    graph, group = await _graph(reader)
    assert graph.issues[0].code == "association_mismatch"
    assert len(graph.incoming(group)) == 1
    assert (
        len({r.target for r in graph.relations if r.role in ("rule", "association")})
        == 2
    )


def _remove_uses(reader: RecordedReader) -> None:
    row = _policy(reader)
    row["refs"] = {}
    for rule in rows_at(rows_at(row, "data", "segments")[0], "outbound"):
        as_object(rule["match"])["dAddressGroup"] = None


async def test_only_complete_decoded_populations_can_prove_absence() -> None:
    reader = consistent_reader()
    _remove_uses(reader)
    graph, group = await _graph(reader)
    assert isinstance(prove_unused(graph, group, ()), Proof), graph.issues
    for population in ("services", "stacks", "modules", "segments"):
        incomplete = replace(
            graph,
            coverage=tuple(
                c for c in graph.coverage if c.need.population != population
            ),
        )
        assert isinstance(prove_unused(incomplete, group, ()), Blockers)


@pytest.mark.parametrize("section", ["rules", "defaults"])
async def test_unresolved_qos_uses_block_absence_even_with_no_firewall_uses(
    section: str,
) -> None:
    reader = consistent_reader()
    _remove_uses(reader)
    module = next(
        row
        for row in reader.fake.store.rows.values()
        if row["name"] == "QOS"
        and row["configurationId"] in reader.fake.store.configurations
    )
    rule = rows_at(rows_at(module, "data", "segments")[0], section)[0]
    as_object(rule["match"])["sAddressGroup"] = str(UUID(int=123456))
    graph, group = await _graph(reader)
    assert graph.unresolved
    assert isinstance(prove_unused(graph, group, ()), Blockers)


async def test_conflicting_segment_ids_keep_uses_but_block_absence() -> None:
    graph, group = await _graph(RecordedReader())
    assert graph.issues[0].code == "unresolved_reference"
    assert len(graph.incoming(group)) == 2
    assert isinstance(prove_unused(graph, group, ()), Blockers)


async def test_opaque_policy_sections_cannot_hide_possible_group_uses() -> None:
    reader = consistent_reader()
    module = _policy(reader)
    _remove_uses(reader)
    as_object(module["data"])["segments"] = None
    graph, group = await _graph(reader)
    assert isinstance(prove_unused(graph, group, ()), Blockers)


async def test_unrecognized_association_owner_blocks_the_module() -> None:
    reader = consistent_reader()
    row = _policy(reader)
    ref = as_object(as_object(row["refs"])[ADDRESS_GROUP_REF])
    ref["moduleId"] = 999999
    graph, group = await _graph(reader)
    assert graph.issues[0].code == "association_mismatch"
    assert len(graph.incoming(group)) == 2


async def test_a_view_from_another_reading_cannot_certify_a_reused_id() -> None:
    reader = consistent_reader()
    old = await observe(reader, inventory_needs(TENANT))
    view = resolver_view(TENANT, old.inventory, reader.client)
    group = view.address_groups.identities()[0]
    reader.fake.store.objects[group.id]["logicalId"] = str(UUID(int=9123))
    fresh = await observe(reader, inventory_needs(TENANT))
    with pytest.raises(ValueError, match="inventory"):
        decode(fresh, view)


async def test_group_ref_on_an_unsupported_owner_stays_visible() -> None:
    reader = consistent_reader()
    module = _policy(reader)
    refs = as_object(module["refs"])
    ref = as_object(refs[ADDRESS_GROUP_REF])
    _remove_uses(reader)
    config = module["configurationId"]
    assert isinstance(config, int)
    other = reader.fake.store.module_row(config, "deviceSettings")
    other["refs"][ADDRESS_GROUP_REF] = ref | {"moduleId": other["id"]}
    graph, group = await _graph(reader)
    assert graph.incoming(group)
    assert isinstance(prove_unused(graph, group, ()), Blockers)


async def test_unmodeled_inbound_token_is_evidence_even_without_a_ref() -> None:
    reader = consistent_reader()
    module = _policy(reader)
    token = as_object(as_object(module["refs"])[ADDRESS_GROUP_REF])["logicalId"]
    _remove_uses(reader)
    as_object(module["data"])["inbound"] = [
        {"name": "old", "match": {"dAddressGroup": token}}
    ]
    graph, group = await _graph(reader)
    assert graph.incoming(group)
    assert isinstance(prove_unused(graph, group, ()), Blockers)


async def test_a_module_write_invalidates_an_unused_group_proof() -> None:
    reader = consistent_reader()
    module = _policy(reader)
    _remove_uses(reader)
    graph, group = await _graph(reader)
    proof = prove_unused(graph, group, ())
    assert isinstance(proof, Proof)
    affected = next(w.unit for w in proof.witnesses if w.unit.module_id == module["id"])
    after = replace(graph, coverage=invalidate(proof.coverage, frozenset({affected})))
    assert isinstance(prove_unused(after, group, ()), Blockers)


@pytest.mark.parametrize("key", ["null", "deviceSettings:segment"])
async def test_a_misfiled_association_still_blocks_absence(key: str) -> None:
    reader = consistent_reader()
    module = _policy(reader)
    ref = as_object(module["refs"])[ADDRESS_GROUP_REF]
    _remove_uses(reader)
    module["refs"] = {key: ref}
    graph, group = await _graph(reader)
    assert graph.incoming(group)
    assert isinstance(prove_unused(graph, group, ()), Blockers)
