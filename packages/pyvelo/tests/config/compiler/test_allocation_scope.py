from dataclasses import replace

from compiler_examples import ADDRESSES, PREFIX, claim_for, create_group, load_reading
from compiler_graphs import EMPTY
from compiler_publication import CAPS
from compiler_readings import TENANT, RecordedReader, consistent_reader
from pyvelo.client.schemas.enterprise import InsertObjectGroup
from pyvelo.config.compiler.actions import Limits, Witness
from pyvelo.config.compiler.baseline import Baseline
from pyvelo.config.compiler.claims import ExactMembers
from pyvelo.config.compiler.coverage import ReadScope
from pyvelo.config.compiler.dag import to_dag
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.graph import Blockers, Graph, prove_unused
from pyvelo.config.compiler.ground import ground
from pyvelo.config.compiler.observe import observe, observe_step
from pyvelo.config.compiler.publish import Hold, VerifiedBindings
from pyvelo.config.compiler.publish.materialize import Contract, Prepared, materialize
from pyvelo.config.compiler.publish.verify import Answer, Verified, verify
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.review import EvidenceSet, PublicationPolicy, review
from pyvelo.config.compiler.solve import solve


async def _read(reader: RecordedReader) -> Graph:
    scope = ReadScope()
    needs = inventory_needs(TENANT, scope)
    reading = await observe(reader, needs, scope=scope)
    assert reading.identities
    return decode(reading, reading.identities)


async def test_group_allocation_needs_a_complete_name_and_reservation_check() -> None:
    reader = consistent_reader()
    reader.capabilities = CAPS
    graph = await _read(reader)
    assert len(reader.fake.calls) == 4
    intent = create_group(size=2)
    base = Baseline(TENANT, 1)
    changes = reconcile(intent, graph, base)
    assert not changes.blocked
    full = await observe(reader, inventory_needs(TENANT))
    assert full.identities
    reference = decode(full, full.identities)
    expected = reconcile(intent, reference, base)
    assert changes.losses == expected.losses
    assert changes.impact == expected.impact
    assert changes.protected == expected.protected.intersection(changes.before.facts)
    problem = ground(changes, graph, CAPS)
    assert problem.candidates == ground(expected, reference, CAPS).candidates
    solution = solve(problem, Limits())
    assert isinstance(solution, Witness)
    dag = to_dag(solution)
    evidence = EvidenceSet.capture(
        graph,
        CAPS,
        solution.limits,
        permissions="writer",
        policy=PublicationPolicy("restricted"),
    )
    plan = review(intent, base, changes, dag, evidence)
    assert not plan.admission
    step = dag.nodes[1]
    current = await observe_step(reader, step)
    assert current.identities
    pins = VerifiedBindings(current.identities, ())
    prepared = materialize(step, current, pins, Contract(plan))
    assert isinstance(prepared, Prepared)
    assert isinstance(prepared.request, InsertObjectGroup)
    made = await reader.fake.client().insert_object_group(prepared.request)
    after = await observe_step(reader, step)
    assert after.identities
    stored = decode(after, after.identities)
    result = verify(
        prepared.expected, Answer("confirmed", created_id=made.id_), stored, after
    )
    assert isinstance(result, Verified)
    assert result.output
    assert isinstance(
        prove_unused(stored, result.output.binding.external, ()), Blockers
    )
    assert isinstance(
        materialize(
            step, after, VerifiedBindings(after.identities, ()), Contract(plan)
        ),
        Hold,
    )
    assert reconcile(intent, stored, base).blocked


async def test_a_group_listing_cannot_authorize_replacement_or_hide_missing_rows() -> (
    None
):
    reader = consistent_reader()
    reader.capabilities = CAPS
    graph = await _read(reader)
    example = await load_reading()
    base = replace(
        example.base,
        bindings=tuple(b for b in example.base.bindings if b.entity == ADDRESSES.owner),
    )
    edit = replace(EMPTY, claims=(claim_for(ADDRESSES, ExactMembers((PREFIX,))),))
    changes = reconcile(edit, graph, base)
    assert changes.blocked
    assert not ground(changes, graph, CAPS).candidates
    reader.capabilities = replace(CAPS, visible=frozenset())
    limited = await _read(reader)
    unproved = reconcile(create_group(), limited, Baseline(TENANT, 1))
    assert unproved.blocked
    assert not ground(unproved, limited, CAPS).candidates
