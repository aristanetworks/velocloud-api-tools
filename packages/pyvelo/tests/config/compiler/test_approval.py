from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import override

from compiler_examples import limited, load_reading, positioned
from compiler_graphs import EMPTY, ORIGIN, covered
from compiler_readings import CONTRACT, TENANT, RecordedReader, consistent_reader
from pyvelo.config.bindings.helpers import module_refs
from pyvelo.config.bindings.rules_get import ADDRESS_GROUP_REF
from pyvelo.config.compiler.actions import Limits, Witness
from pyvelo.config.compiler.baseline import Baseline
from pyvelo.config.compiler.compose import Selection
from pyvelo.config.compiler.coverage import Need
from pyvelo.config.compiler.dag import Dag, to_dag
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.envelopes import PageBatch, fingerprint
from pyvelo.config.compiler.ground import ground
from pyvelo.config.compiler.keys import Key
from pyvelo.config.compiler.observe import observe
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.registry import Selector
from pyvelo.config.compiler.review import (
    EvidenceSet,
    Grant,
    Progress,
    PublicationPolicy,
    check_review,
    review,
)
from pyvelo.config.compiler.solve import solve


async def test_review_pins_the_population_and_effects_without_a_grant() -> None:
    example = await load_reading()
    graph = limited(example, 3)
    intent = positioned()
    changes = reconcile(intent, graph, example.base)
    caps = replace(CONTRACT, variants=frozenset({"allocate_group", "publish_firewall"}))
    path = solve(ground(changes, graph, caps), Limits())
    assert isinstance(path, Witness)
    dag = to_dag(path)
    evidence = EvidenceSet.capture(
        graph,
        caps,
        dag.admission_limits,
        permissions="writer",
        policy=PublicationPolicy("restricted"),
    )
    original = review(intent, example.base, changes, dag, evidence)
    assert evidence.refresh(replace(graph, relations=graph.relations[::-1])) == evidence
    reordered = replace(
        evidence, witnesses=dict(reversed(tuple(evidence.witnesses.items())))
    )
    repeated = review(intent, example.base, changes, dag, reordered)
    assert repeated.digest == original.digest
    population = next(r.need for r in graph.coverage if r.need.population == "edges")
    moved = replace(evidence, witnesses={**evidence.witnesses, population: "different"})
    changed = review(intent, example.base, changes, dag, moved)
    assert changed.digest != original.digest
    assert (
        original.digest
        != review(
            intent, replace(example.base, revision=2), changes, dag, evidence
        ).digest
    )
    assert (
        original.digest
        != review(
            replace(intent, claims=intent.claims[::-1]),
            example.base,
            changes,
            dag,
            evidence,
        ).digest
    )

    expiry = datetime.now(UTC) + timedelta(hours=1)
    grant = Grant(
        "operator", TENANT, original.digest, original.approvals_required, expiry
    )
    assert not check_review(original, evidence, grant)
    lowered = EvidenceSet.capture(
        limited(example, 1),
        caps,
        path.limits,
        permissions="writer",
        policy=PublicationPolicy("restricted"),
    )
    assert check_review(original, lowered, grant)
    assert check_review(original, moved, grant)[0].code == "stale"
    invented = Progress(dag.nodes[1], evidence, moved, None)
    assert check_review(original, moved, grant, verified=(invented,))[0].code == "stale"
    for altered in (
        replace(evidence, permissions="read"),
        replace(evidence, policy=PublicationPolicy("other")),
        replace(evidence, contracts=replace(caps, release="other")),
    ):
        assert check_review(original, altered, grant)[0].code == "stale"
    for rejected in (
        replace(grant, reviewer=""),
        replace(grant, tenant=replace(TENANT, enterprise_id=2)),
        replace(grant, digest=changed.digest),
        replace(grant, effects=frozenset()),
        replace(grant, expires=expiry - timedelta(days=1)),
    ):
        assert check_review(original, evidence, rejected)[0].code == "review_required"

    secret_marker = "sensitive-marker"
    hidden = review(
        intent, example.base, changes, dag, replace(evidence, permissions=secret_marker)
    )
    assert secret_marker not in repr(hidden) + hidden.render()
    assert "allocate_group" in hidden.render()
    assert "publish_firewall" in hidden.render()


async def test_pending_create_cannot_reuse_an_earlier_dag() -> None:
    example = await load_reading()
    graph = limited(example, 3)
    intent = positioned()
    caps = replace(CONTRACT, variants=frozenset({"allocate_group", "publish_firewall"}))
    changes = reconcile(intent, graph, example.base)
    path = solve(ground(changes, graph, caps), Limits())
    assert isinstance(path, Witness)
    evidence = EvidenceSet.capture(
        graph,
        caps,
        path.limits,
        permissions="writer",
        policy=PublicationPolicy("restricted"),
    )
    base = replace(example.base, pending=changes.ledger_edits.allocations)
    plan = review(intent, base, changes, to_dag(path), evidence)
    grant = Grant(
        "operator",
        TENANT,
        plan.digest,
        plan.approvals_required,
        datetime.now(UTC) + timedelta(hours=1),
    )
    assert check_review(plan, evidence, grant)


def test_inventory_selectors_are_reviewable_without_rendering_native_names() -> None:
    graph = covered()
    base = Baseline(TENANT, 1)
    changes = reconcile(EMPTY, graph, base)
    dag = Dag({}, (), Limits())
    evidence = EvidenceSet.capture(
        graph,
        CONTRACT,
        dag.admission_limits,
        permissions="read",
        policy=PublicationPolicy("restricted"),
    )
    assert EMPTY.target
    selection = Selection(Key("Segment", "global"), Selector(name="marker"), ORIGIN)
    intent = replace(EMPTY, target=replace(EMPTY.target, inventory=(selection,)))
    plan = review(intent, base, changes, dag, evidence)
    assert plan.digest != review(EMPTY, base, changes, dag, evidence).digest
    assert "marker" not in plan.render()


class _ReportingReader(RecordedReader):
    contact: int = 0

    @override
    async def fetch(self, need: Need) -> PageBatch:
        batch = await super().fetch(need)
        if need.population != "edges":
            return batch
        batch.rows[0]["lastContact"] = self.contact
        return replace(
            batch, coverage=replace(batch.coverage, revision=fingerprint(*batch.rows))
        )


async def test_contact_time_is_not_part_of_edge_membership() -> None:
    reader = _ReportingReader()

    async def certificate() -> str:
        reading = await observe(reader, inventory_needs(TENANT))
        return next(
            r.revision for r in reading.coverage if r.need.population == "edges"
        )

    first = await certificate()
    reader.contact = 10
    assert await certificate() == first


async def test_association_receipt_ids_and_copies_do_not_change_approval() -> None:
    reader = consistent_reader()

    async def capture() -> EvidenceSet:
        reading = await observe(reader, inventory_needs(TENANT))
        assert reading.identities
        return EvidenceSet.capture(
            decode(reading, reading.identities),
            CONTRACT,
            Limits(),
            permissions="writer",
            policy=PublicationPolicy("restricted"),
        )

    before = await capture()
    (row,) = (
        r
        for m in reader.fake.store.rows.values()
        if m["name"] == "firewall"
        for r in module_refs(m, ADDRESS_GROUP_REF)
    )
    row["id"] = 4321
    row["data"] = [{"ciphertext": "marker"}]
    assert await capture() == before
