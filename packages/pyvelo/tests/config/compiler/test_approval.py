from dataclasses import replace
from datetime import UTC, datetime, timedelta

from compiler_examples import limited, load_reading, positioned
from compiler_readings import CONTRACT, TENANT
from pyvelo.config.compiler.actions import Limits, Witness
from pyvelo.config.compiler.dag import to_dag
from pyvelo.config.compiler.ground import ground
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.review import EvidenceSet, Grant, check_review, review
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
        graph, caps, dag.admission_limits, permissions="writer", policy="restricted"
    )
    original = review(intent, example.base, changes, dag, evidence)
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
    assert check_review(original, moved, grant)[0].code == "stale"
    for altered in (
        replace(evidence, permissions="read"),
        replace(evidence, policy="other"),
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
