from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import UUID

from pyvelo.config.compiler.coverage import Coverage, Need, Range, covers, invalidate
from pyvelo.config.compiler.keys import Tenant
from pyvelo.core.identity import EdgeId

_TENANT = Tenant("fixture", 1, UUID(int=1))
_NOW = datetime(2026, 1, 1, tzinfo=UTC)


def test_coverage() -> None:
    all_edges = Need(_TENANT, "edges", fields=frozenset({"identity", "assignment"}))
    exhausted = Coverage(all_edges, _NOW, _NOW, "a", "full", exhausted=True)
    named = replace(all_edges, names=frozenset({"selected"}))
    assert not covers(replace(exhausted, need=named), all_edges)
    assert covers(exhausted, named)
    assert not covers(replace(exhausted, exhausted=False), all_edges)
    assert not covers(
        exhausted, replace(all_edges, tenant=replace(_TENANT, enterprise_id=2))
    )
    assert covers(exhausted, all_edges)
    assert invalidate((exhausted,), frozenset({all_edges.membership})) == ()
    assert invalidate(
        (exhausted,), frozenset({Need(_TENANT, "profiles").membership})
    ) == (exhausted,)


def test_partial_evidence_cannot_certify_a_population() -> None:
    need = Need(
        _TENANT,
        "stacks",
        parent=EdgeId(1),
        fields=frozenset({"modules"}),
        families=frozenset({"firewall"}),
        purpose="uses",
    )
    complete = Coverage(need, _NOW, _NOW, "a", "full", exhausted=True)
    for partial in (
        replace(complete, privilege="partial"),
        replace(complete, failed=True),
        replace(complete, duplicates=True),
        replace(complete, revision=""),
        replace(complete, end=_NOW - timedelta(seconds=1)),
        replace(complete, need=replace(need, parent=EdgeId(2))),
        replace(complete, need=replace(need, purpose="inventory")),
        replace(complete, need=replace(need, fields=frozenset())),
        replace(complete, need=replace(need, families=frozenset({"qos"}))),
        replace(
            complete, need=replace(need, families=frozenset({"firewall", "unknown"}))
        ),
    ):
        assert not covers(partial, need)
    assert covers(complete, need)
    dependency = Need(_TENANT, "edges").membership
    assert (
        invalidate(
            (replace(complete, invalidators=frozenset({dependency})),),
            frozenset({dependency}),
        )
        == ()
    )


def test_family_writes_invalidate_the_corresponding_population() -> None:
    need = Need(_TENANT, "modules", families=frozenset({"firewall"}))
    reads = (Coverage(need, _NOW, _NOW, "a", "full", exhausted=True),)
    assert invalidate(reads, frozenset({Range(need.membership, "qos")})) == reads
    assert not invalidate(reads, frozenset({Range(need.membership, "firewall")}))
