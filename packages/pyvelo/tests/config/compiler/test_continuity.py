from dataclasses import replace
from typing import Final
from uuid import UUID

from compiler_graphs import EMPTY, ORIGIN, covered
from compiler_readings import TENANT
from pyvelo.config.compiler.baseline import Baseline, Binding
from pyvelo.config.compiler.binding import align
from pyvelo.config.compiler.claims import Claim, Equals, Missing
from pyvelo.config.compiler.compose import Lifecycle, Selection
from pyvelo.config.compiler.features.inputs import Selector
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.keys import (
    Address,
    Entity,
    External,
    Facet,
    Field,
    Key,
    Layer,
    Slot,
)
from pyvelo.config.compiler.values import Known, Unknown
from pyvelo.core.identity import AddressGroupIdentity

_KEY: Final = Key("AddressGroup", "blocked")
_OLD: Final = Entity(TENANT, _KEY, 3)
_ID: Final = AddressGroupIdentity("Original", 7, UUID(int=20))
_PIN: Final = Binding(_OLD, External(TENANT, _ID))
_BASE: Final = Baseline(TENANT, 1, (_PIN,))
_ROOT: Final = Address(_KEY, (), Facet.EXISTS)
_WANTED: Final = replace(
    EMPTY,
    lifecycle=(Lifecycle(_KEY, "present", (ORIGIN,)),),
    claims=(
        Claim(_ROOT, Equals(value=True), (ORIGIN,)),
        Claim(
            Address(_KEY, (Field("name"),), Facet.VALUE), Equals("Original"), (ORIGIN,)
        ),
    ),
)


def _graph(*rows: AddressGroupIdentity) -> Graph:
    return replace(
        covered(),
        facts={
            Slot(External(TENANT, row), Layer.ENTERPRISE, (), Facet.EXISTS): Known(
                value=True
            )
            for row in rows
        },
    )


def test_a_rename_follows_the_generation_but_recycled_ids_do_not() -> None:
    renamed = replace(_ID, name="Renamed")
    result = align(_WANTED, _graph(renamed), _BASE)
    assert result.aliases == {External(TENANT, renamed): _OLD}
    assert result.claims[0].slot.owner == _OLD
    assert not result.issues
    reused = align(_WANTED, _graph(replace(_ID, logical_id=UUID(int=21))), _BASE)
    assert reused.issues[0].code == "replaced"
    assert not reused.aliases
    assert align(_WANTED, _graph(), _BASE).issues[0].code == "missing_bound"


def test_a_lost_create_reply_cannot_be_settled_by_name_or_absence() -> None:
    for graph in (_graph(_ID), _graph()):
        pending = align(_WANTED, graph, Baseline(TENANT, 1, pending=(_OLD,)))
        assert pending.issues[0].code == "uncertain_create"
        assert not pending.allocations
        assert not pending.aliases


def test_only_verified_absence_reserves_a_first_generation() -> None:
    empty = Baseline(TENANT, 0)
    assert align(_WANTED, _graph(), empty).allocations == (Entity(TENANT, _KEY, 1),)
    unknown = _graph(_ID)
    for graph in (
        replace(_graph(), coverage=()),
        _graph(replace(_ID, name="original")),
        replace(unknown, facts=dict.fromkeys(unknown.facts, Unknown("unread"))),
    ):
        result = align(_WANTED, graph, empty)
        assert result.issues
        assert not result.allocations
        assert not result.aliases


def test_import_requires_a_reviewed_exact_unique_identity_and_grants_no_custody() -> (
    None
):
    assert EMPTY.target
    selection = Selection(_KEY, Selector(name=_ID.name), ORIGIN)
    wanted = replace(_WANTED, target=replace(EMPTY.target, inventory=(selection,)))
    fresh = Baseline(TENANT, 0)
    proposal = align(wanted, _graph(_ID), fresh)
    assert not proposal.aliases
    assert proposal.unclaimed == frozenset({_PIN.external})
    assert proposal.issues[0].code == "review_required"
    approved = replace(fresh, reviewed=proposal.proposals)
    assert align(wanted, _graph(_ID), approved).aliases == {
        _PIN.external: Entity(TENANT, _KEY, 1)
    }
    for rows in (
        (),
        (replace(_ID, name="original"),),
        (_ID, replace(_ID, id=8, logical_id=UUID(int=21))),
        (replace(_ID, logical_id=UUID(int=21)),),
    ):
        result = align(wanted, _graph(*rows), approved)
        assert result.issues
        assert not result.aliases
        assert not result.allocations
    retire = replace(
        EMPTY,
        lifecycle=(Lifecycle(_KEY, "absent", ()),),
        claims=(Claim(_ROOT, Missing(), ()),),
    )
    assert align(retire, _graph(_ID), _BASE).issues[0].code == "no_custody"
    assert not align(
        retire, _graph(_ID), replace(_BASE, bindings=(replace(_PIN, custody=True),))
    ).issues
    tombstone = replace(fresh, tombstones=(_OLD,))
    repeated = align(retire, _graph(_ID), tombstone)
    assert not repeated.issues
    assert not repeated.aliases
    assert not repeated.claims
    assert align(_WANTED, _graph(), tombstone).issues
