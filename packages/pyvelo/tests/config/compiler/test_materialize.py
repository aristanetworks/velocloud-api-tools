from dataclasses import replace
from uuid import UUID

from compiler_examples import ADDRESSES, PREFIX, claim_for, load_reading
from compiler_graphs import EMPTY, ORIGIN
from compiler_publication import publication, scenario
from pyvelo.client.schemas.configuration import UpdateConfigurationModule
from pyvelo.client.schemas.enterprise import InsertObjectGroup, UpdateObjectGroup
from pyvelo.config.compiler.actions import Set
from pyvelo.config.compiler.claims import ExactMembers
from pyvelo.config.compiler.compose import Selection
from pyvelo.config.compiler.coverage import Unit
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.features.firewall import outbound
from pyvelo.config.compiler.keys import Facet, Field, Member, Slot
from pyvelo.config.compiler.publish import Hold, VerifiedBindings
from pyvelo.config.compiler.publish.firewall import outbound_edits
from pyvelo.config.compiler.publish.materialize import (
    Contract,
    Prepared,
    materialize,
)
from pyvelo.config.compiler.publish.verify import Answer, Verified, verify
from pyvelo.config.compiler.registry import Selector
from pyvelo.core.json import copy_json


async def test_only_verified_outputs_and_a_complete_versioned_module_can_publish() -> (
    None
):
    case = await scenario()
    first, second = case.dag.nodes.values()
    reading = await case.read()
    assert reading.identities
    pins = VerifiedBindings(reading.identities, case.baseline.bindings)
    contract = Contract(case.plan)
    assert materialize(second, reading, pins, contract) == Hold("unbound")
    create = materialize(first, reading, pins, contract)
    assert isinstance(create, Prepared)
    assert isinstance(create.request, InsertObjectGroup)
    made = await case.reader.fake.client().insert_object_group(create.request)
    current = await case.read()
    assert current.identities
    result = verify(
        create.expected,
        Answer("confirmed", created_id=made.id_),
        decode(current, current.identities),
        current,
    )
    assert isinstance(result, Verified)
    assert result.output
    output = result.output
    contract = result.contract
    bound = VerifiedBindings(current.identities, pins.existing, (output,))
    base = next(m for m in current.modules if m.unit == second.unit)
    before = copy_json(base.row)
    for field, code in (("refs", "coverage"), ("version", "version")):
        row = copy_json(base.row)
        del row[field]
        invalid = replace(
            current,
            modules=tuple(
                replace(m, row=row) if m is base else m for m in current.modules
            ),
        )
        held = materialize(second, invalid, bound, contract)
        assert isinstance(held, Hold)
        assert held.code == code
    stale = replace(
        current, capabilities=replace(current.capabilities, release="other")
    )
    assert materialize(second, stale, bound, contract) == Hold("stale")
    assert materialize(
        second, current, replace(bound, outputs=(replace(output, ordinal=9),)), contract
    ) == Hold("unbound")
    changed = copy_json(base.row)
    changed["version"] = "different"
    mismatched = replace(
        current,
        modules=tuple(
            replace(m, row=changed) if m is base else m for m in current.modules
        ),
    )
    assert materialize(second, mismatched, bound, contract) == Hold("stale")
    prepared = materialize(second, current, bound, contract)
    assert isinstance(prepared, Prepared)
    request = prepared.request
    assert isinstance(request, UpdateConfigurationModule)
    assert request.version == base.row["version"]
    assert request.return_data is False
    assert isinstance(second.unit, Unit)
    assert request.configuration_module_id == second.unit.module_id
    assert request.update.refs
    assert base.row == before


async def test_reviewed_acquisition_supplies_a_group_update_binding() -> None:
    example = await load_reading()
    pin, *rest = example.base.bindings
    assert EMPTY.target
    selected = Selection(
        pin.entity.key, Selector(name=pin.external.resolver_identity.name), ORIGIN
    )
    intent = replace(
        EMPTY,
        target=replace(EMPTY.target, inventory=(selected,)),
        claims=(claim_for(ADDRESSES, ExactMembers((PREFIX,))),),
    )
    baseline = replace(example.base, bindings=tuple(rest), previous=(), reviewed=(pin,))
    case = publication(replace(example, base=baseline), intent)
    reading = await case.read()
    assert reading.identities
    pins = VerifiedBindings(
        reading.identities,
        (*baseline.bindings, *case.plan.changes.ledger_edits.bindings),
    )
    result = materialize(case.dag.nodes[1], reading, pins, Contract(case.plan))
    assert isinstance(result, Prepared)
    assert isinstance(result.request, UpdateObjectGroup)


async def test_removing_all_rules_proves_absence_on_effective_consumers() -> None:
    example = await load_reading()
    membership = replace(
        example.source,
        path=(Field("segments"), Member("global"), *example.source.path[2:4]),
        facet=Facet.MEMBER,
    )
    intent = replace(EMPTY, claims=(claim_for(membership, ExactMembers(())),))
    case = publication(example, intent)
    reading = await case.read()
    assert reading.identities
    result = materialize(
        case.dag.nodes[1],
        reading,
        VerifiedBindings(reading.identities, case.baseline.bindings),
        Contract(case.plan),
    )
    assert isinstance(result, Prepared)
    assert isinstance(result.request, UpdateConfigurationModule)
    assert result.request.update.refs == {}
    request = result.request
    response = await case.reader.fake.client().update_configuration_module(request)
    module = case.reader.fake.store.rows[request.configuration_module_id]
    module.pop("refs", None)
    after = await case.read()
    assert after.identities
    assert after.coverage_complete
    assert isinstance(
        verify(
            result.expected,
            Answer.module(response),
            decode(after, after.identities),
            after,
        ),
        Verified,
    )


async def test_two_segments_keep_separate_placements_in_one_publication() -> None:
    case = await scenario()
    step = case.dag.nodes[2]
    effects = tuple(
        e
        for e in step.candidate.effects
        if isinstance(e, Set) and isinstance(e.slot, Slot) and outbound(e.slot)
    )
    other = Member(str(UUID(int=999)))
    additions = tuple(
        Set(replace(e.slot, path=(e.slot.path[0], other, *e.slot.path[2:])), e.value)
        for e in effects
        if isinstance(e.slot, Slot)
    )
    joint = replace(
        step, candidate=replace(step.candidate, effects=(*effects, *additions))
    )
    first, second = outbound_edits(joint)
    assert first.segment != second.segment
    assert second.segment == other
    assert first.order == second.order
    assert first.rules == second.rules
