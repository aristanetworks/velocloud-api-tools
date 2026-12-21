from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import override

import pytest
from compiler_examples import (
    ADDRESSES,
    PREFIX,
    PROFILE,
    claim_for,
    load_reading,
    positioned,
)
from compiler_graphs import EMPTY, ORIGIN
from compiler_publication import Scenario, publication, scenario
from compiler_readings import RecordedReader
from pyvelo.client.schemas.configuration import UpdateConfigurationModule
from pyvelo.client.schemas.enterprise import InsertObjectGroup
from pyvelo.config.bindings.helpers import as_object
from pyvelo.config.compiler import review
from pyvelo.config.compiler.baseline import Binding
from pyvelo.config.compiler.binding import align
from pyvelo.config.compiler.claims import ExactMembers
from pyvelo.config.compiler.compose import Selection
from pyvelo.config.compiler.coverage import Need, Unit
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.envelopes import PageBatch, Reading
from pyvelo.config.compiler.graph import Blockers, prove_unused
from pyvelo.config.compiler.ground import ground
from pyvelo.config.compiler.keys import Entity, External, Key
from pyvelo.config.compiler.observe import observe_step
from pyvelo.config.compiler.publish import Hold, Output, VerifiedBindings
from pyvelo.config.compiler.publish.materialize import Contract, Prepared, materialize
from pyvelo.config.compiler.publish.verify import Answer, Verified, verify
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.registry import Selector
from pyvelo.core.identity import EdgeIdentity, ProfileIdentity

_STACK = "edge/getEdgeConfigurationStack"
_PROFILE = "configuration/getConfiguration"


def _outside(case: Scenario) -> int:
    unit = case.dag.nodes[2].unit
    assert isinstance(unit, Unit)
    store = case.reader.fake.store
    return next(
        i
        for i, s in store.stacks.items()
        if i is not None and s.profile != unit.configuration_id
    )


def _edit_outside(case: Scenario) -> None:
    store = case.reader.fake.store
    num = _outside(case)
    store.edges[num]["name"] = "Changed"
    store.module_row(store.stacks[num].edge, "deviceSettings")["data"]["note"] = (
        "changed"
    )


async def _read(case: Scenario) -> Reading:
    result = await observe_step(case.reader, case.dag.nodes[2])
    assert result.coverage_complete, result.issues
    return replace(result, group_limits=tuple((edge, 3) for edge in case.edges))


def _prepare(
    case: Scenario, r: Reading, contract: Contract, outputs: tuple[Output, ...]
) -> Prepared | Hold:
    assert r.identities
    result = materialize(
        case.dag.nodes[2 if outputs else 1],
        r,
        VerifiedBindings(r.identities, case.baseline.bindings, outputs),
        contract,
    )
    assert isinstance(result, (Prepared, Hold))
    return result


@pytest.mark.parametrize("scoped", [True, False])
async def test_create_then_profile_ignores_an_unrelated_edit_only(
    *, scoped: bool
) -> None:
    example = await load_reading()
    bindings = tuple(
        replace(
            pin,
            external=replace(
                pin.external,
                resolver_identity=replace(
                    pin.external.resolver_identity, name="Earlier"
                ),
            ),
        )
        if pin.entity == PROFILE
        else pin
        for pin in example.base.bindings
    )
    case = publication(
        replace(example, base=replace(example.base, bindings=bindings)), positioned()
    )
    first = case.dag.nodes[1]
    reader = case.reader
    client = reader.fake.client()
    before = await observe_step(reader, first) if scoped else await case.read()
    prepared = _prepare(case, before, Contract(case.plan), ())
    assert isinstance(prepared, Prepared)
    assert isinstance(prepared.request, InsertObjectGroup)
    made = await client.insert_object_group(prepared.request)
    _edit_outside(case)
    after = await observe_step(reader, first) if scoped else await case.read()
    if scoped:
        assert reader.fake.count(_STACK) == reader.fake.count(_PROFILE) == 0
    assert after.identities
    fresh = decode(after, after.identities)
    result = verify(
        prepared.expected, Answer("confirmed", created_id=made.id_), fresh, after
    )
    assert isinstance(result, Verified)
    assert result.output
    if scoped:
        assert isinstance(
            prove_unused(fresh, result.output.binding.external, ()), Blockers
        )
    current = await _read(case) if scoped else after
    if scoped:
        assert reader.fake.count(_STACK) == len(case.edges)
        assert reader.fake.count(_PROFILE) == 1
    grant = review.Grant(
        "operator",
        case.baseline.tenant,
        case.plan.digest,
        case.plan.approvals_required,
        datetime.now(UTC) + timedelta(hours=1),
    )
    assert current.identities
    evidence = case.plan.evidence.refresh(decode(current, current.identities))
    assert not review.check_review(
        case.plan,
        evidence,
        grant,
        verified=result.contract.verified,
        step=case.dag.nodes[2],
    )
    outputs = (result.output,)
    module = _prepare(case, current, result.contract, outputs)
    assert isinstance(module, Prepared)
    assert isinstance(module.request, UpdateConfigurationModule)
    for limit in (None, 1, 4):
        changed = replace(
            current,
            group_limits=tuple((e, limit) for e in case.edges if limit is not None),
        )
        assert isinstance(_prepare(case, changed, result.contract, outputs), Hold)
    response = await client.update_configuration_module(module.request)
    reader.fake.store.edges[_outside(case)]["name"] = "Changed again"
    stored = await _read(case) if scoped else await case.read()
    assert stored.identities
    assert isinstance(
        verify(
            module.expected,
            Answer.module(response),
            decode(stored, stored.identities),
            stored,
        ),
        Verified,
    )


async def test_group_replacement_still_reads_all_possible_users() -> None:
    case = publication(
        await load_reading(),
        replace(EMPTY, claims=(claim_for(ADDRESSES, ExactMembers((PREFIX,))),)),
    )
    reading = await observe_step(case.reader, case.dag.nodes[1])
    assert reading.coverage_complete
    assert case.reader.fake.count(_STACK) == 3
    assert case.reader.fake.count(_PROFILE) == 2


class _Moved(RecordedReader):
    checks: int = 0
    dangling: int | None = None

    @override
    async def fetch(self, need: Need) -> PageBatch:
        batch = await super().fetch(need)
        if need.population == "edges":
            self.checks += 1
            for row in batch.rows:
                if (
                    row["id"] == self.dangling
                    if self.dangling is not None
                    else self.checks % 2 == 0
                ):
                    as_object(as_object(row["configuration"])["enterprise"])["id"] = 999
        return batch


async def test_membership_must_remain_complete_and_stable() -> None:
    case = await scenario()
    step = case.dag.nodes[2]
    reader = _Moved()
    result = await observe_step(reader, step)
    assert not result.coverage_complete
    assert result.attempts == 2
    assert result.issues[0].code == "unstable_population"
    dangling = _Moved()
    dangling.dangling = _outside(case)
    hidden = await observe_step(dangling, step)
    assert not hidden.coverage_complete
    assert hidden.issues[0].code == "unstable_population"
    reader = case.reader
    reader.capabilities = replace(
        reader.capabilities, visible=reader.capabilities.visible - {"edges"}
    )
    assert not (await observe_step(reader, step)).coverage_complete


async def test_scoped_projection_and_refusals_match_the_full_read() -> None:
    case = await scenario()
    scoped = await _read(case)
    full = await case.read()
    assert scoped.identities
    assert full.identities
    for limit in (None, 1, 3):
        limits = tuple((edge, limit) for edge in case.edges if limit is not None)
        left = decode(replace(scoped, group_limits=limits), scoped.identities)
        right = decode(replace(full, group_limits=limits), full.identities)
        a = reconcile(case.plan.intent, left, case.baseline)
        b = reconcile(case.plan.intent, right, case.baseline)
        assert a.blocked == b.blocked
        assert [i.code for i in a.issues] == [i.code for i in b.issues]
        assert a.losses == b.losses
        assert a.impact == b.impact
        assert a.protected == b.protected.intersection(a.before.facts)
        assert [(d.slot, d.decision.outcome) for d in a.decisions] == [
            (d.slot, d.decision.outcome) for d in b.decisions
        ]
        assert (
            ground(a, left, scoped.capabilities).candidates
            == ground(b, right, full.capabilities).candidates
        )
        if limit == 3:
            assert not a.blocked
            assert case.plan.evidence.refresh(left).select(
                left.scope
            ) == case.plan.evidence.select(left.scope)
    edit = replace(EMPTY, claims=(claim_for(ADDRESSES, ExactMembers((PREFIX,))),))
    restricted = reconcile(edit, left, case.baseline)
    assert not ground(restricted, left, scoped.capabilities).candidates


async def test_each_assigned_edge_and_its_settings_remain_guarded() -> None:
    case = await scenario()
    reader = case.reader
    store = reader.fake.store
    first = case.dag.nodes[1]
    create = _prepare(case, await observe_step(reader, first), Contract(case.plan), ())
    assert isinstance(create, Prepared)
    assert isinstance(create.request, InsertObjectGroup)
    made = await reader.fake.client().insert_object_group(create.request)
    after = await observe_step(reader, first)
    assert after.identities
    result = verify(
        create.expected,
        Answer("confirmed", created_id=made.id_),
        decode(after, after.identities),
        after,
    )
    assert isinstance(result, Verified)
    assert result.output
    outputs = (result.output,)
    edge = next(iter(case.edges))
    assert isinstance(edge, External)
    identity = edge.resolver_identity
    assert isinstance(identity, EdgeIdentity)
    covered = store.stacks[identity.id]
    local = store.module_row(covered.edge, "deviceSettings")["data"]
    local["changed"] = True
    assert isinstance(_prepare(case, await _read(case), result.contract, outputs), Hold)
    del local["changed"]
    incoming = _outside(case)
    store.stacks[incoming] = store.stacks[incoming]._replace(profile=covered.profile)
    expanded = await observe_step(reader, case.dag.nodes[2])
    assert expanded.coverage_complete
    assert isinstance(
        _prepare(
            case,
            replace(expanded, group_limits=tuple((e, 3) for e in case.edges)),
            result.contract,
            outputs,
        ),
        Hold,
    )


async def test_materialization_reuses_the_reviewed_plan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case = await scenario()

    def unexpected(*_args: object) -> None:
        pytest.fail("Plan validation must run once")

    monkeypatch.setattr(review, "reconcile", unexpected)
    monkeypatch.setattr(review, "ground", unexpected)
    reading = await observe_step(case.reader, case.dag.nodes[1])
    assert isinstance(_prepare(case, reading, Contract(case.plan), ()), Prepared)


async def test_selection_checks_every_listed_identity_without_reading_its_modules() -> (
    None
):
    case = await scenario()
    unit = case.dag.nodes[2].unit
    assert isinstance(unit, Unit)
    observed = await _read(case)
    assert observed.identities
    other = next(
        p
        for p in observed.identities.profiles.identities()
        if p.id != unit.configuration_id
    )
    tenant = case.baseline.tenant
    extra = Binding(Entity(tenant, Key("Profile", "other"), 1), External(tenant, other))
    base = replace(case.baseline, bindings=(*case.baseline.bindings, extra))
    graph = decode(observed, observed.identities)
    assert not align(case.plan.intent, graph, base).issues
    pin = next(b for b in base.bindings if b.entity == PROFILE)
    native = pin.external.resolver_identity
    assert isinstance(native, ProfileIdentity)
    case.reader.fake.store.configurations[other.id]["name"] = native.name
    duplicate = await _read(case)
    assert duplicate.identities
    assert case.plan.intent.target
    selection = Selection(PROFILE.key, Selector(name=native.name), ORIGIN)
    intent = replace(
        case.plan.intent,
        target=replace(case.plan.intent.target, inventory=(selection,)),
    )
    unpinned = replace(
        base, bindings=tuple(b for b in base.bindings if b != pin), reviewed=(pin,)
    )
    result = align(intent, decode(duplicate, duplicate.identities), unpinned)
    assert any(i.code == "ambiguous_binding" for i in result.issues)
