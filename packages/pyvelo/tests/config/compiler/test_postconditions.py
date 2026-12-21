from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import UUID

from compiler_examples import ADDRESSES, PREFIX, claim_for, create_group, load_reading
from compiler_graphs import EMPTY
from compiler_publication import publication, scenario
from pyvelo.client.schemas.configuration import UpdateConfigurationModule
from pyvelo.client.schemas.enterprise import InsertObjectGroup, UpdateObjectGroup
from pyvelo.config.bindings.helpers import as_object, module_refs, rows_at
from pyvelo.config.bindings.rules_get import ADDRESS_GROUP_REF
from pyvelo.config.compiler.claims import Equals, ExactMembers
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.envelopes import Reading
from pyvelo.config.compiler.keys import Facet, Field
from pyvelo.config.compiler.publish import Hold, NoChange, Output, VerifiedBindings
from pyvelo.config.compiler.publish.materialize import (
    Contract,
    Expected,
    Prepared,
    materialize,
)
from pyvelo.config.compiler.publish.verify import (
    Answer,
    Divergent,
    Uncertain,
    Verified,
    verify,
)
from pyvelo.config.compiler.review import Grant, check_review
from pyvelo.core.json import Json, copy_json, dig


async def _replay(number: int) -> dict[str, Json]:
    case = await scenario()
    first, second = case.dag.nodes.values()
    reading = await case.read()
    assert reading.identities
    contract = Contract(case.plan)
    pins = VerifiedBindings(reading.identities, case.baseline.bindings)
    create = materialize(first, reading, pins, contract)
    assert isinstance(create, Prepared)
    assert isinstance(create.request, InsertObjectGroup)
    client = case.reader.fake.client()
    made = await client.insert_object_group(create.request)
    assigned = str(UUID(int=number))
    case.reader.fake.store.objects[made.id_]["logicalId"] = assigned
    current = await case.read()
    assert current.identities
    graph = decode(current, current.identities)
    ambiguous = verify(create.expected, Answer("lost"), graph, current)
    assert isinstance(ambiguous, Uncertain)
    wrong = verify(
        create.expected, Answer("confirmed", created_id=made.id_ + 1), graph, current
    )
    assert not isinstance(wrong, Verified)
    result = verify(
        create.expected, Answer("confirmed", created_id=made.id_), graph, current
    )
    assert isinstance(result, Verified)
    assert result.output is not None
    bound = VerifiedBindings(current.identities, pins.existing, (result.output,))
    module = materialize(second, current, bound, result.contract)
    assert isinstance(module, Prepared)
    assert isinstance(module.request, UpdateConfigurationModule)
    request = module.request
    expected = module.expected
    assert isinstance(materialize(second, current, bound, contract), Hold)
    grant = Grant(
        "operator",
        case.baseline.tenant,
        case.plan.digest,
        case.plan.approvals_required,
        datetime.now(UTC) + timedelta(hours=1),
    )
    progress = result.contract.verified
    (verified,) = progress
    for invalid in (
        replace(verified, output=None),
        replace(verified, after=replace(verified.after, guard_digest="changed")),
    ):
        assert check_review(case.plan, invalid.after, grant, verified=(invalid,))
    assert not check_review(
        case.plan, result.contract.current, grant, verified=progress
    )
    assert check_review(case.plan, case.plan.evidence, grant, verified=progress)
    response = await client.update_configuration_module(request)
    if number == 102:
        rules = rows_at(
            rows_at(
                case.reader.fake.store.rows[request.configuration_module_id],
                "data",
                "segments",
            )[0],
            "outbound",
        )
        rules[0]["ruleLogicalId"] = str(UUID(int=1001))
        original = rules[1]["ruleLogicalId"]
        rules[1]["ruleLogicalId"] = str(UUID(int=1002))
        changed = await case.read()
        assert changed.identities
        replaced = verify(
            expected,
            Answer.module(response),
            decode(changed, changed.identities),
            changed,
        )
        assert isinstance(replaced, Divergent)
        assert replaced.reason == "outside_edit"
        rules[1]["ruleLogicalId"] = original
    after = await case.read()
    _check_module(expected, after, Answer.module(response))
    return _unbound(request, assigned)


def _check_module(expected: Expected, after: Reading, success: Answer) -> None:
    assert after.identities
    observed = decode(after, after.identities)
    limited = replace(after, group_limits=())
    assert not isinstance(
        verify(expected, success, decode(limited, after.identities), limited),
        Verified,
    )
    stale = verify(expected, Answer("confirmed", 0), observed, after)
    assert isinstance(stale, Divergent)
    assert stale.reason == "conflict"
    assert stale.refresh == expected.footprint
    effect = verify(expected, success, observed, after)
    assert isinstance(effect, Verified)
    assert effect.verified
    opaque = verify(expected, success, observed, replace(after, coverage=()))
    assert isinstance(opaque, Uncertain)
    assert opaque.reason == "unverified"
    row = next(m for m in after.modules if m.unit == expected.step.unit)

    def changed(wire: dict[str, Json]) -> Reading:
        return replace(
            after,
            modules=tuple(
                replace(m, row=wire) if m == row else m for m in after.modules
            ),
        )

    extra = copy_json(row.row)
    segment = rows_at(extra, "data", "segments")[0]
    rules = rows_at(segment, "outbound")
    segment["outbound"] = [*rules, {"name": "unexpected", "match": {}}]
    longer = changed(extra)
    result = verify(expected, success, decode(longer, after.identities), longer)
    assert isinstance(result, Divergent)
    assert result.reason == "outside_edit"
    foreign = copy_json(row.row)
    module_refs(foreign, ADDRESS_GROUP_REF)[0]["enterpriseId"] = (
        row.unit.tenant.enterprise_id + 1
    )
    contradicted = changed(foreign)
    assert not isinstance(
        verify(expected, success, decode(contradicted, after.identities), contradicted),
        Verified,
    )
    dropped = copy_json(row.row)
    del as_object(dropped["refs"])[ADDRESS_GROUP_REF]
    broken = changed(dropped)
    missing = verify(expected, success, decode(broken, after.identities), broken)
    assert isinstance(missing, Divergent)
    assert missing.reason == "association_lost"
    edited = copy_json(row.row)
    neighbor = rows_at(rows_at(edited, "data", "segments")[0], "outbound")[1]
    neighbor["loggingEnabled"] = not neighbor.get("loggingEnabled")
    outside = changed(edited)
    other = verify(expected, success, decode(outside, after.identities), outside)
    assert isinstance(other, Divergent)
    assert other.reason == "outside_edit"


def _unbound(request: UpdateConfigurationModule, assigned: str) -> dict[str, Json]:
    wire: dict[str, Json] = request.model_dump(by_alias=True, mode="json")
    update = as_object(wire["_update"])
    rule = rows_at(rows_at(update, "data", "segments")[0], "outbound")[0]
    assert dig(rule, "match", "dAddressGroup") == assigned
    assert module_refs(update, ADDRESS_GROUP_REF)[-1]["logicalId"] == assigned
    del as_object(rule["match"])["dAddressGroup"]
    del module_refs(update, ADDRESS_GROUP_REF)[-1]["logicalId"]
    return wire


async def test_verified_create_binds_only_the_two_dependent_references() -> None:
    assert await _replay(101) == await _replay(102)


async def test_a_verified_group_frees_only_its_own_reservation() -> None:
    case = publication(await load_reading(), create_group(size=2))
    contract = Contract(case.plan)
    reading = await case.read()
    outputs: tuple[Output, ...] = ()
    for step in case.dag.nodes.values():
        assert reading.identities
        pins = VerifiedBindings(reading.identities, case.baseline.bindings, outputs)
        prepared = materialize(step, reading, pins, contract)
        assert isinstance(prepared, Prepared)
        assert isinstance(prepared.request, InsertObjectGroup)
        made = await case.reader.fake.client().insert_object_group(prepared.request)
        reading = await case.read()
        assert reading.identities
        result = verify(
            prepared.expected,
            Answer("confirmed", created_id=made.id_),
            decode(reading, reading.identities),
            reading,
        )
        assert isinstance(result, Verified)
        assert result.output
        outputs = (*outputs, result.output)
        contract = result.contract
    assert len(outputs) == 2


async def test_external_group_added_during_create_is_not_an_approved_predecessor() -> (
    None
):
    case = await scenario()
    reading = await case.read()
    assert reading.identities
    prepared = materialize(
        case.dag.nodes[1],
        reading,
        VerifiedBindings(reading.identities, case.baseline.bindings),
        Contract(case.plan),
    )
    assert isinstance(prepared, Prepared)
    request = prepared.request
    assert isinstance(request, InsertObjectGroup)
    client = case.reader.fake.client()
    made = await client.insert_object_group(request)
    store = case.reader.fake.store
    other = next(
        row
        for key, row in store.objects.items()
        if key != made.id_ and row["type"] == request.type_
    )
    other["description"] = "outside"
    moved = await case.read()
    assert moved.identities
    result = verify(
        prepared.expected,
        Answer("confirmed", created_id=made.id_),
        decode(moved, moved.identities),
        moved,
    )
    assert isinstance(result, Divergent)
    assert result.reason == "outside_edit"
    await client.insert_object_group(request.model_copy(update={"name": "unrelated"}))
    after = await case.read()
    assert after.identities
    result = verify(
        prepared.expected,
        Answer("confirmed", created_id=made.id_),
        decode(after, after.identities),
        after,
    )
    assert isinstance(result, Divergent)
    assert result.reason == "outside_edit"


async def test_verified_update_compares_only_permitted_network_normalization() -> None:
    example = await load_reading()
    case = publication(
        example, replace(EMPTY, claims=(claim_for(ADDRESSES, ExactMembers((PREFIX,))),))
    )
    reading = await case.read()
    assert reading.identities
    step = case.dag.nodes[1]
    contract = Contract(case.plan)
    prepared = materialize(
        step,
        reading,
        VerifiedBindings(reading.identities, case.baseline.bindings),
        contract,
    )
    assert isinstance(prepared, Prepared)
    request = prepared.request
    assert isinstance(request, UpdateObjectGroup)
    updated = await case.reader.fake.client().update_object_group(request)
    entry = case.reader.fake.store.objects[request.id_]["data"][0]
    entry["ip"] = "203.0.113.4"
    after = await case.read()
    assert after.identities
    observed = decode(after, after.identities)
    confirmed = verify(
        prepared.expected, Answer("confirmed", updated.rows), observed, after
    )
    assert isinstance(confirmed, Verified)
    noop = materialize(
        step,
        after,
        VerifiedBindings(after.identities, case.baseline.bindings),
        contract,
    )
    assert isinstance(noop, NoChange)
    repeated = await case.read()
    assert repeated.identities
    assert isinstance(
        verify(
            noop.expected,
            Answer("skipped"),
            decode(repeated, repeated.identities),
            repeated,
        ),
        Verified,
    )

    data = case.reader.fake.store.objects[request.id_]["data"]
    data.append(copy_json(entry))
    repeated_entry = await case.read()
    assert repeated_entry.identities
    assert isinstance(
        materialize(
            step,
            repeated_entry,
            VerifiedBindings(repeated_entry.identities, case.baseline.bindings),
            contract,
        ),
        Hold,
    )
    data.pop()
    case.reader.fake.store.objects[request.id_]["description"] = "outside"
    changed = await case.read()
    assert changed.identities
    skipped = materialize(
        step,
        changed,
        VerifiedBindings(changed.identities, case.baseline.bindings),
        contract,
    )
    assert isinstance(skipped, Hold)


async def test_renaming_a_referenced_group_preserves_its_uses() -> None:
    example = await load_reading()
    name = replace(ADDRESSES, path=(Field("name"),), facet=Facet.VALUE)
    case = publication(
        example, replace(EMPTY, claims=(claim_for(name, Equals("Replacement")),))
    )
    reading = await case.read()
    assert reading.identities
    prepared = materialize(
        case.dag.nodes[1],
        reading,
        VerifiedBindings(reading.identities, case.baseline.bindings),
        Contract(case.plan),
    )
    assert isinstance(prepared, Prepared)
    assert isinstance(prepared.request, UpdateObjectGroup)
    response = await case.reader.fake.client().update_object_group(prepared.request)
    after = await case.read()
    assert after.identities
    result = verify(
        prepared.expected,
        Answer("confirmed", response.rows),
        decode(after, after.identities),
        after,
    )
    assert isinstance(result, Verified)


async def test_prefix_publication_protects_domain_spelling_and_extra_attributes() -> (
    None
):
    example = await load_reading()
    original = await scenario()
    row = next(
        r
        for r in original.reader.fake.store.objects.values()
        if r["type"] == "address_group"
    )
    domain: dict[str, Json] = {"domain": "Example.org", "extra": [False]}
    row["data"].append(copy_json(domain))
    before = await original.read()
    assert before.identities
    intent = replace(EMPTY, claims=(claim_for(ADDRESSES, ExactMembers((PREFIX,))),))
    case = publication(
        replace(example, graph=decode(before, before.identities)), intent
    )
    step = case.dag.nodes[1]
    contract = Contract(case.plan)
    prepared = materialize(
        step,
        before,
        VerifiedBindings(before.identities, case.baseline.bindings),
        contract,
    )
    assert isinstance(prepared, Prepared)
    assert isinstance(prepared.request, UpdateObjectGroup)
    assert isinstance(prepared.request.data, list)
    assert prepared.request.data[-1] == domain
    row["data"] = [copy_json(entry) for entry in prepared.request.data]
    row["data"][-1]["domain"] = "example.org"
    moved = await original.read()
    assert moved.identities
    assert isinstance(
        materialize(
            step,
            moved,
            VerifiedBindings(moved.identities, case.baseline.bindings),
            contract,
        ),
        Hold,
    )
