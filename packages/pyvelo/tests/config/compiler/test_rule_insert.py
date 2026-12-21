from dataclasses import replace

from compiler_examples import GROUP, NEW, PREFIX
from compiler_publication import scenario
from compiler_readings import TENANT
from pyvelo.client.schemas.enterprise import InsertObjectGroup
from pyvelo.config.bindings.helpers import as_object, module_refs, rows_at
from pyvelo.config.bindings.rules_get import ADDRESS_GROUP_REF
from pyvelo.config.compiler.baseline import Binding
from pyvelo.config.compiler.features.groups import logical_id
from pyvelo.config.compiler.issues import ProofId
from pyvelo.config.compiler.keys import External, Member
from pyvelo.config.compiler.publish import Hold, Output, VerifiedBindings
from pyvelo.config.compiler.publish.associations import ModuleBase
from pyvelo.config.compiler.publish.firewall import (
    OutboundEdit,
    RuleEdit,
    edit_firewall,
)
from pyvelo.config.compiler.publish.groups import GroupBase, GroupEdit, edit_group
from pyvelo.config.compiler.resolver_view import resolver_view
from pyvelo.config.compiler.values import Absent
from pyvelo.core.identity import AddressGroupId
from pyvelo.core.json import Json, copy_json, dig


async def test_insertion_keeps_unclaimed_rules_and_all_surviving_targets() -> None:
    case = await scenario()
    create = edit_group(
        GroupEdit("Additional", frozenset({PREFIX})),
        GroupBase(TENANT, Absent(ProofId(1, 1))),
    )
    assert isinstance(create, InsertObjectGroup)
    answer = await case.reader.fake.client().insert_object_group(create)
    reading = await case.read()
    view = resolver_view(TENANT, reading.inventory, case.reader.client)
    group = view.address_groups.lookup_key(AddressGroupId(answer.id_))
    output = Output(1, Binding(NEW, External(TENANT, group)))
    bindings = VerifiedBindings(view, case.baseline.bindings, (output,))
    module = next(m for m in reading.modules if m.unit == case.dag.nodes[2].unit)
    base = ModuleBase(module, reading.inventory)
    original = copy_json(module.row)
    (segment,) = rows_at(module.row, "data", "segments")
    before = rows_at(segment, "outbound")
    member = Member("added")
    existing = tuple(
        Member(str(logical_id(r.get("ruleLogicalId")) or r["name"])) for r in before
    )
    edit = OutboundEdit(
        Member(str(view.segments.identities()[0].logical_id)),
        (member, *existing),
        (RuleEdit(member, "Additional rule", "drop", "ipv4", NEW),),
    )
    after = edit_firewall(base, edit, bindings)
    assert not isinstance(after, Hold)
    (new_segment,) = rows_at(after.data, "segments")
    outbound = rows_at(new_segment, "outbound")
    assert outbound[1:] == before
    assert dig(outbound[0], "match", "dAddressGroup") == str(group.logical_id)
    assert dig(outbound[0], "match", "ipVersion") == "IPv4"
    assert dig(outbound[0], "action", "allow_or_deny") == "deny"
    old = module_refs(module.row, ADDRESS_GROUP_REF)
    actual = module_refs({"refs": after.refs}, ADDRESS_GROUP_REF)
    assert actual[:-1] == old
    assert actual[-1]["enterpriseObjectId"] == group.id
    assert actual[-1]["moduleId"] == module.unit.module_id
    assert actual[-1]["configurationId"] == module.unit.configuration_id
    assert module.row == original
    _check_ordinary(base, edit, bindings)
    mixed = copy_json(module.row)
    first = rows_at(mixed, "data", "segments")[0]
    as_object(rows_at(first, "outbound")[0]["match"]).update(
        ipVersion="IPv4", dip="192.0.2.1"
    )
    changed = replace(base, module=replace(module, row=mixed))
    rebind = OutboundEdit(edit.segment, None, (RuleEdit(existing[0], destination=NEW),))
    assert isinstance(edit_firewall(changed, rebind, bindings), Hold)
    assert isinstance(edit_firewall(base, edit, replace(bindings, outputs=())), Hold)
    for key, value in (
        ("moduleId", -1),
        ("configurationId", -1),
        ("type", "port_group"),
        ("segmentLogicalId", str(group.logical_id)),
    ):
        broken = copy_json(module.row)
        as_object(dig(broken, "refs", ADDRESS_GROUP_REF))[key] = value
        invalid = replace(base, module=replace(module, row=broken))
        assert isinstance(edit_firewall(invalid, edit, bindings), Hold)


async def test_removal_requires_explicit_keys_and_drops_the_final_use() -> None:
    case = await scenario()
    reading = await case.read()
    view = resolver_view(TENANT, reading.inventory, case.reader.client)
    bindings = VerifiedBindings(view, case.baseline.bindings)
    module = next(m for m in reading.modules if m.unit == case.dag.nodes[2].unit)
    base = ModuleBase(module, reading.inventory)
    (segment,) = rows_at(module.row, "data", "segments")
    keys = tuple(Member(str(r["name"])) for r in rows_at(segment, "outbound"))
    edit = OutboundEdit(Member(str(view.segments.identities()[0].logical_id)), (), ())
    assert isinstance(edit_firewall(base, edit, bindings), Hold)
    after = edit_firewall(base, replace(edit, removed=frozenset(keys)), bindings)
    assert not isinstance(after, Hold)
    assert ADDRESS_GROUP_REF not in after.refs
    assert rows_at(after.data, "segments")[0]["outbound"] == []


def _check_ordinary(
    base: ModuleBase, edit: OutboundEdit, bindings: VerifiedBindings
) -> None:
    module = base.module
    wire = copy_json(module.row)
    ordinary: dict[str, Json] = {
        "configurationId": module.unit.configuration_id,
        "moduleId": module.unit.module_id,
        "ref": "ordinary",
        "type": "retained",
        "segmentObjectId": None,
        "enterpriseObjectId": 501,
        "data": {"setting": False},
    }
    as_object(wire["refs"])["ordinary"] = ordinary
    expanded = replace(base, module=replace(module, row=wire))
    assert isinstance(edit_firewall(expanded, edit, bindings), Hold)
    certified = replace(expanded, ordinary=frozenset({("ordinary", "retained")}))
    preserved = edit_firewall(certified, edit, bindings)
    assert not isinstance(preserved, Hold)
    assert preserved.refs["ordinary"] == ordinary


async def test_first_group_rule_requires_certified_empty_references() -> None:
    case = await scenario()
    reading = await case.read()
    view = resolver_view(TENANT, reading.inventory, case.reader.client)
    bindings = VerifiedBindings(view, case.baseline.bindings)
    group = view.address_groups.identities()[0]
    module = next(m for m in reading.modules if m.unit == case.dag.nodes[2].unit)
    member = Member("added")
    edit = OutboundEdit(
        Member(str(view.segments.identities()[0].logical_id)),
        (member,),
        (RuleEdit(member, "First", "drop", "ipv4", GROUP),),
    )
    empty = copy_json(module.row)
    rows_at(empty, "data", "segments")[0]["outbound"] = []
    empty["refs"] = None
    clean = replace(module, row=empty)
    assert not ModuleBase.for_write(clean, reading).complete
    certified = replace(
        reading,
        capabilities=replace(reading.capabilities, null_firewall_refs_empty=True),
    )
    inserted = edit_firewall(ModuleBase.for_write(clean, certified), edit, bindings)
    assert not isinstance(inserted, Hold)
    (new_ref,) = module_refs({"refs": inserted.refs}, ADDRESS_GROUP_REF)
    assert new_ref["enterpriseObjectId"] == group.id
    assert clean.row["refs"] is None
    del empty["refs"]
    assert not ModuleBase.for_write(clean, certified).complete
