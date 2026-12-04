import uuid
from collections.abc import Iterator
from typing import Any, Final

import pytest
from pyvelo.engine.configuration import Unit
from pyvelo.engine.contracts import (
    CallStep,
    CreateStep,
    ModuleStep,
    ObjectStep,
    placeholder,
)
from pyvelo.engine.creates import CreatePlan, CreateUnit
from pyvelo.engine.emit import SaveStep
from pyvelo.engine.facts import Facts, SegmentFact, ServiceFact
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.minted import MINTED_PREFIX, is_minted, mint
from pyvelo.engine.objects import ObjectPlan, plan_objects, stored_objects
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.records import Context
from pyvelo.engine.save import ConfigurationPart, plan_save
from pyvelo.engine.schedule import Plan
from pyvelo.engine.schema import (
    AddressGroupIdentity,
    NetworkServiceIdentity,
    SegmentIdentity,
)
from segment_helpers import GLOBAL, GUEST, ds_entry, firewall_entry

from .test_names import StubLookup, StubTable

P: Final = 100
PRIMARY: Final = "deviceSettings:dns:primaryProvider"
RULE: Final = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
TAG: Final = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
EDGE_DNS: Final = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
FACTS: Final = Facts(
    segments={
        GLOBAL[0]: SegmentFact(GLOBAL[3], GLOBAL[1], GLOBAL[2]),
        GUEST[0]: SegmentFact(GUEST[3], GUEST[1], GUEST[2]),
    },
    services={TAG: ServiceFact(41, "prefixTag"), EDGE_DNS: ServiceFact(42, "dns")},
)
SEGMENTS: Final = tuple(
    SegmentIdentity(name, number, object_id, uuid.UUID(logical))
    for number, name, logical, object_id in (GLOBAL, GUEST)
)
STORED_SERVICES: Final = (
    NetworkServiceIdentity("Corp DNS", uuid.UUID(TAG), 41, "prefixTag"),
    NetworkServiceIdentity("Edge DNS", uuid.UUID(EDGE_DNS), 42, "dns"),
)
NAMES: Final = StubLookup(
    *SEGMENTS,
    *STORED_SERVICES,
    tables={
        SegmentIdentity: StubTable(),
        NetworkServiceIdentity: StubTable(),
        AddressGroupIdentity: StubTable(),
    },
)
CTX: Final = Context(names=NAMES, route_services=FACTS)


def _service_row(row_id: int, logical_id: str, name: str, kind: str) -> Json:
    data: Json = {"isPrivate": False, "ipv4Servers": ["10.0.0.1"]}
    return {
        "id": row_id,
        "logicalId": logical_id,
        "name": name,
        "enterpriseId": 7,
        "type": kind,
        "data": data,
    }


ROWS: Final[dict[str, list[Json]]] = {
    "services.prefixTag": [_service_row(41, TAG, "Corp DNS", "prefixTag")],
    "services.dns": [_service_row(42, EDGE_DNS, "Edge DNS", "dns")],
}


def _objects(document: Json) -> ObjectPlan:
    plan = plan_objects(stored_objects(ROWS), document, CTX)
    assert plan.findings == ()
    return plan


def _new_dns(name: str) -> Json:
    return {
        "services": {"dns": {name: {"isPrivate": False, "ipv4Servers": ["9.9.9.9"]}}}
    }


def _new_group(name: str) -> Json:
    entry: Json = {"ip": "10.1.0.0", "rule_type": "netmask", "mask": "255.255.0.0"}
    body: Json = {"_op": "add", "data": [entry]}
    return {"object_groups": {"address": {name: body}}}


def _profile_units() -> dict[str, Unit]:
    entry = ds_entry(GLOBAL)
    entry["dns"] = {"primaryProvider": {"ref": PRIMARY}}
    firewall = firewall_entry(GLOBAL, rule_logical_id=RULE)
    stored: dict[str, Json] = {
        "deviceSettings": {"segments": [entry]},
        "firewall": {"segments": [firewall]},
    }
    ids = {"deviceSettings": 110, "firewall": 112}
    return {m: Unit(m, ids[m], 5, data, {}) for m, data in stored.items()}


def _provider(name: str) -> dict[str, Json]:
    provider: Json = {"dns": {"primary_provider": {"service": name}}}
    return {"deviceSettings": {"segments": {GLOBAL[1]: provider}}}


def _rule_name() -> str:
    (rule,) = firewall_entry(GLOBAL, rule_logical_id=RULE)["outbound"]
    return str(rule["name"])


def _group_named(name: str) -> dict[str, Json]:
    rule: Json = {"match": {"destination_address_group": name}}
    outbound: Json = {_rule_name(): rule}
    return {"firewall": {"segments": {GLOBAL[1]: {"outbound": outbound}}}}


def _flat(found: Plan[SaveStep]) -> list[SaveStep]:
    return [step for each in found.rounds for step in each]


def _created_dns() -> Plan[SaveStep]:
    part = ConfigurationPart("profile", P, _profile_units(), _provider("Corp DNS"))
    return plan_save([part], _objects(_new_dns("Corp DNS")), FACTS, CTX)


def _created_group() -> Plan[SaveStep]:
    part = ConfigurationPart("profile", P, _profile_units(), _group_named("Servers"))
    return plan_save([part], _objects(_new_group("Servers")), FACTS, CTX)


def test_a_dns_service_created_and_named_by_a_profile_saves_in_two_rounds() -> None:
    found = _created_dns()
    assert refusals(found.findings) == ()
    assert len(found.rounds) == 2
    ((insert,), (write,)) = found.rounds
    assert isinstance(insert, ObjectStep)
    assert (insert.kind, insert.op) == ("services.dns", "insert")
    assert isinstance(write, ModuleStep)
    assert (write.module, write.configuration_id) == ("deviceSettings", P)
    data: Any = write.data
    assert data["segments"][0]["dns"] == {"primaryProvider": {"ref": PRIMARY}}
    refs: Any = write.refs
    (row,) = refs[PRIMARY]
    assert row["enterpriseObjectId"] == placeholder("answer", 0, "id")


def test_an_address_group_created_and_named_by_a_firewall_rule_saves_in_two_rounds() -> (  # noqa: E501 (a test's name)
    None
):
    found = _created_group()
    assert refusals(found.findings) == ()
    assert len(found.rounds) == 2
    ((insert,), (write,)) = found.rounds
    assert isinstance(insert, ObjectStep)
    assert (insert.kind, insert.op) == ("object_groups.address", "insert")
    assert isinstance(write, ModuleStep)
    assert write.module == "firewall"
    data: Any = write.data
    (rule,) = data["segments"][0]["outbound"]
    assert rule["match"]["dAddressGroup"] == placeholder("answer", 0, "logicalId")


def _provider_row(found: Plan[SaveStep]) -> Any:
    (write,) = [s for s in _flat(found) if isinstance(s, ModuleStep)]
    refs: Any = write.refs
    (row,) = refs[PRIMARY]
    return row


def test_a_name_resolves_within_its_kind_only() -> None:
    assert refusals(_created_dns().findings) == ()
    assert _provider_row(_created_dns())["enterpriseObjectId"] == placeholder(
        "answer", 0, "id"
    )
    new_tag: Json = {
        "services": {"prefixTag": {"Edge DNS": {"_op": "add", "data": {}}}}
    }
    part = ConfigurationPart("profile", P, _profile_units(), _provider("Edge DNS"))
    found = plan_save([part], _objects(new_tag), FACTS, CTX)
    assert refusals(found.findings) == ()
    assert _provider_row(found)["enterpriseObjectId"] == 42


def test_a_name_finds_the_stored_object_of_that_exact_name_before_a_new_one_differing_in_case() -> (  # noqa: E501 (a test's name)
    None
):
    stored = AddressGroupIdentity("Servers", 77, uuid.UUID(RULE))
    base = StubLookup(stored, tables={AddressGroupIdentity: StubTable()})
    names = mint(_objects(_new_group("servers"))).names(base)
    assert names.lookup(AddressGroupIdentity, "Servers") is stored
    assert names.lookup(AddressGroupIdentity, "servers") is not stored


def _values(value: Json) -> Iterator[Json]:
    yield value
    if is_dict(value):
        for inner in value.values():
            yield from _values(inner)
    elif is_list(value):
        for inner in value:
            yield from _values(inner)


def _sent(step: SaveStep) -> Json:
    match step:
        case ModuleStep():
            return [step.id, step.version, step.data, step.refs]
        case ObjectStep():
            return [step.id, step.row]
        case CallStep() | CreateStep():
            return step.params


def _unbound(value: Json) -> bool:
    held = value.get("_placeholder") if is_dict(value) else None
    return is_list(held) and len(held) > 1 and isinstance(held[1], str)


def test_no_minted_value_is_left_in_any_step() -> None:
    for found in (_created_dns(), _created_group()):
        steps = _flat(found)
        assert steps
        for step in steps:
            for value in _values(_sent(step)):
                assert not (isinstance(value, str) and is_minted(value))
                assert not _unbound(value)
            if isinstance(step, ModuleStep):
                for row in _values(step.refs):
                    if is_dict(row) and "enterpriseObjectId" in row:
                        assert not is_minted(row["enterpriseObjectId"])


def test_minted_values_are_a_form_no_vco_issues() -> None:
    minted = mint(_objects(_new_dns("Corp DNS")))
    ((logical, unit),) = minted.logical.items()
    ((object_id, same),) = minted.object_ids.items()
    assert logical.startswith(MINTED_PREFIX)
    assert unit == same == "services.dns[Corp DNS]"
    assert object_id < 0
    assert is_minted(logical)
    assert is_minted(object_id)
    assert not is_minted(EDGE_DNS)
    assert not is_minted(42)


def test_a_segment_created_and_named_in_one_save_is_refused() -> None:
    voice: Json = {
        "type": "REGULAR",
        "delegateToEnterprise": True,
        "delegateToEnterpriseProxy": False,
    }
    created: Json = {"segments": {"Voice": voice}}
    objects = _objects(created)
    entry: Json = {"segment": {"name": "Voice"}, "_op": "add"}
    documents: dict[str, Json] = {"deviceSettings": {"segments": {"Voice": entry}}}
    part = ConfigurationPart("profile", P, _profile_units(), documents)
    found = plan_save([part], objects, FACTS, CTX)
    assert found.rounds == ()
    (refused,) = refusals(found.findings)
    assert refused.rule == "segment_created_in_this_save"
    assert refused.data == {"segment": "Voice"}
    assert refused.unit == Path((FieldStep(f"configurations[{P}].deviceSettings"),))
    assert refused.path == Path((FieldStep("segments"), ItemStep("Voice")))


def test_a_minted_value_named_before_its_unit_is_made_raises() -> None:
    minted = mint(_objects(_new_dns("Corp DNS")))
    ((logical, _),) = minted.logical.items()
    with pytest.raises(ValueError, match="before the step that makes it"):
        _ = minted.bound({"service": logical}, {})
    assert minted.bound({"service": logical}, {"services.dns[Corp DNS]": 3}) == {
        "service": placeholder("answer", 3, "logicalId")
    }


def test_a_new_edges_minted_id_under_edge_id_is_bound_to_its_create() -> None:
    end: Json = {"name": "E", "configurationId": P}
    unit = CreateUnit("edge", "edges[E]", None, end)
    minted = mint(ObjectPlan({}, ()), CreatePlan({"edges[E]": unit}, ()))
    ((object_id, made),) = minted.object_ids.items()
    assert made == "edges[E]"
    held: Json = {"backhaul": [{"edgeId": object_id}]}
    assert minted.bound(held, {"edges[E]": 4}) == {
        "backhaul": [{"edgeId": placeholder("answer", 4, "id")}]
    }
