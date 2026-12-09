import copy
from collections.abc import Callable
from dataclasses import replace
from typing import Any, Final

import httpx2
import pytest
from enterprise_helpers import (
    EDGE,
    EDGE_CONFIG,
    P1,
    P2,
    PRIMARY,
    SERVERS,
    add_edge_configuration,
    add_security_object,
    enterprise_client,
    insert_dns,
    provider_document,
)
from hub_helpers import HUB_A, HUB_B, Hub, ds_with_vpn
from pyvelo.client.enterprise_reads import plan_enterprise_save
from pyvelo.client.enums.enterprise import ObjectGroupType
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.plan_send import (
    ModuleTarget,
    PlanChanged,
    SavePlan,
    _in_use,  # pyright: ignore[reportPrivateUsage]
    send_save,
)
from pyvelo.client.schemas.enterprise import (
    EnterpriseServiceFields,
    InsertObjectGroup,
    UpdateEnterpriseService,
)
from pyvelo.engine.check import ReferenceLoss, check
from pyvelo.engine.configuration import Unit
from pyvelo.engine.contracts import ModuleStep
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json, is_dict
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.save import ConfigurationPart
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.testing import MockVcoClient
from segment_helpers import GLOBAL, GUEST

WRITES: Final = frozenset(
    {
        "enterprise/insertEnterpriseService",
        "enterprise/updateEnterpriseService",
        "enterprise/deleteEnterpriseService",
        "enterprise/insertObjectGroup",
        "enterprise/updateObjectGroup",
        "enterprise/deleteObjectGroup",
        "enterprise/insertEnterpriseNetworkSegment",
        "enterprise/updateEnterpriseNetworkSegment",
        "enterprise/deleteEnterpriseNetworkSegment",
        "configuration/cloneEnterpriseTemplate",
        "configuration/deleteConfiguration",
        "configuration/updateConfigurationModule",
        "configuration/insertConfigurationModule",
        "edge/edgeProvision",
        "edge/deleteEdge",
    }
)


def _writes(client: MockVcoClient) -> list[tuple[str, dict[str, Any]]]:
    return [
        (method, params)
        for method, params in client.store.requests
        if method in WRITES or "EdgeFor" in method or "ClusterFor" in method
    ]


def _dns_rows(client: MockVcoClient) -> dict[str, dict[str, Any]]:
    return {
        o["name"]: o
        for o in client.store.objects.values()
        if o["object"] == "NETWORK_SERVICE" and o["type"] == "dns"
    }


async def _plan(
    client: MockVcoClient,
    *,
    objects: Json | None = None,
    creates: Json | None = None,
    configurations: dict[ModuleTarget, dict[str, Json]] | None = None,
) -> SavePlan:
    planned = await plan_enterprise_save(
        client,
        None,
        objects=objects,
        creates=creates,
        configurations=configurations or {},
    )
    assert refusals(planned.plan.findings) == ()
    return planned


async def _use(client: MockVcoClient, config: int, name: str) -> None:
    planned = await _plan(
        client,
        configurations={ModuleTarget(profile_id=config): provider_document(name)},
    )
    assert (await send_save(client, planned)).ok


async def test_a_dns_service_created_and_used_by_a_profile_saves_in_order_and_then_plans_nothing() -> (  # noqa: E501 (a test's name)
    None
):
    client = enterprise_client((P1, "P1"))
    objects: Json = {"services": {"dns": {"Branch DNS": dict(SERVERS)}}}
    configurations = {ModuleTarget(profile_id=P1): provider_document("Branch DNS")}
    planned = await _plan(client, objects=objects, configurations=configurations)
    client.store.requests.clear()
    result = await send_save(client, planned)
    assert result.ok
    (insert, write) = _writes(client)
    assert insert[0] == "enterprise/insertEnterpriseService"
    assert (insert[1]["name"], insert[1]["data"]) == ("Branch DNS", SERVERS)
    assert write[0] == "configuration/updateConfigurationModule"
    made = _dns_rows(client)["Branch DNS"]
    (row,) = write[1]["_update"]["refs"][PRIMARY]
    assert row["enterpriseObjectId"] == made["id"]
    segment = write[1]["_update"]["data"]["segments"][0]
    assert segment["dns"]["primaryProvider"] == {"ref": PRIMARY}
    stored = client.store.rows[P1 + 10]["refs"][PRIMARY]
    assert stored["logicalId"] == made["logicalId"]
    again = await _plan(client, objects=objects, configurations=configurations)
    assert again.plan.rounds == ()


def _guest_with_hub(hub: Hub) -> dict[str, Json]:
    hubs: Json = {hub.logical_id: {"_op": "add", "name": hub.name, "type": "edgeHub"}}
    vpn: Json = {"enabled": True, "hub_edges": {"enabled": True, "vpn_hubs": hubs}}
    return {"deviceSettings": {"segments": {GUEST[1]: {"_op": "add", "vpn": vpn}}}}


def _guest_holds(hub: Hub) -> dict[str, Json]:
    hubs: Json = {hub.logical_id: {"name": hub.name, "type": "edgeHub"}}
    vpn: Json = {"enabled": True, "hub_edges": {"enabled": True, "vpn_hubs": hubs}}
    return {"deviceSettings": {"segments": {GUEST[1]: {"vpn": vpn}}}}


async def test_two_profiles_each_using_the_others_edge_as_hub_save_in_one_run_and_then_plan_nothing() -> (  # noqa: E501 (a test's name)
    None
):
    client = enterprise_client((P1, "P1"), (P2, "P2"))
    for hub, profile, edge_config in ((HUB_A, P1, 70), (HUB_B, P2, 80)):
        client.store.add_edge(hub.id, logical_id=hub.logical_id, name=hub.name)
        client.store.add_configuration(
            {"id": edge_config, "name": "Edge Specific Profile", "modules": []}
        )
        client.store.add_stack(edge_config, profile, edge_id=hub.id)
    planned = await _plan(
        client,
        configurations={
            ModuleTarget(profile_id=P1): _guest_with_hub(HUB_B),
            ModuleTarget(profile_id=P2): _guest_with_hub(HUB_A),
        },
    )
    client.store.requests.clear()
    result = await send_save(client, planned)
    assert result.ok
    methods = [m for m, _ in _writes(client)]
    assert methods.count("edge/enableEdgeForEdgeHub") == 2
    assert methods[-2:] == ["configuration/updateConfigurationModule"] * 2
    for config, hub in ((P1, HUB_B), (P2, HUB_A)):
        data = client.store.rows[config + 10]["data"]
        (guest,) = [
            s for s in data["segments"] if s["segment"]["segmentId"] == GUEST[0]
        ]
        assert [h["logicalId"] for h in guest["vpn"]["edgeToEdgeHub"]["vpnHubs"]] == [
            hub.logical_id
        ]
    again = await _plan(
        client,
        configurations={
            ModuleTarget(profile_id=P1): _guest_holds(HUB_B),
            ModuleTarget(profile_id=P2): _guest_holds(HUB_A),
        },
    )
    assert again.plan.rounds == ()


async def test_two_dns_services_swap_names_through_a_temporary_name() -> None:
    client = enterprise_client()
    a = await insert_dns(client, "A")
    b = await insert_dns(client, "B")
    logical = {o["id"]: o["logicalId"] for o in client.store.objects.values()}
    objects: Json = {
        "services": {
            "dns": {"A": {"logicalId": logical[b]}, "B": {"logicalId": logical[a]}}
        }
    }
    planned = await _plan(client, objects=objects)
    client.store.requests.clear()
    result = await send_save(client, planned)
    assert result.ok
    sent = [(p["id"], p["_update"]["name"]) for _, p in _writes(client)]
    assert sent == [(a, f"A ~{logical[a][:8]}"), (b, "A"), (a, "B")]
    rows = _dns_rows(client)
    assert (rows["A"]["id"], rows["B"]["id"]) == (b, a)
    assert all(s.checked is not None and not s.checked.lost for s in result.sent)
    again = await _plan(client, objects=objects)
    assert again.plan.rounds == ()


async def test_a_renamed_service_in_use_sends_one_update_and_then_plans_nothing() -> (
    None
):
    client = enterprise_client((P1, "P1"))
    _ = await insert_dns(client, "Corp")
    await _use(client, P1, "Corp")
    renamed: Json = {"services": {"dns": {"Corp 2": {"_was": ["Corp"]}}}}
    planned = await _plan(client, objects=renamed)
    client.store.requests.clear()
    result = await send_save(client, planned)
    assert result.ok
    ((method, params),) = _writes(client)
    assert (method, params["_update"]["name"]) == (
        "enterprise/updateEnterpriseService",
        "Corp 2",
    )
    again = await _plan(
        client,
        objects={"services": {"dns": {"Corp 2": dict(SERVERS)}}},
        configurations={ModuleTarget(profile_id=P1): provider_document("Corp 2")},
    )
    assert again.plan.rounds == ()


async def test_a_delete_of_a_service_a_profile_not_in_the_save_uses_is_refused_before_anything_is_sent() -> (  # noqa: E501 (a test's name)
    None
):
    client = enterprise_client((P1, "P1"))
    object_id = await insert_dns(client, "Corp")
    await _use(client, P1, "Corp")
    planned = await _plan(
        client, objects={"services": {"dns": {"Corp": {"_op": "delete"}}}}
    )
    client.store.requests.clear()
    result = await send_save(client, planned)
    assert not result.ok
    assert _writes(client) == []
    (refused,) = refusals(result.findings)
    assert refused.rule == "object_in_use"
    users: Any = refused.data["users"]
    assert [(u["id"], u["moduleId"]) for u in users] == [(P1, P1 + 10)]
    assert object_id in {o["id"] for o in client.store.objects.values()}


async def test_a_security_object_in_an_objects_document_is_refused_and_nothing_is_sent() -> (  # noqa: E501 (a test's name)
    None
):
    client = enterprise_client()
    _ = add_security_object(client, "securityServiceGroup", "Group", {})
    objects: Any = {
        "security_objects": {"service_group": {"Group": {"description": "changed"}}}
    }
    planned = await plan_enterprise_save(client, None, objects=objects)
    (refused,) = refusals(planned.plan.findings)
    assert (refused.rule, dict(refused.data)) == (
        "kind_read_only",
        {"kind": "security_objects.service_group"},
    )
    client.store.requests.clear()
    result = await send_save(client, planned)
    assert not result.ok
    assert _writes(client) == []


async def test_an_objects_document_naming_no_security_kind_reads_no_security_objects() -> (  # noqa: E501 (a test's name)
    None
):
    client = enterprise_client()
    _ = add_security_object(client, "securityServiceGroup", "Group", {})
    _ = await insert_dns(client, "Corp")
    client.store.requests.clear()
    planned = await _plan(
        client, objects={"services": {"dns": {"Corp": dict(SERVERS)}}}
    )
    assert refusals(planned.plan.findings) == ()
    types = [
        str(params.get("type"))
        for method, params in client.store.requests
        if method == "enterprise/getObjectGroups"
    ]
    assert sorted(types) == ["address_group", "port_group"]


async def test_a_refused_object_delete_stops_later_deletes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = enterprise_client((P1, "P1"))
    corp = await insert_dns(client, "Corp")
    branch = await insert_dns(client, "Branch")
    planned = await _plan(
        client,
        objects={
            "services": {
                "dns": {"Corp": {"_op": "delete"}, "Branch": {"_op": "delete"}}
            }
        },
    )
    delete = "enterprise/deleteEnterpriseService"
    handle = client.store.handle

    def refuse_first(method: str, params: dict[str, Any]) -> object:
        if method == delete and params["id"] == branch:
            return {"rows": 0, "error": "delete refused"}
        return handle(method, params)

    monkeypatch.setattr(client.store, "handle", refuse_first)
    client.store.requests.clear()
    result = await send_save(client, planned)

    assert not result.ok
    assert result.failed is not None
    assert isinstance(result.failed[1], VcoOperationError)
    assert result.failed[1].error == "delete refused"
    assert len(result.not_sent) == 1
    assert _writes(client) == [(delete, {"id": branch})]
    assert corp in client.store.objects
    assert branch in client.store.objects


@pytest.mark.parametrize("reply", ["zero", "missing", "timeout"])
@pytest.mark.parametrize(
    "identity", ["missing-subtype", "changed-subtype", "missing-id"]
)
async def test_an_ambiguous_service_delete_checks_the_raw_category_by_id(
    monkeypatch: pytest.MonkeyPatch, reply: str, identity: str
) -> None:
    client = enterprise_client()
    candidate = 2000
    client.store.add_object(
        candidate,
        logical_id="00000000-0000-0000-0000-000000000001",
        name="Corp",
        type_="authentication",
        object_="NETWORK_SERVICE",
        data={"type": "Radius"},
    )
    planned = await _plan(
        client, objects={"services": {"radius": {"Corp": {"_op": "delete"}}}}
    )
    handle = client.store.handle
    deleted = False

    def ambiguous(method: str, params: dict[str, Any]) -> object:
        nonlocal deleted
        if method == "enterprise/deleteEnterpriseService":
            deleted = True
            if reply == "timeout":
                raise httpx2.ReadTimeout("the delete answer was lost")
            return {"rows": 0} if reply == "zero" else {}
        if deleted and method == "enterprise/getEnterpriseServices":
            row = dict(client.store.objects[candidate])
            if identity == "missing-id":
                del row["id"]
            elif identity == "missing-subtype":
                row["data"] = {}
            else:
                row["data"] = {"type": "Other"}
            return [row]
        return handle(method, params)

    monkeypatch.setattr(client.store, "handle", ambiguous)
    result = await send_save(client, planned)

    assert not result.ok
    assert result.failed is not None
    assert result.sent == ()
    assert candidate in client.store.objects


async def test_a_delete_with_the_profile_dropping_it_writes_the_profile_first() -> None:
    client = enterprise_client((P1, "P1"))
    corp = await insert_dns(client, "Corp")
    branch = await insert_dns(client, "Branch")
    await _use(client, P1, "Corp")
    planned = await _plan(
        client,
        objects={"services": {"dns": {"Corp": {"_op": "delete"}}}},
        configurations={ModuleTarget(profile_id=P1): provider_document("Branch")},
    )
    client.store.requests.clear()
    result = await send_save(client, planned)
    assert result.ok
    (write, delete) = _writes(client)
    assert write[0] == "configuration/updateConfigurationModule"
    (row,) = write[1]["_update"]["refs"][PRIMARY]
    assert row["enterpriseObjectId"] == branch
    assert delete == ("enterprise/deleteEnterpriseService", {"id": corp})
    assert "Corp" not in _dns_rows(client)


@pytest.mark.parametrize(
    ("replacement", "segment_form"),
    [("Branch", "object"), (None, "object"), (None, "logical"), (None, "unknown")],
)
async def test_a_lost_dns_reference_holds_back_the_service_delete(
    replacement: str | None,
    segment_form: str,
) -> None:
    client = enterprise_client((P1, "P1"))
    _ = await insert_dns(client, "Corp")
    _ = await insert_dns(client, "Branch")
    await _use(client, P1, "Corp")
    planned = await _plan(
        client,
        objects={"services": {"dns": {"Corp": {"_op": "delete"}}}},
        configurations={ModuleTarget(profile_id=P1): provider_document(replacement)},
    )
    raw = client.store.rows[P1 + 10]["data"]
    step = planned.plan.rounds[0][0]
    assert isinstance(step, ModuleStep)
    assert raw == step.data
    assert check(
        schema_of(MODULE_ROOTS["deviceSettings"]),
        (),
        step.data,
        raw,
        Scope("profile", "deviceSettings"),
    ).ok

    def keep_dns(row: dict[str, Any], old: dict[str, Any] | None) -> None:
        assert old is not None
        retained = old["refs"][PRIMARY]
        if segment_form != "object":
            del retained["segmentObjectId"]
        if segment_form == "unknown":
            retained["segmentLogicalId"] = "00000000-0000-0000-0000-000000000040"
        row["refs"][PRIMARY] = retained

    client.store.on_store.append(keep_dns)
    client.store.requests.clear()
    result = await send_save(client, planned)
    assert not result.ok
    assert result.failed is None
    assert [method for method, _ in _writes(client)] == [
        "configuration/updateConfigurationModule"
    ]
    assert "Corp" in _dns_rows(client)
    assert len(result.not_sent) == 1
    after_write = False
    reads = []
    for method, params in client.store.requests:
        if method == "configuration/updateConfigurationModule":
            after_write = True
        elif after_write and method == "configuration/getConfiguration":
            reads.append(params["id"])
    assert reads == ([P1] if segment_form == "unknown" else [])
    assert result.lost == {}
    assert PRIMARY in repr(
        result.reference_losses[f"configurations[{P1}].deviceSettings"]
    )
    assert result.redo == {}


@pytest.mark.parametrize(
    ("write_refs", "read_refs"),
    [
        ("omitted", "malformed"),
        ("omitted", "omitted"),
        ("omitted", "empty"),
        ("malformed", "empty"),
    ],
)
async def test_a_dns_removal_requires_authoritative_refs(
    monkeypatch: pytest.MonkeyPatch, write_refs: str, read_refs: str
) -> None:
    client = enterprise_client((P1, "P1"))
    corp = await insert_dns(client, "Corp DNS")
    await _use(client, P1, "Corp DNS")
    planned = await _plan(
        client,
        objects={"services": {"dns": {"Corp DNS": {"_op": "delete"}}}},
        configurations={ModuleTarget(profile_id=P1): provider_document(None)},
    )
    retained = client.store.rows[P1 + 10]["refs"][PRIMARY]
    malformed = [retained]
    wrote = False
    reads = []
    handle = client.store.handle

    def answer(method: str, params: dict[str, Any]) -> object:
        nonlocal wrote
        result = handle(method, params)
        if method == "configuration/updateConfigurationModule":
            assert isinstance(result, dict)
            wrote = True
            if read_refs == "malformed":
                client.store.rows[P1 + 10]["refs"][PRIMARY] = retained
            if write_refs == "omitted":
                del result["refs"]
            else:
                result["refs"] = malformed
        elif wrote and method == "configuration/getConfiguration":
            assert isinstance(result, dict)
            reads.append(params["id"])
            module = next(row for row in result["modules"] if row["id"] == P1 + 10)
            if read_refs == "omitted":
                del module["refs"]
            elif read_refs == "malformed":
                module["refs"] = malformed
            else:
                module["refs"] = {}
        return result

    monkeypatch.setattr(client.store, "handle", answer)
    client.store.requests.clear()

    result = await send_save(client, planned)

    assert result.failed is None
    assert reads == [P1]
    if read_refs == "malformed":
        assert result.reference_losses == {
            f"configurations[{P1}].deviceSettings": (
                ReferenceLoss(Path((FieldStep("refs"), FieldStep(PRIMARY))), "remove"),
            )
        }
        assert not result.ok
        assert len(result.not_sent) == 1
        assert [method for method, _ in _writes(client)] == [
            "configuration/updateConfigurationModule"
        ]
        assert corp in client.store.objects
    else:
        assert result.ok
        assert "Corp DNS" not in _dns_rows(client)


async def test_removing_one_of_two_scoped_references_keeps_the_other() -> None:
    client = enterprise_client((P1, "P1"))
    _ = await insert_dns(client, "Corp")
    both: Json = {
        "segments": {
            GLOBAL[1]: {"dns": {"primary_provider": {"service": "Corp"}}},
            GUEST[1]: {
                "_op": "add",
                "dns": {
                    "primary_provider": {"service": "Corp"},
                    "backup_provider": {},
                    "private_providers": {},
                },
            },
        }
    }
    target = ModuleTarget(profile_id=P1)
    planned = await _plan(client, configurations={target: {"deviceSettings": both}})
    assert (await send_save(client, planned)).ok
    references = client.store.rows[P1 + 10]["refs"][PRIMARY]
    guest = next(row for row in references if row["segmentLogicalId"] == GUEST[2])
    del guest["segmentObjectId"]
    planned = await _plan(client, configurations={target: provider_document(None)})

    client.store.requests.clear()

    def keep_guest_logical_id(row: dict[str, Any], _old: object) -> None:
        row["refs"][PRIMARY] = guest

    client.store.on_store.append(keep_guest_logical_id)
    result = await send_save(client, planned)

    assert result.ok
    assert result.reference_losses == {}
    ((_, params),) = _writes(client)
    (sent,) = params["_update"]["refs"][PRIMARY]
    assert sent["segmentLogicalId"] == GUEST[2]
    assert client.store.rows[P1 + 10]["refs"][PRIMARY] == guest


async def test_reference_loss_holds_a_module_in_the_next_round() -> None:
    client = enterprise_client((P1, "P1"), (P2, "P2"))
    _ = await insert_dns(client, "Corp")
    _ = await insert_dns(client, "Branch")
    await _use(client, P1, "Corp")
    planned = await _plan(
        client,
        configurations={
            ModuleTarget(profile_id=P1): provider_document("Branch"),
            ModuleTarget(profile_id=P2): provider_document("Corp"),
        },
    )
    ((first, second),) = planned.plan.rounds
    planned = replace(planned, plan=replace(planned.plan, rounds=((first,), (second,))))

    def keep_dns(row: dict[str, Any], old: dict[str, Any] | None) -> None:
        assert old is not None
        if row["configurationId"] == P1:
            row["refs"][PRIMARY] = old["refs"][PRIMARY]

    client.store.on_store.append(keep_dns)
    client.store.requests.clear()
    result = await send_save(client, planned)

    assert not result.ok
    assert result.not_sent == (second,)
    assert [params["id"] for _, params in _writes(client)] == [P1 + 10]


async def test_a_sent_append_only_reference_addition_is_confirmed() -> None:
    client = enterprise_client((P1, "P1"))
    branch = await insert_dns(client, "Branch")
    planned = await _plan(
        client,
        configurations={ModuleTarget(profile_id=P1): provider_document("Branch")},
    )
    ((step,),) = planned.plan.rounds
    assert isinstance(step, ModuleStep)
    assert step.refs is not None
    append_only = "objectGroup:addressGroup"
    row: Json = {
        "configurationId": P1,
        "moduleId": P1 + 10,
        "enterpriseObjectId": branch,
        "ref": append_only,
    }
    added = replace(step, refs={**step.refs, append_only: row})
    planned = replace(planned, plan=replace(planned.plan, rounds=((added,),)))

    def drop_append_only(stored: dict[str, Any], _old: object) -> None:
        del stored["refs"][append_only]

    client.store.on_store.append(drop_append_only)
    result = await send_save(client, planned)

    assert not result.ok
    assert result.failed is None
    assert append_only in repr(result.reference_losses["deviceSettings"])


async def test_removing_a_dns_reference_confirms_the_absent_row() -> None:
    client = enterprise_client((P1, "P1"))
    _ = await insert_dns(client, "Corp")
    await _use(client, P1, "Corp")
    planned = await _plan(
        client,
        configurations={ModuleTarget(profile_id=P1): provider_document(None)},
    )
    result = await send_save(client, planned)

    assert result.ok
    assert PRIMARY not in client.store.rows[P1 + 10]["refs"]


async def test_a_dns_update_of_its_servers_reads_back_with_derived_keys_and_plans_nothing() -> (  # noqa: E501 (a test's name)
    None
):
    client = enterprise_client()
    _ = await insert_dns(client, "Corp")
    assert _dns_rows(client)["Corp"]["data"]["primary"] == "10.0.0.1"
    servers: Json = {"isPrivate": False, "ipv4Servers": ["10.0.0.9", "10.0.0.8"]}
    objects: Json = {"services": {"dns": {"Corp": servers}}}
    planned = await _plan(client, objects=objects)
    client.store.requests.clear()
    result = await send_save(client, planned)
    assert result.ok
    ((_, params),) = _writes(client)
    sent = params["_update"]["data"]
    assert "primary" not in sent
    assert "secondary" not in sent
    data = _dns_rows(client)["Corp"]["data"]
    assert (data["primary"], data["secondary"]) == ("10.0.0.9", "10.0.0.8")
    (done,) = result.sent
    assert done.checked is not None
    assert (done.checked.lost, done.checked.server) == ((), ())
    again = await _plan(client, objects=objects)
    assert again.plan.rounds == ()


async def test_an_insert_whose_answer_was_lost_is_found_by_name_and_not_inserted_again() -> (  # noqa: E501 (a test's name)
    None
):
    client = enterprise_client()
    objects: Json = {"services": {"dns": {"Corp": dict(SERVERS)}}}
    planned = await _plan(client, objects=objects)
    client.store.lose_answers = {1}
    _ = await send_save(client, planned)
    again = await _plan(client, objects=objects)
    _ = await send_save(client, again)
    inserts = [
        m for m, _ in client.store.requests if m == "enterprise/insertEnterpriseService"
    ]
    assert inserts == ["enterprise/insertEnterpriseService"]
    assert again.plan.rounds == ()
    assert list(_dns_rows(client)) == ["Corp"]


async def test_a_name_taken_in_other_case_after_the_plan_refuses_the_save() -> None:
    client = enterprise_client()
    objects: Json = {"services": {"dns": {"Corp": dict(SERVERS)}}}
    planned = await _plan(client, objects=objects)
    _ = await insert_dns(client, "CORP")
    client.store.requests.clear()
    with pytest.raises(PlanChanged):
        _ = await send_save(client, planned)
    assert _writes(client) == []


async def test_a_lost_insert_answer_is_not_taken_from_a_row_named_in_other_case() -> (
    None
):
    client = enterprise_client()
    objects: Json = {"services": {"dns": {"Corp": dict(SERVERS)}}}
    planned = await _plan(client, objects=objects)

    async def lost(_: object) -> object:
        _ = client.store.handle(
            "enterprise/insertEnterpriseService",
            {"type": "dns", "name": "CORP", "data": dict(SERVERS)},
        )
        raise httpx2.ReadTimeout("the answer was lost")

    client.insert_enterprise_service = lost  # pyright: ignore[reportAttributeAccessIssue] (an insert whose answer is lost)
    result = await send_save(client, planned)
    assert not result.ok
    assert result.failed is not None
    assert "other case" in str(result.failed[1])
    assert list(_dns_rows(client)) == ["CORP"]


async def test_an_object_changed_by_another_writer_after_the_plan_refuses_the_save_with_the_fresh_plan() -> (  # noqa: E501 (a test's name)
    None
):
    client = enterprise_client()
    object_id = await insert_dns(client, "Corp")
    objects: Json = {"services": {"dns": {"Corp": {"ipv4Servers": ["10.0.0.9"]}}}}
    planned = await _plan(client, objects=objects)
    _ = await client.update_enterprise_service(
        UpdateEnterpriseService(
            id_=object_id,
            update=EnterpriseServiceFields(
                data={"isPrivate": True, "ipv4Servers": ["10.0.0.1"]}
            ),
        )
    )
    client.store.requests.clear()

    async def replan() -> SavePlan:
        return await _plan(client, objects=objects)

    with pytest.raises(PlanChanged) as raised:
        _ = await send_save(client, planned, replan=replan)
    assert _writes(client) == []
    assert isinstance(raised.value.fresh, SavePlan)
    assert [f.rule for f in raised.value.findings] == ["plan_changed"]
    with pytest.raises(PlanChanged) as unplanned:
        _ = await send_save(client, planned)
    assert unplanned.value.fresh is None
    assert _writes(client) == []


async def test_a_profile_and_an_edge_are_created_and_deleted() -> None:
    client = enterprise_client((P1, "P1"))
    client.store.object_store.template = P1
    client.store.object_store.licenses = [
        {"id": 9, "licenseId": 90, "sku": "SKU-1", "name": "Standard"}
    ]
    creates: Json = {
        "profiles": {"Branch": {"description": "new branch"}},
        "edges": {
            "Store-9": {"profile": "Branch", "model": "edge6X0", "license": "SKU-1"}
        },
    }
    planned = await _plan(client, creates=creates)
    client.store.requests.clear()
    result = await send_save(client, planned)
    assert result.ok
    (clone, provision) = _writes(client)
    assert clone == (
        "configuration/cloneEnterpriseTemplate",
        {"name": "Branch", "description": "new branch"},
    )
    (profile,) = [
        c for c in client.store.configurations.values() if c["name"] == "Branch"
    ]
    assert provision[0] == "edge/edgeProvision"
    assert provision[1]["configurationId"] == profile["id"]
    assert (provision[1]["name"], provision[1]["edgeLicenseId"]) == ("Store-9", 9)
    (edge,) = [e for e in client.store.edges.values() if e["name"] == "Store-9"]
    again = await _plan(client, creates=creates)
    assert again.plan.rounds == ()
    gone: Json = {
        "profiles": {"Branch": {"_op": "delete"}},
        "edges": {"Store-9": {"_op": "delete"}},
    }
    deleting = await _plan(client, creates=gone)
    client.store.requests.clear()
    assert (await send_save(client, deleting)).ok
    assert _writes(client) == [
        ("edge/deleteEdge", {"id": edge["id"]}),
        ("configuration/deleteConfiguration", {"id": profile["id"]}),
    ]
    assert edge["id"] not in client.store.edges
    assert profile["id"] not in client.store.configurations


@pytest.mark.parametrize(("collection", "name"), [("profiles", "P1"), ("edges", "Hub")])
@pytest.mark.parametrize("missing", [False, True], ids=["renamed", "missing"])
async def test_a_delete_with_a_changed_candidate_is_refused(
    collection: str,
    name: str,
    *,
    missing: bool,
) -> None:
    client = enterprise_client((P1, "P1"))
    if collection == "edges":
        add_edge_configuration(client, EDGE, EDGE_CONFIG, P1)
        records, candidate = client.store.edges, EDGE
    else:
        records, candidate = client.store.configurations, P1
    planned = await _plan(client, creates={collection: {name: {"_op": "delete"}}})
    if missing:
        del records[candidate]
    else:
        records[candidate]["name"] = "Renamed"

    client.store.requests.clear()
    with pytest.raises(PlanChanged) as raised:
        _ = await send_save(client, planned)

    assert raised.value.fresh is None
    assert [finding.rule for finding in raised.value.findings] == ["plan_changed"]
    assert _writes(client) == []


@pytest.mark.parametrize("field", ["name", "description"])
async def test_a_replan_with_the_same_profile_id_and_changed_fields_needs_review(
    field: str,
) -> None:
    client = enterprise_client((P1, "P1"))
    planned = await _plan(client, creates={"profiles": {"P1": {"_op": "delete"}}})
    client.store.configurations[P1][field] = "Changed"

    async def replan() -> SavePlan:
        name = "Changed" if field == "name" else "P1"
        return await _plan(client, creates={"profiles": {name: {"_op": "delete"}}})

    client.store.requests.clear()
    with pytest.raises(PlanChanged) as raised:
        _ = await send_save(client, planned, replan=replan)

    assert isinstance(raised.value.fresh, SavePlan)
    assert [finding.rule for finding in raised.value.findings] == (
        ["plan_changed", "plan_changed"] if field == "name" else ["plan_changed"]
    )
    assert _writes(client) == []
    assert client.store.configurations[P1][field] == "Changed"


async def test_a_replan_returning_the_stale_deletion_is_refused() -> None:
    client = enterprise_client((P1, "P1"))
    planned = await _plan(client, creates={"profiles": {"P1": {"_op": "delete"}}})
    client.store.configurations[P1]["name"] = "Renamed"

    async def replan() -> SavePlan:
        return planned

    client.store.requests.clear()
    with pytest.raises(PlanChanged):
        _ = await send_save(client, planned, replan=replan)

    assert _writes(client) == []


def _with_syslog(document: dict[str, Json], code: str) -> dict[str, Json]:
    held: Any = copy.deepcopy(document)
    held["deviceSettings"]["segments"][GLOBAL[1]]["syslog"] = {"facility_code": code}
    return held


def _backup_document(name: str) -> dict[str, Json]:
    provider: Json = {"dns": {"backup_provider": {"service": name}}}
    return {"deviceSettings": {"segments": {GLOBAL[1]: provider}}}


async def test_lost_edits_of_two_configurations_are_kept_and_redone_per_configuration() -> (  # noqa: E501 (a test's name)
    None
):
    client = enterprise_client((P1, "P1"), (P2, "P2"))
    _ = await insert_dns(client, "A")
    _ = await insert_dns(client, "B")

    def keep_stored_dns(row: dict[str, Any], old: dict[str, Any] | None) -> None:
        if old is not None and row.get("name") == "deviceSettings":
            for segment, before in zip(
                row["data"]["segments"], old["data"]["segments"], strict=True
            ):
                segment["dns"] = copy.deepcopy(before["dns"])
            row["refs"] = copy.deepcopy(old.get("refs"))

    client.store.on_store.append(keep_stored_dns)
    planned = await _plan(
        client,
        configurations={
            ModuleTarget(profile_id=P1): _with_syslog(provider_document("A"), "local1"),
            ModuleTarget(profile_id=P2): _with_syslog(_backup_document("B"), "local2"),
        },
    )
    result = await send_save(client, planned)
    first, second = (f"configurations[{c}].deviceSettings" for c in (P1, P2))
    assert set(result.lost) == {first, second}
    assert result.stale == ()
    redone = {key: value for key, value in result.redo.items() if is_dict(value)}
    assert set(redone) == {first, second}
    for key, provider in ((first, "primaryProvider"), (second, "backupProvider")):
        held: Any = redone[key]
        (segment,) = held["segments"].values()
        assert segment == {"dns": {provider: {"ref": f"deviceSettings:dns:{provider}"}}}


def _edge_using(client: MockVcoClient, name: str) -> None:
    add_edge_configuration(client, EDGE, EDGE_CONFIG, P1)
    service = next(o for o in client.store.objects.values() if o["name"] == name)
    module = client.store.rows[EDGE_CONFIG + 10]
    module["refs"][PRIMARY] = {
        "id": 9999,
        "configurationId": EDGE_CONFIG,
        "moduleId": EDGE_CONFIG + 10,
        "enterpriseObjectId": service["id"],
        "logicalId": service["logicalId"],
        "segmentObjectId": GLOBAL[3],
        "segmentLogicalId": GLOBAL[2],
        "ref": PRIMARY,
    }


async def test_a_delete_of_an_edge_and_the_service_only_its_own_configuration_uses_is_not_refused() -> (  # noqa: E501 (a test's name)
    None
):
    client = enterprise_client((P1, "P1"))
    corp = await insert_dns(client, "Corp")
    _edge_using(client, "Corp")
    planned = await _plan(
        client,
        objects={"services": {"dns": {"Corp": {"_op": "delete"}}}},
        creates={"edges": {"Hub": {"_op": "delete"}}},
    )
    client.store.requests.clear()
    result = await send_save(client, planned)
    assert result.ok
    assert _writes(client) == [
        ("edge/deleteEdge", {"id": EDGE}),
        ("enterprise/deleteEnterpriseService", {"id": corp}),
    ]


async def test_a_delete_of_a_service_an_edge_outside_the_save_uses_is_refused_naming_the_edge() -> (  # noqa: E501 (a test's name)
    None
):
    client = enterprise_client((P1, "P1"))
    _ = await insert_dns(client, "Corp")
    _edge_using(client, "Corp")
    planned = await _plan(
        client, objects={"services": {"dns": {"Corp": {"_op": "delete"}}}}
    )
    client.store.requests.clear()
    result = await send_save(client, planned)
    assert _writes(client) == []
    (refused,) = refusals(result.findings)
    assert refused.rule == "object_in_use"
    users: Any = refused.data["users"]
    assert {(u.get("edgeSpecificId"), u.get("name")) for u in users} >= {
        (EDGE_CONFIG, "Hub")
    }


async def test_a_cleared_group_description_is_sent_as_null() -> None:
    client = enterprise_client()
    entries = [{"ip": "10.0.0.0", "mask": "255.0.0.0", "rule_type": "netmask"}]
    _ = await client.insert_object_group(
        InsertObjectGroup(
            name="Servers",
            type_=ObjectGroupType.ADDRESS_GROUP,
            data=entries,
            description="old",
        )
    )
    objects: Json = {"object_groups": {"address": {"Servers": {"description": None}}}}
    planned = await _plan(client, objects=objects)
    client.store.requests.clear()
    result = await send_save(client, planned)
    assert result.ok
    ((method, params),) = _writes(client)
    assert method == "enterprise/updateObjectGroup"
    assert "description" in params
    assert params["description"] is None
    again = await _plan(client, objects=objects)
    assert again.plan.rounds == ()


async def test_a_segment_delete_with_only_an_edge_of_the_save_released_besides_its_profile_is_refused() -> (  # noqa: E501 (a test's name)
    None
):
    client = enterprise_client((P1, "P1"), (P2, "P2"))
    add_edge_configuration(client, EDGE, EDGE_CONFIG, P2)
    for config in (P1, P2, EDGE_CONFIG):
        client.store.rows[config + 10]["data"]["segments"].append(ds_with_vpn(GUEST))
    dropped: Json = {"_op": "delete"}
    planned = await _plan(
        client,
        objects={"segments": {GUEST[1]: {"_op": "delete"}}},
        configurations={
            ModuleTarget(profile_id=P2): {
                "deviceSettings": {"segments": {GUEST[1]: dropped}}
            }
        },
    )
    edge = copy.deepcopy(client.store.rows[EDGE_CONFIG + 10])
    unit = Unit("deviceSettings", EDGE_CONFIG + 10, 1, edge["data"], {})
    write = ModuleStep(
        "deviceSettings",
        EDGE_CONFIG + 10,
        1,
        {},
        None,
        insert=False,
        configuration_id=EDGE_CONFIG,
    )
    with_edge = replace(
        planned,
        plan=replace(planned.plan, rounds=((write,), *planned.plan.rounds)),
        parts=(
            *planned.parts,
            ConfigurationPart("edge", EDGE_CONFIG, {"deviceSettings": unit}, {}),
        ),
        targets=(*planned.targets, ModuleTarget(edge_id=EDGE)),
    )
    client.store.requests.clear()
    (refused,) = refusals(await _in_use(client, with_edge))
    assert refused.rule == "object_in_use"
    assert _writes(client) == []


async def test_an_empty_stack_answer_for_a_deleted_edge_leaves_its_service_use_and_refuses() -> (  # noqa: E501 (a test's name)
    None
):
    client = enterprise_client((P1, "P1"))
    _ = await insert_dns(client, "Corp")
    _edge_using(client, "Corp")
    planned = await _plan(
        client,
        objects={"services": {"dns": {"Corp": {"_op": "delete"}}}},
        creates={"edges": {"Hub": {"_op": "delete"}}},
    )

    async def no_stack(_: object) -> list[Any]:
        return []

    client.get_edge_configuration_stack = no_stack  # pyright: ignore[reportAttributeAccessIssue] (an empty answer)
    client.store.requests.clear()
    result = await send_save(client, planned)
    assert _writes(client) == []
    (refused,) = refusals(result.findings)
    assert refused.rule == "object_in_use"


async def test_segment_delegation_is_the_vcos_to_set_so_a_document_stating_it_is_refused() -> (  # noqa: E501 (a test's name)
    None
):
    client = enterprise_client((P1, "P1"))
    for flag in ("delegateToEnterprise", "delegateToEnterpriseProxy"):
        stated: Json = {"segments": {"New": {"type": "REGULAR", flag: False}}}
        planned = await plan_enterprise_save(client, None, objects=stated)
        (found,) = refusals(planned.plan.findings)
        assert found.rule == "server_owned"
    client.store.requests.clear()
    result = await send_save(
        client, await _plan(client, objects={"segments": {"New": {"type": "REGULAR"}}})
    )
    assert result.ok, (result.failed, result.lost)
    ((_, sent),) = _writes(client)
    assert sent["data"] == {
        "delegateToEnterprise": True,
        "delegateToEnterpriseProxy": True,
    }
    again = await _plan(client, objects={"segments": {"New": {"type": "REGULAR"}}})
    assert again.plan.rounds == ()


async def test_a_new_address_group_named_by_a_firewall_rule_is_sent_by_its_logical_id() -> (  # noqa: E501 (a test's name)
    None
):
    client = enterprise_client((P1, "P1"))
    rule: Json = {
        "match": {"proto": 6, "destination_address_group": "Lab hosts"},
        "action": {"allow_or_deny": "allow"},
    }
    added: Json = {"firewall": {"segments": {GLOBAL[1]: {"outbound": {"Web": rule}}}}}
    objects: Json = {"object_groups": {"address": {"Lab hosts": {"data": []}}}}
    configurations = {ModuleTarget(profile_id=P1): added}
    planned = await _plan(client, objects=objects, configurations=configurations)
    client.store.requests.clear()
    result = await send_save(client, planned)
    assert result.ok, (result.failed, result.lost)
    (made,) = [o for o in client.store.objects.values() if o["name"] == "Lab hosts"]
    (write,) = [p for m, p in _writes(client) if m.endswith("ConfigurationModule")]
    (sent,) = [
        r
        for r in write["_update"]["data"]["segments"][0]["outbound"]
        if r["name"] == "Web"
    ]
    assert sent["match"]["dAddressGroup"] == made["logicalId"]
    again = await _plan(client, objects=objects, configurations=configurations)
    assert again.plan.rounds == ()


type _Documents = Callable[..., dict[ModuleTarget, dict[str, Json]]]


def _edges_as_each_others_hubs(
    model: str, *, held: bool
) -> tuple[MockVcoClient, Json, _Documents]:
    client = enterprise_client((P1, "P1"), (P2, "P2"))
    client.store.vpn_check = True
    client.store.object_store.licenses = [
        {"id": 9, "licenseId": 90, "sku": "SKU-1", "name": "Standard"}
    ]
    section: Json = {"routedInterfaces": [], "lan": {"interfaces": []}}
    for config in (P1, P2):
        data = client.store.rows[config + 10]["data"]
        data["segments"].append(ds_with_vpn(GUEST, enabled=False))
        data["models"] = {model: copy.deepcopy(section)} if held else {}
    edge: dict[str, Json] = {"model": model, "license": "SKU-1"}
    creates: Json = {
        "edges": {"E1": {"profile": "P1", **edge}, "E2": {"profile": "P2", **edge}}
    }

    def hub(name: str, *, add: bool) -> dict[str, Json]:
        entry: Json = {"name": name, "type": "edgeHub"}
        listed: Json = {"_op": "add", **entry} if add else entry
        vpn: Json = {
            "enabled": True,
            "hub_edges": {"enabled": True, "vpn_hubs": {name: listed}},
        }
        return {"deviceSettings": {"segments": {GUEST[1]: {"vpn": vpn}}}}

    def documents(*, add: bool) -> dict[ModuleTarget, dict[str, Json]]:
        return {
            ModuleTarget(profile_id=P1): hub("E2", add=add),
            ModuleTarget(profile_id=P2): hub("E1", add=add),
        }

    return client, creates, documents


async def test_two_edges_created_as_each_others_hubs_save_where_the_profiles_hold_their_model() -> (  # noqa: E501 (a test's name)
    None
):
    client, creates, documents = _edges_as_each_others_hubs("edge6X0", held=True)
    planned = await _plan(client, creates=creates, configurations=documents(add=True))
    result = await send_save(client, planned)
    assert result.ok, (str(result.failed and result.failed[1]), result.findings)
    again = await _plan(client, creates=creates, configurations=documents(add=False))
    assert again.plan.rounds == ()


async def test_an_edge_created_of_a_model_its_profile_has_no_section_for_is_refused_before_anything_is_sent() -> (  # noqa: E501 (a test's name)
    None
):
    client = enterprise_client((P1, "P1"))
    client.store.rows[P1 + 10]["data"]["models"] = {"edge6X0": {}}
    client.store.object_store.licenses = [
        {"id": 9, "licenseId": 90, "sku": "SKU-1", "name": "Standard"}
    ]
    creates: Json = {
        "edges": {"E1": {"profile": "P1", "model": "virtual", "license": "SKU-1"}}
    }
    client.store.requests.clear()
    planned = await plan_enterprise_save(client, None, creates=creates)
    (found,) = refusals(planned.plan.findings)
    assert found.rule == "edge_model_not_on_profile"
    assert found.data == {"edge": "E1", "model": "virtual", "profile": "P1"}
    assert planned.plan.rounds == ()
    assert _writes(client) == []


async def test_an_edge_created_on_a_profile_created_in_the_same_save_is_not_checked_for_its_model() -> (  # noqa: E501 (a test's name)
    None
):
    client = enterprise_client((P1, "P1"))
    client.store.object_store.template = P1
    client.store.rows[P1 + 10]["data"]["models"] = {"edge6X0": {}}
    client.store.object_store.licenses = [
        {"id": 9, "licenseId": 90, "sku": "SKU-1", "name": "Standard"}
    ]
    edge: Json = {"profile": "Branch", "model": "virtual", "license": "SKU-1"}
    creates: Json = {"profiles": {"Branch": {}}, "edges": {"E1": edge}}
    planned = await _plan(client, creates=creates)
    result = await send_save(client, planned)
    assert result.ok, (result.failed, result.findings)
    assert [e["name"] for e in client.store.edges.values()] == ["E1"]


async def test_two_edges_created_as_each_others_hubs_are_refused_where_the_profiles_lack_their_model() -> (  # noqa: E501 (a test's name)
    None
):
    client, creates, documents = _edges_as_each_others_hubs("virtual", held=False)
    client.store.requests.clear()
    planned = await plan_enterprise_save(
        client, None, creates=creates, configurations=documents(add=True)
    )
    found = refusals(planned.plan.findings)
    assert sorted((f.rule, f.data["edge"], f.data["profile"]) for f in found) == [
        ("edge_model_not_on_profile", "E1", "P1"),
        ("edge_model_not_on_profile", "E2", "P2"),
    ]
    assert planned.plan.rounds == ()
    assert _writes(client) == []


async def _hub_of_second_profile() -> MockVcoClient:
    client = enterprise_client((P1, "P1"), (P2, "P2"))
    for config in (P1, P2):
        client.store.rows[config + 10]["data"]["segments"].append(
            ds_with_vpn(GUEST, enabled=False)
        )
    client.store.add_edge(HUB_A.id, logical_id=HUB_A.logical_id, name=HUB_A.name)
    client.store.add_configuration(
        {"id": 70, "name": "Edge Specific Profile", "modules": []}
    )
    client.store.add_stack(70, P1, edge_id=HUB_A.id)
    hubs: Json = {
        HUB_A.logical_id: {"_op": "add", "name": HUB_A.name, "type": "edgeHub"}
    }
    vpn: Json = {"enabled": True, "hub_edges": {"enabled": True, "vpn_hubs": hubs}}
    planned = await _plan(
        client,
        configurations={
            ModuleTarget(profile_id=P2): {
                "deviceSettings": {"segments": {GUEST[1]: {"vpn": vpn}}}
            },
        },
    )
    assert (await send_save(client, planned)).ok
    return client


def _hubs_of(client: MockVcoClient, config: int) -> list[str]:
    data = client.store.rows[config + 10]["data"]
    (guest,) = [s for s in data["segments"] if s["segment"]["segmentId"] == GUEST[0]]
    return [h["logicalId"] for h in guest["vpn"]["edgeToEdgeHub"]["vpnHubs"]]


async def test_a_delete_of_an_edge_a_profile_outside_the_save_names_as_hub_is_refused_before_anything_is_sent() -> (  # noqa: E501 (a test's name)
    None
):
    client = await _hub_of_second_profile()
    planned = await _plan(client, creates={"edges": {HUB_A.name: {"_op": "delete"}}})
    client.store.requests.clear()
    result = await send_save(client, planned)
    assert not result.ok
    assert _writes(client) == []
    (refused,) = refusals(result.findings)
    assert refused.rule == "edge_used_as_hub"
    users: Any = refused.data["users"]
    assert {u["id"] for u in users} == {P2}
    assert HUB_A.id in client.store.edges


async def test_a_delete_of_an_edge_with_the_profile_dropping_it_as_hub_writes_the_profile_first() -> (  # noqa: E501 (a test's name)
    None
):
    client = await _hub_of_second_profile()
    dropped: Json = {"_op": "delete"}
    vpn: Json = {
        "enabled": False,
        "hub_edges": {"enabled": False, "vpn_hubs": {HUB_A.logical_id: dropped}},
    }
    planned = await _plan(
        client,
        creates={"edges": {HUB_A.name: {"_op": "delete"}}},
        configurations={
            ModuleTarget(profile_id=P2): {
                "deviceSettings": {"segments": {GUEST[1]: {"vpn": vpn}}}
            }
        },
    )
    client.store.requests.clear()
    result = await send_save(client, planned)
    assert result.ok, (result.failed, result.findings)
    methods = [m for m, _ in _writes(client)]
    assert methods[-1] == "edge/deleteEdge"
    assert "configuration/updateConfigurationModule" in methods
    assert _hubs_of(client, P2) == []
    assert HUB_A.id not in client.store.edges


async def test_an_edge_deleted_on_its_own_takes_its_hub_service_and_refs_and_leaves_the_hub_entry() -> (  # noqa: E501 (a test's name)
    None
):
    client = await _hub_of_second_profile()
    _ = client.store.handle("edge/deleteEdge", {"id": HUB_A.id})
    assert not [o for o in client.store.objects.values() if o["type"] == "edgeHub"]
    assert "deviceSettings:vpn:edgeHub" not in client.store.rows[P2 + 10].get(
        "refs", {}
    )
    assert _hubs_of(client, P2) == [HUB_A.logical_id]


async def test_a_delete_of_an_edge_with_the_profile_written_but_still_naming_it_as_hub_is_refused_by_the_plan() -> (  # noqa: E501 (a test's name)
    None
):
    client = await _hub_of_second_profile()
    vpn: Json = {"edge_to_data_center": True}
    planned = await plan_enterprise_save(
        client,
        None,
        creates={"edges": {HUB_A.name: {"_op": "delete"}}},
        configurations={
            ModuleTarget(profile_id=P1): {"deviceSettings": {}},
            ModuleTarget(profile_id=P2): {
                "deviceSettings": {"segments": {GUEST[1]: {"vpn": vpn}}}
            },
        },
    )
    (refused,) = refusals(planned.plan.findings)
    assert refused.rule == "cycle"
    assert refused.unit == Path((FieldStep(f"edges[{HUB_A.name}]"),))
    waits: Any = refused.data["waits_on"]
    assert {
        "referred_by": {
            "unit": f"configurations[{P2}].deviceSettings",
            "path": f"segments[{GUEST[1]}].vpn.hub_edges.vpn_hubs[{HUB_A.logical_id}]",
        }
    } in waits
    client.store.requests.clear()
    result = await send_save(client, planned)
    assert not result.ok
    assert _writes(client) == []
    assert HUB_A.id in client.store.edges


_NEW_EDGE_ON_FIRST: Final[Json] = {
    "edges": {"E1": {"profile": "P1", "model": "edge6X0", "license": "SKU-1"}}
}


def _second_profile_hubs(name: str) -> dict[ModuleTarget, dict[str, Json]]:
    entry: Json = {"_op": "add", "name": name, "type": "edgeHub"}
    vpn: Json = {
        "enabled": True,
        "hub_edges": {"enabled": True, "vpn_hubs": {name: entry}},
    }
    return {
        ModuleTarget(profile_id=P2): {
            "deviceSettings": {"segments": {GUEST[1]: {"vpn": vpn}}}
        }
    }


async def test_a_hub_on_an_edge_created_on_a_profile_outside_the_save_that_holds_the_segment_saves() -> (  # noqa: E501 (a test's name)
    None
):
    client, _, _ = _edges_as_each_others_hubs("edge6X0", held=True)
    client.store.requests.clear()
    planned = await _plan(
        client, creates=_NEW_EDGE_ON_FIRST, configurations=_second_profile_hubs("E1")
    )
    reads = [m for m, _ in client.store.requests]
    assert reads.count("configuration/getConfiguration") == 2
    result = await send_save(client, planned)
    assert result.ok, (result.failed, result.findings)
    methods = [m for m, _ in _writes(client)]
    assert methods == [
        "edge/edgeProvision",
        "edge/enableEdgeForEdgeHub",
        "configuration/updateConfigurationModule",
    ]
    (made,) = [e["logicalId"] for e in client.store.edges.values()]
    assert _hubs_of(client, P2) == [made]


async def test_a_hub_on_an_edge_created_on_a_profile_outside_the_save_without_the_segment_is_refused_unassigned() -> (  # noqa: E501 (a test's name)
    None
):
    client, _, _ = _edges_as_each_others_hubs("edge6X0", held=True)
    client.store.rows[P1 + 10]["data"]["segments"] = [
        s
        for s in client.store.rows[P1 + 10]["data"]["segments"]
        if s["segment"]["segmentId"] != GUEST[0]
    ]
    client.store.requests.clear()
    planned = await plan_enterprise_save(
        client,
        None,
        creates=_NEW_EDGE_ON_FIRST,
        configurations=_second_profile_hubs("E1"),
    )
    (refused,) = refusals(planned.plan.findings)
    about = (
        refused.data["name"],
        refused.data["hub_profile"],
        refused.data["segment_id"],
    )
    assert (refused.rule, *about) == ("hub_segment_unassigned", "E1", P1, GUEST[0])
    assert planned.plan.rounds == ()
    assert _writes(client) == []


async def test_a_hub_on_an_existing_edge_of_a_profile_outside_the_save_that_holds_the_segment_saves() -> (  # noqa: E501 (a test's name)
    None
):
    client = enterprise_client((P1, "P1"), (P2, "P2"))
    for config in (P1, P2):
        client.store.rows[config + 10]["data"]["segments"].append(
            ds_with_vpn(GUEST, enabled=False)
        )
    client.store.add_edge(HUB_A.id, logical_id=HUB_A.logical_id, name=HUB_A.name)
    client.store.add_configuration(
        {"id": 70, "name": "Edge Specific Profile", "modules": []}
    )
    client.store.add_stack(70, P1, edge_id=HUB_A.id)
    planned = await _plan(client, configurations=_second_profile_hubs(HUB_A.name))
    client.store.requests.clear()
    result = await send_save(client, planned)
    assert result.ok, (result.failed, result.findings)
    methods = [m for m, _ in _writes(client)]
    assert methods == [
        "edge/enableEdgeForEdgeHub",
        "configuration/updateConfigurationModule",
    ]
    assert _hubs_of(client, P2) == [HUB_A.logical_id]


@pytest.mark.parametrize(
    ("field", "value", "refused"),
    [
        ("description", "Concurrent description", True),
        ("name", "Concurrent name", True),
        ("modified", "2026-01-01T00:00:00Z", False),
    ],
)
async def test_object_guard_checks_writable_metadata(
    field: str, value: str, *, refused: bool
) -> None:
    client = enterprise_client()
    _ = await insert_dns(client, "Corp")
    row = _dns_rows(client)["Corp"]
    row["description"] = "Original"
    objects: Json = {"services": {"dns": {"Corp": {"ipv4Servers": ["10.0.0.9"]}}}}
    planned = await _plan(client, objects=objects)
    row[field] = value
    client.store.requests.clear()

    if refused:
        with pytest.raises(PlanChanged):
            _ = await send_save(client, planned)
        assert _writes(client) == []
    else:
        assert (await send_save(client, planned)).ok
        assert len(_writes(client)) == 1


@pytest.mark.parametrize("fresh", [False, True])
async def test_object_replan_must_use_fresh_metadata(*, fresh: bool) -> None:
    client = enterprise_client()
    _ = await insert_dns(client, "Corp")
    row = _dns_rows(client)["Corp"]
    row["description"] = "Original"
    objects: Json = {
        "services": {
            "dns": {
                "Corp": {"description": "Approved", "ipv4Servers": ["10.0.0.9"]},
            },
        },
    }
    planned = await _plan(client, objects=objects)
    row["description"] = "Concurrent"
    client.store.requests.clear()

    async def replan() -> SavePlan:
        return await _plan(client, objects=objects) if fresh else planned

    if fresh:
        assert (await send_save(client, planned, replan=replan)).ok
        assert _dns_rows(client)["Corp"]["description"] == "Approved"
        assert len(_writes(client)) == 1
    else:
        with pytest.raises(PlanChanged):
            _ = await send_save(client, planned, replan=replan)
        assert _writes(client) == []


BOGUS: Final = "00000000-0000-4000-8000-0000000000bb"


def _grouped_rule(group: str) -> dict[ModuleTarget, dict[str, Json]]:
    rule: Json = {
        "match": {"proto": 6},
        "action": {"allow_or_deny": "allow"},
        "security_service_group": group,
    }
    added: Json = {"firewall": {"segments": {GLOBAL[1]: {"outbound": {"Web": rule}}}}}
    return {ModuleTarget(profile_id=P1): added}


async def test_a_firewall_rule_naming_an_unknown_security_service_group_is_refused_before_anything_is_sent() -> (  # noqa: E501 (a test's name)
    None
):
    client = enterprise_client((P1, "P1"))
    planned = await plan_enterprise_save(
        client, None, objects={}, configurations=_grouped_rule(BOGUS)
    )
    (found,) = refusals(planned.plan.findings)
    assert found.rule == "reference_unknown"
    assert found.data == {"requires": [f"security_objects.service_group[{BOGUS}]"]}
    assert planned.plan.rounds == ()
    client.store.requests.clear()
    result = await send_save(client, planned)
    assert not result.ok
    assert _writes(client) == []


@pytest.mark.parametrize("named", ["name", "logical_id", "upper_logical_id"])
async def test_a_firewall_rule_naming_a_known_security_service_group_saves_and_then_plans_nothing(  # noqa: E501 (a test's name)
    named: str,
) -> None:
    client = enterprise_client((P1, "P1"))
    _, logical_id = add_security_object(client, "securityServiceGroup", "Group", {})
    group = {
        "name": "Group",
        "logical_id": logical_id,
        "upper_logical_id": logical_id.upper(),
    }[named]
    configurations = _grouped_rule(group)
    planned = await _plan(client, objects={}, configurations=configurations)
    client.store.requests.clear()
    result = await send_save(client, planned)
    assert result.ok, (result.failed, result.lost)
    (write,) = [p for m, p in _writes(client) if m.endswith("ConfigurationModule")]
    (sent,) = [
        r
        for r in write["_update"]["data"]["segments"][0]["outbound"]
        if r["name"] == "Web"
    ]
    assert sent["securityServiceGroup"] == logical_id.lower()
    again = await _plan(client, objects={}, configurations=configurations)
    assert again.plan.rounds == ()


async def _address_group(client: MockVcoClient) -> str:
    _ = await client.insert_object_group(
        InsertObjectGroup(name="Hosts", type_=ObjectGroupType.ADDRESS_GROUP, data=[])
    )
    (row,) = [o for o in client.store.objects.values() if o["name"] == "Hosts"]
    return str(row["logicalId"])


async def _idps(client: MockVcoClient) -> str:
    return add_security_object(client, "idps", "Signatures", {})[1]


@pytest.mark.parametrize("seed", [_address_group, _idps], ids=["address", "idps"])
async def test_a_firewall_rule_naming_another_property_object_as_its_group_is_refused(
    seed: Callable[[MockVcoClient], Any],
) -> None:
    client = enterprise_client((P1, "P1"))
    logical_id = await seed(client)
    planned = await plan_enterprise_save(
        client, None, objects={}, configurations=_grouped_rule(logical_id)
    )
    (found,) = refusals(planned.plan.findings)
    assert found.rule == "reference_unknown"
    assert found.data == {
        "requires": [f"security_objects.service_group[{logical_id.lower()}]"]
    }


async def test_an_unknown_security_service_group_name_is_refused() -> None:
    client = enterprise_client((P1, "P1"))
    _ = add_security_object(client, "securityServiceGroup", "Group", {})
    planned = await plan_enterprise_save(
        client, None, objects={}, configurations=_grouped_rule("Missing")
    )
    (found,) = refusals(planned.plan.findings)
    assert (found.rule, dict(found.data)) == (
        "names",
        {"identity": "SecurityServiceGroupIdentity", "text": "Missing"},
    )


@pytest.mark.parametrize("objects", [None, {}], ids=["without", "with"])
async def test_an_enterprise_save_checks_object_references_with_or_without_objects(
    objects: Json | None,
) -> None:
    client = enterprise_client((P1, "P1"))
    planned = await plan_enterprise_save(
        client, None, objects=objects, configurations=_grouped_rule(BOGUS)
    )
    (found,) = refusals(planned.plan.findings)
    assert found.rule == "reference_unknown"
    assert found.data == {"requires": [f"security_objects.service_group[{BOGUS}]"]}
    assert planned.plan.rounds == ()
    assert (planned.objects.stored is None) is (objects is None)


@pytest.mark.parametrize("objects", [None, {}], ids=["without", "with"])
async def test_a_misspelled_module_is_refused_as_unknown(objects: Json | None) -> None:
    client = enterprise_client((P1, "P1"))
    planned = await plan_enterprise_save(
        client,
        None,
        objects=objects,
        configurations={ModuleTarget(profile_id=P1): {"Firewall": {}}},
    )
    (found,) = refusals(planned.plan.findings)
    assert (found.rule, dict(found.data)) == ("unknown_module", {"module": "Firewall"})
    assert planned.plan.rounds == ()
