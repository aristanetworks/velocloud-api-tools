import copy
from dataclasses import replace
from typing import Any, Final, cast

import pytest
from engine_save_support import (
    EDGE_FW_ID,
    MODULE_IDS,
    TARGETS,
    global_rules,
    hub_world,
    in_global,
    stored_data,
    world,
)
from enterprise_helpers import (
    EDGE,
    EDGE_CONFIG,
    P1,
    add_edge_configuration,
    enterprise_client,
)
from hub_helpers import HUB_A
from pyvelo.client.engine_save import plan_configuration_document
from pyvelo.client.enterprise_reads import plan_enterprise_save
from pyvelo.client.exceptions import ConfigConflictError, VersionRequiredError
from pyvelo.client.plan_send import (
    ConfigurationPlan,
    ModuleTarget,
    PlanChanged,
    SaveResult,
    UnsentValues,
    send_plan,
    send_save,
)
from pyvelo.client.schemas.edge import DeleteEdge
from pyvelo.config import ConfigPipeline
from pyvelo.engine.contracts import CallStep, ModuleStep, placeholder
from pyvelo.engine.findings import Finding
from pyvelo.engine.json import Json
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.schedule import Plan
from pyvelo.testing import MockVcoClient
from refs_helpers import CONFIG, DS_ID
from segment_helpers import GUEST

UPDATE: Final = "configuration/updateConfigurationModule"
INSERT: Final = "configuration/insertConfigurationModule"
MODULES: Final = "configuration/getConfigurationModules"
ENABLE: Final = "edge/enableEdgeForEdgeHub"
PROFILE: Final = ModuleTarget(profile_id=CONFIG)
DENY_B: Final = in_global("outbound", {"b": {"action": {"allow_or_deny": "deny"}}})
HUB_SERVICE_ID: Final = 10_000


def sends(client: MockVcoClient) -> list[tuple[str, dict[str, Any]]]:
    return [
        (method, params)
        for method, params in client.store.requests
        if method in {UPDATE, INSERT, MODULES, ENABLE}
    ]


def steps_of(planned: ConfigurationPlan) -> list[ModuleStep | CallStep]:
    return [step for each in planned.plan.rounds for step in each]


def with_rounds(
    planned: ConfigurationPlan, *rounds: tuple[ModuleStep | CallStep, ...]
) -> ConfigurationPlan:
    return replace(planned, plan=replace(planned.plan, rounds=rounds))


def all_held(result: SaveResult) -> bool:
    return all(
        s.checked is not None and s.checked.lost == () and s.checked.held
        for s in result.sent
        if isinstance(s.step, ModuleStep)
    )


GUEST_WITH_HUB: Final[Any] = {
    "deviceSettings": {
        "segments": {
            GUEST[1]: {
                "_op": "add",
                "vpn": {
                    "enabled": True,
                    "hub_edges": {
                        "enabled": True,
                        "vpn_hubs": {
                            HUB_A.logical_id: {
                                "_op": "add",
                                "name": HUB_A.name,
                                "type": "edgeHub",
                            }
                        },
                    },
                },
            }
        }
    }
}


HUB_IN_GUEST: Final[Any] = {
    "deviceSettings": {
        "segments": {
            GUEST[1]: {
                "vpn": {
                    "hub_edges": {
                        "vpn_hubs": {
                            HUB_A.logical_id: {
                                "_op": "add",
                                "name": HUB_A.name,
                                "type": "edgeHub",
                            }
                        }
                    }
                }
            }
        }
    }
}


async def three_rounds(client: MockVcoClient) -> ConfigurationPlan:
    planned = await plan_configuration_document(client, PROFILE, GUEST_WITH_HUB)
    assert [len(r) for r in planned.plan.rounds] == [3, 1, 1]
    client.store.requests.clear()
    return planned


@pytest.mark.parametrize("collection", ["profiles", "edges"])
@pytest.mark.parametrize(
    ("answer", "applied"),
    [({"rows": 0}, False), ({}, False), ({}, True), ({"rows": 1}, True)],
    ids=["zero", "missing-count", "confirmed-absent", "positive-count"],
)
async def test_create_record_deletes_require_confirmation(
    monkeypatch: pytest.MonkeyPatch,
    collection: str,
    answer: dict[str, int],
    *,
    applied: bool,
) -> None:
    client = enterprise_client((P1, "P1"))
    client.store.enterprise_id = 7
    if collection == "edges":
        add_edge_configuration(client, EDGE, EDGE_CONFIG, P1)
        name, candidate, records = "Hub", EDGE, client.store.edges
        delete = "edge/deleteEdge"
        listing = "enterprise/getEnterpriseEdgeList"
    else:
        name, candidate, records = "P1", P1, client.store.configurations
        delete = "configuration/deleteConfiguration"
        listing = "enterprise/getEnterpriseConfigurations"
    planned = await plan_enterprise_save(
        client, 7, creates={collection: {name: {"_op": "delete"}}}
    )
    handle = client.store.handle

    def reply(method: str, params: dict[str, Any]) -> object:
        if method == delete:
            if applied:
                _ = handle(method, params)
            return answer
        return handle(method, params)

    monkeypatch.setattr(client.store, "handle", reply)
    client.store.requests.clear()
    result = await send_save(client, planned)

    assert result.ok is applied
    assert (candidate not in records) is applied
    if not applied:
        assert result.failed is not None
        assert isinstance(result.failed[1], LookupError)
    requests = client.store.requests
    deleted_at = next(i for i, (method, _) in enumerate(requests) if method == delete)
    after = requests[deleted_at + 1 :]
    if collection == "profiles" and answer.get("rows") == 1:
        assert not after
    else:
        assert len(after) == 1
        [(method, params)] = after
        assert method == listing
        assert params["enterpriseId"] == 7
        if collection == "edges":
            assert params["edgeIds"] == [candidate]


async def test_an_edge_delete_without_an_identifiable_readback_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = enterprise_client((P1, "P1"))
    add_edge_configuration(client, EDGE, EDGE_CONFIG, P1)
    planned = await plan_enterprise_save(
        client, None, creates={"edges": {"Hub": {"_op": "delete"}}}
    )
    handle = client.store.handle

    def ambiguous(method: str, params: dict[str, Any]) -> object:
        if method == "edge/deleteEdge":
            return {"rows": 0}
        if method == "enterprise/getEnterpriseEdgeList" and params.get("edgeIds") == [
            EDGE
        ]:
            return {"metaData": {"more": False}, "data": [{"name": "Hub"}]}
        return handle(method, params)

    monkeypatch.setattr(client.store, "handle", ambiguous)
    result = await send_save(client, planned)

    assert not result.ok
    assert result.failed is not None
    assert isinstance(result.failed[1], LookupError)


@pytest.mark.parametrize("refused", [True, False], ids=["refused", "unconfirmed"])
async def test_a_planned_edge_delete_dispatches_through_the_client_operation(
    monkeypatch: pytest.MonkeyPatch, *, refused: bool
) -> None:
    client = enterprise_client((P1, "P1"))
    add_edge_configuration(client, EDGE, EDGE_CONFIG, P1)
    planned = await plan_enterprise_save(
        client, None, creates={"edges": {"Hub": {"_op": "delete"}}}
    )

    async def delete_with_custom_policy(request: DeleteEdge) -> None:
        assert request.id_ == EDGE
        if refused:
            raise PermissionError("custom deletion policy")

    monkeypatch.setattr(client, "delete_edge", delete_with_custom_policy)
    result = await send_save(client, planned)

    assert result.failed is not None
    assert isinstance(result.failed[1], PermissionError if refused else LookupError)
    assert EDGE in client.store.edges


async def test_a_one_module_plan_is_sent_and_every_edit_held() -> None:
    client = world()
    planned = await plan_configuration_document(client, PROFILE, {"firewall": DENY_B})
    client.store.requests.clear()
    result = await send_plan(client, PROFILE, planned)
    assert result.ok
    assert all_held(result)
    assert (result.failed, result.not_sent, result.stale) == (None, (), ())
    (guard, (method, update)) = sends(client)
    assert guard == (MODULES, {"configurationId": CONFIG, "noData": True})
    assert method == UPDATE
    assert update["returnData"] is True
    assert update["version"] == planned.units["firewall"].version
    rules = global_rules(stored_data(client, "profile", "firewall"), "outbound")
    assert rules[1]["action"]["allow_or_deny"] == "deny"


async def test_a_new_segment_with_a_hub_is_sent_in_three_rounds_with_the_versions_answered(  # noqa: E501 (a long test name)
) -> None:
    client = await hub_world()
    planned = await three_rounds(client)
    result = await send_plan(client, PROFILE, planned)
    assert result.failed is None
    assert result.not_sent == ()
    methods = [method for method, _ in sends(client)]
    assert methods == [MODULES, UPDATE, MODULES, UPDATE, UPDATE, ENABLE, UPDATE]
    ds_writes = [p for m, p in sends(client) if m == UPDATE and p["id"] == DS_ID]
    first, second = ds_writes
    answered = result.sent[0].answer
    assert isinstance(answered, dict)
    assert first["version"] == planned.units["deviceSettings"].version
    assert second["version"] == answered["version"]
    assert second["version"] != first["version"]


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a new segment with a hub is first written with its Branch-to-Hub list "
        "enabled and no hub, before the role call; the VCO refuses that write "
        "with DS00000010"
    ),
)
async def test_a_new_segment_with_a_hub_is_accepted_by_the_vcos_hub_check() -> None:
    client = await hub_world()
    client.store.vpn_check = True
    result = await send_plan(client, PROFILE, await three_rounds(client))
    assert result.failed is None


async def test_an_inserted_modules_id_fills_the_later_step() -> None:
    client = world()
    del client.store.rows[EDGE_FW_ID]
    target = TARGETS["edge"]
    planned = await plan_configuration_document(client, target, {"firewall": DENY_B})
    (insert,) = steps_of(planned)
    assert isinstance(insert, ModuleStep)
    assert insert.insert
    data = copy.deepcopy(cast("dict[str, Any]", insert.data))
    global_rules(data, "outbound")[0]["name"] = "renamed"
    later = ModuleStep(
        "firewall",
        placeholder("answer", 0, "id"),
        placeholder("version", 0),
        data,
        None,
        insert=False,
    )
    client.store.requests.clear()
    result = await send_plan(client, target, with_rounds(planned, (insert,), (later,)))
    assert result.failed is None
    (inserted,) = [p for m, p in sends(client) if m == INSERT]
    (updated,) = [p for m, p in sends(client) if m == UPDATE]
    (row_id,) = [
        i
        for i, row in client.store.rows.items()
        if row["name"] == "firewall"
        and row["configurationId"] == inserted["configurationId"]
    ]
    assert updated["id"] == row_id
    assert updated["version"] == result.sent[0].answer["version"]  # pyright: ignore[reportIndexIssue, reportOptionalSubscript, reportCallIssue, reportArgumentType]
    names = [
        r["name"] for r in global_rules(client.store.rows[row_id]["data"], "outbound")
    ]
    assert names[0] == "renamed"


async def test_a_role_calls_answer_fills_the_refs_of_the_next_write() -> None:
    client = await hub_world()
    planned = await three_rounds(client)
    last = steps_of(planned)[-1]
    assert isinstance(last, ModuleStep)
    assert last.refs is not None
    result = await send_plan(client, PROFILE, planned)
    assert result.failed is None
    enabled = result.sent[3].answer
    assert isinstance(enabled, dict)
    service = enabled["id"]
    assert isinstance(service, int)
    *_, (method, params) = sends(client)
    assert method == UPDATE
    (row,) = params["_update"]["refs"]["deviceSettings:vpn:edgeHub"]
    assert row["enterpriseObjectId"] == service
    assert "_placeholder" not in repr(params)


async def test_a_placeholder_left_in_a_payload_stops_the_step_with_nothing_sent() -> (
    None
):
    client = world()
    planned = await plan_configuration_document(client, PROFILE, {"firewall": DENY_B})
    (step,) = steps_of(planned)
    assert isinstance(step, ModuleStep)
    data = copy.deepcopy(cast("dict[str, Any]", step.data))
    global_rules(data, "outbound")[0]["name"] = placeholder("version", 7)
    bad = replace(step, data=data)
    client.store.requests.clear()
    result = await send_plan(client, PROFILE, with_rounds(planned, (bad,)))
    assert result.failed is not None
    failed, error = result.failed
    assert failed is bad
    assert isinstance(error, UnsentValues)
    assert len(error.paths) == 1
    assert [m for m, _ in sends(client) if m == UPDATE] == []
    assert not result.ok


async def test_a_change_by_another_writer_before_the_save_refuses_it_with_the_fresh_plan(  # noqa: E501 (a long test name)
) -> None:
    client = world()
    fw_id = MODULE_IDS["profile", "firewall"]
    documents: Any = {"firewall": DENY_B}

    async def replan() -> ConfigurationPlan:
        return await plan_configuration_document(client, PROFILE, documents)

    planned = await replan()

    def deny_b(row: dict[str, Any]) -> None:
        global_rules(row["data"], "outbound")[1]["action"]["allow_or_deny"] = "deny"

    client.store.other_writer(fw_id, deny_b)
    client.store.requests.clear()
    with pytest.raises(PlanChanged) as raised:
        _ = await send_plan(client, PROFILE, planned, replan=replan)
    assert raised.value.fresh is not None
    assert raised.value.fresh.plan.rounds == ()
    assert [f.rule for f in raised.value.findings] == ["plan_changed"]
    with pytest.raises(PlanChanged) as unplanned:
        _ = await send_plan(client, PROFILE, planned)
    assert unplanned.value.fresh is None
    assert [m for m, _ in sends(client) if m == UPDATE] == []


async def test_an_unrelated_change_by_another_writer_sends_the_fresh_plan() -> None:
    client = world()
    fw_id = MODULE_IDS["profile", "firewall"]
    documents: Any = {"firewall": DENY_B}

    async def replan() -> ConfigurationPlan:
        return await plan_configuration_document(client, PROFILE, documents)

    planned = await replan()

    def rename_a(row: dict[str, Any]) -> None:
        global_rules(row["data"], "outbound")[0]["name"] = "z"

    client.store.other_writer(fw_id, rename_a)
    result = await send_plan(client, PROFILE, planned, replan=replan)
    assert result.ok
    names = [
        r["name"]
        for r in global_rules(stored_data(client, "profile", "firewall"), "outbound")
    ]
    assert names == ["z", "b"]


async def test_a_lost_answer_reads_back_and_a_clean_read_lets_the_next_write_go() -> (
    None
):
    client = await hub_world()
    planned = await three_rounds(client)
    client.store.lose_answers = {1}
    result = await send_plan(client, PROFILE, planned)
    assert result.failed is None
    assert (result.not_sent, result.stale) == ((), ())
    methods = [m for m, _ in sends(client)]
    assert methods[:3] == [MODULES, UPDATE, MODULES]
    ds_writes = [p for m, p in sends(client) if m == UPDATE and p["id"] == DS_ID]
    assert len(ds_writes) == 2
    read = result.sent[0].answer
    assert isinstance(read, dict)
    assert ds_writes[1]["version"] == read["version"]


async def test_a_lost_answer_with_another_writers_change_stops_the_unit_as_stale() -> (
    None
):
    client = await hub_world()
    planned = await three_rounds(client)
    client.store.lose_answers = {1}
    read = client.get_configuration_modules
    changed: list[bool] = []

    async def read_after_another_writer(*args: Any, **kwargs: Any) -> Any:
        if not changed:
            changed.append(True)

            def edit(row: dict[str, Any]) -> None:
                row["data"]["segments"][0]["vpn"]["edgeToEdge"] = True

            client.store.other_writer(DS_ID, edit)
        return await read(*args, **kwargs)

    client.get_configuration_modules = read_after_another_writer  # pyright: ignore[reportAttributeAccessIssue] (another writer between the lost answer and the read back)
    result = await send_plan(client, PROFILE, planned)
    steps = steps_of(planned)
    assert result.failed is None
    assert result.stale == ("deviceSettings",)
    assert result.not_sent == (steps[3], steps[4])
    assert ENABLE not in [m for m, _ in client.store.requests]
    assert result.server_changes["deviceSettings"]
    assert not result.ok
    ds_writes = [p for m, p in sends(client) if m == UPDATE and p["id"] == DS_ID]
    assert len(ds_writes) == 1


def another_writer_before_the_first_write(client: MockVcoClient) -> None:
    update = client.update_configuration_module
    changed: list[bool] = []

    async def write_after_another_writer(*args: Any, **kwargs: Any) -> Any:
        if not changed:
            changed.append(True)

            def edit(row: dict[str, Any]) -> None:
                row["data"]["segments"][0]["vpn"]["edgeToEdge"] = True

            client.store.other_writer(DS_ID, edit)
        return await update(*args, **kwargs)

    client.update_configuration_module = write_after_another_writer  # pyright: ignore[reportAttributeAccessIssue] (another writer between the guard and the first write)


async def test_a_version_refusal_stops_the_save_before_any_later_step() -> None:
    client = await hub_world()
    client.store.conditional_check = True
    planned = await three_rounds(client)
    another_writer_before_the_first_write(client)
    result = await send_plan(client, PROFILE, planned)
    steps = steps_of(planned)
    assert result.failed is not None
    assert result.failed[0] is steps[0]
    assert isinstance(result.failed[1], ConfigConflictError)
    assert result.sent == ()
    assert result.not_sent == tuple(steps[1:])
    assert not result.ok
    methods = [m for m, _ in client.store.requests]
    assert ENABLE not in methods
    assert [p["id"] for m, p in sends(client) if m == UPDATE] == [DS_ID]


async def test_a_stale_answer_from_a_vco_with_its_check_off_stops_the_save_and_keeps_the_other_writers_change(  # noqa: E501 (a long test name)
) -> None:
    client = await hub_world()
    planned = await three_rounds(client)
    another_writer_before_the_first_write(client)
    result = await send_plan(client, PROFILE, planned)
    steps = steps_of(planned)
    assert result.failed is not None
    assert result.failed[0] is steps[0]
    assert result.not_sent == tuple(steps[1:])
    assert not result.ok
    assert ENABLE not in [m for m, _ in client.store.requests]
    assert [p["id"] for m, p in sends(client) if m == UPDATE] == [DS_ID]
    assert client.store.rows[DS_ID]["data"]["segments"][0]["vpn"]["edgeToEdge"]


async def test_a_failed_step_stops_the_save_and_lists_what_was_not_sent() -> None:
    client = await hub_world()
    planned = await three_rounds(client)
    client.store.fail_writes = {2}
    result = await send_plan(client, PROFILE, planned)
    steps = steps_of(planned)
    assert result.failed is not None
    assert result.failed[0] is steps[1]
    assert [s.step for s in result.sent] == [steps[0]]
    assert result.not_sent == tuple(steps[2:])
    assert not result.ok
    assert [m for m, _ in sends(client)][-1] == UPDATE


async def test_a_save_stopped_after_an_enable_finishes_without_a_second_enable() -> (
    None
):
    client = await hub_world()
    planned = await three_rounds(client)
    client.store.fail_writes = {4}
    first = await send_plan(client, PROFILE, planned)
    assert first.failed is not None
    assert isinstance(first.failed[0], ModuleStep)
    assert [type(s.step) for s in first.sent][-1] is CallStep
    again = await plan_configuration_document(client, PROFILE, HUB_IN_GUEST)
    assert all(isinstance(s, ModuleStep) for s in steps_of(again))
    second = await send_plan(client, PROFILE, again)
    assert second.ok
    enables = [m for m, _ in client.store.requests if m == ENABLE]
    assert len(enables) == 1
    replayed = await plan_configuration_document(client, PROFILE, HUB_IN_GUEST)
    assert replayed.plan.rounds == ()


async def pipeline_save(
    client: MockVcoClient, target: ModuleTarget, module: str, document: Json
) -> SaveResult:
    pipeline = ConfigPipeline(client)
    state = await (
        pipeline.load(target.edge_id)
        if target.edge_id is not None
        else pipeline.load_profile(cast("int", target.profile_id))
    )
    state = await pipeline.apply(state, document, at=module)
    return await pipeline.save(state)


@pytest.mark.parametrize("layer", ["edge", "profile"])
@pytest.mark.parametrize(
    ("module", "document"),
    [
        ("firewall", DENY_B),
        ("QOS", in_global("rules", {"voice": {"match": {"dscp": 5}}})),
    ],
    ids=["firewall", "QOS"],
)
async def test_a_pipeline_save_sends_through_send_plan(
    layer: str, module: str, document: Json
) -> None:
    client = world()
    result = await pipeline_save(client, TARGETS[layer], module, document)
    assert result.ok
    assert all_held(result)
    (guard, (method, update)) = [
        (m, p)
        for m, p in client.store.requests
        if m == UPDATE or (m == MODULES and p.get("noData"))
    ]
    assert guard[0] == MODULES
    assert method == UPDATE
    assert update["id"] == MODULE_IDS[layer, module]
    assert update["returnData"] is True
    replay = await pipeline_save(client, TARGETS[layer], module, document)
    assert replay.sent == ()
    assert replay.ok


async def test_a_refused_plan_sends_nothing() -> None:
    client = world()
    planned = await plan_configuration_document(
        client, PROFILE, {"qos": in_global("rules", {"web": {"match": {"dscp": 9}}})}
    )
    client.store.requests.clear()
    result = await send_plan(client, PROFILE, planned)
    assert not result.ok
    assert result.sent == ()
    assert sends(client) == []
    assert planned.plan == Plan((), planned.plan.findings)


@pytest.mark.parametrize("version", [None, ""])
async def test_an_update_of_a_module_with_no_version_fails_with_nothing_sent(
    version: str | None,
) -> None:
    client = world()
    planned = await plan_configuration_document(client, PROFILE, {"firewall": DENY_B})
    (step,) = steps_of(planned)
    assert isinstance(step, ModuleStep)
    unversioned = replace(step, version=version)
    client.store.requests.clear()
    result = await send_plan(client, PROFILE, with_rounds(planned, (unversioned,)))
    assert result.failed is not None
    assert result.failed[0] is unversioned
    assert isinstance(result.failed[1], VersionRequiredError)
    assert "unconditional" not in str(result.failed[1])
    assert "write_module" not in str(result.failed[1])
    assert result.sent == ()
    assert [m for m, _ in sends(client) if m == UPDATE] == []
    assert not result.ok


def drop_the_guest_add_from_the_first_write(client: MockVcoClient) -> None:
    update = client.update_configuration_module
    dropped: list[bool] = []

    async def write_without_guest(request: Any, **kwargs: Any) -> Any:
        if not dropped and request.configuration_module_id == DS_ID:
            dropped.append(True)
            request = request.model_copy(deep=True)
            data = request.update.data
            data["segments"] = [s for s in data["segments"] if GUEST[2] not in repr(s)]
        return await update(request, **kwargs)

    client.update_configuration_module = write_without_guest  # pyright: ignore[reportAttributeAccessIssue] (the VCO stores the write without the new segment)


async def test_a_lost_segment_add_holds_back_the_enable_of_the_next_round() -> None:
    client = await hub_world()
    planned = await three_rounds(client)
    client.store.lose_answers = {1}
    drop_the_guest_add_from_the_first_write(client)
    result = await send_plan(client, PROFILE, planned)
    steps = steps_of(planned)
    assert result.failed is None
    assert result.lost["deviceSettings"]
    assert result.stale == ("deviceSettings",)
    assert ENABLE not in [m for m, _ in client.store.requests]
    assert steps[3] in result.not_sent
    assert steps[4] in result.not_sent
    assert not result.ok


async def test_a_replan_with_a_refusal_sends_nothing() -> None:
    client = world()
    planned = await plan_configuration_document(client, PROFILE, {"firewall": DENY_B})
    refusal = Finding(
        Path((FieldStep("firewall"),)), Path(()), "refused", "refusal", {}
    )
    refused = replace(planned, plan=replace(planned.plan, findings=(refusal,)))

    async def changed(*_: object) -> frozenset[str]:
        return frozenset({"firewall"})

    async def replan() -> ConfigurationPlan:
        return refused

    client.store.requests.clear()
    result = await send_plan(
        client, PROFILE, planned, changed_since=changed, replan=replan
    )
    assert result.sent == ()
    assert result.findings == (refusal,)
    assert not result.ok
    assert [m for m, _ in sends(client) if m == UPDATE] == []


@pytest.mark.parametrize(
    "reviewed_target",
    [ModuleTarget(profile_id=CONFIG, enterprise_id=7), ModuleTarget(edge_id=CONFIG)],
    ids=["enterprise", "target-kind"],
)
async def test_send_refuses_approval_from_another_destination(
    reviewed_target: ModuleTarget,
) -> None:
    client = world()
    documents: Any = {"firewall": DENY_B}
    planned = await plan_configuration_document(client, PROFILE, documents)
    reviewed = await plan_configuration_document(client, reviewed_target, documents)
    # Isolate target identity from the resolved ID and the contents of the edit.
    reviewed = replace(
        reviewed, plan=planned.plan, units=planned.units, configuration_id=CONFIG
    )
    client.store.requests.clear()

    with pytest.raises(PlanChanged):
        _ = await send_plan(client, PROFILE, planned, expect=reviewed)

    assert not [m for m, _ in sends(client) if m in {UPDATE, INSERT, ENABLE}]


async def test_send_refuses_an_approval_without_a_target() -> None:
    client = world()
    planned = await plan_configuration_document(client, PROFILE, {"firewall": DENY_B})
    reviewed = ConfigurationPlan(planned.plan, planned.units, planned.configuration_id)
    client.store.requests.clear()

    with pytest.raises(PlanChanged):
        _ = await send_plan(client, PROFILE, planned, expect=reviewed)

    assert not [m for m, _ in sends(client) if m in {UPDATE, INSERT, ENABLE}]


@pytest.mark.parametrize("replan_destination", [False, True], ids=["preview", "replan"])
async def test_send_refuses_a_changed_configuration_id(
    *, replan_destination: bool
) -> None:
    client = world()
    planned = await plan_configuration_document(client, PROFILE, {"firewall": DENY_B})
    other = replace(planned, configuration_id=909)
    client.store.requests.clear()

    async def changed(*_args: object) -> frozenset[str]:
        return frozenset({"firewall"})

    async def replan() -> ConfigurationPlan:
        return other

    if replan_destination:
        with pytest.raises(PlanChanged):
            _ = await send_plan(
                client,
                PROFILE,
                planned,
                expect=planned,
                changed_since=changed,
                replan=replan,
            )
    else:
        with pytest.raises(PlanChanged):
            _ = await send_plan(client, PROFILE, planned, expect=other)

    assert not [m for m, _ in sends(client) if m in {UPDATE, INSERT, ENABLE}]
