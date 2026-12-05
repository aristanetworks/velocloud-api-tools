import asyncio
from collections import Counter
from typing import Any, Final

from enterprise_helpers import P1, enterprise_client, provider_document
from hypothesis import event, given, reject
from hypothesis import strategies as st
from pyvelo.client.enterprise_reads import plan_enterprise_save
from pyvelo.client.plan_send import ModuleTarget, SavePlan, SaveResult, send_save
from pyvelo.engine.contracts import ModuleStep, ObjectStep
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json
from pyvelo.engine.minted import REFERENT_KEYS, is_minted
from pyvelo.engine.objects import OBJECT_KINDS
from pyvelo.testing import MockVcoClient
from secret_support import provider_of

from .engine.laws import judged
from .engine.strategies import (
    OBJECT_LAW_SECRETS,
    PROPERTY_SETTINGS,
    ObjectCase,
    object_cases,
)

_INSERTS: Final = {
    "service": "enterprise/insertEnterpriseService",
    "object_group": "enterprise/insertObjectGroup",
}


def _plain(value: Any) -> Any:
    if isinstance(value, dict) and "_secret" in value:
        return OBJECT_LAW_SECRETS[value["_secret"]]
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_plain(v) for v in value]
    return value


def _client(case: ObjectCase) -> MockVcoClient:
    client = enterprise_client((P1, "P1"))
    handlers = client.store.object_store.handlers()
    for kind, rows in case.stored.items():
        held = OBJECT_KINDS[kind]
        for row in rows:
            handlers[_INSERTS[held.family]]({"type": held.type_text, **_plain(row)})
    return client


def _configurations(case: ObjectCase) -> dict[ModuleTarget, dict[str, Json]]:
    if case.provider is None:
        return {}
    return {ModuleTarget(profile_id=P1): provider_document(case.provider)}


async def _plan(client: MockVcoClient, case: ObjectCase) -> SavePlan:
    return await plan_enterprise_save(
        client,
        None,
        objects=case.document,
        configurations=_configurations(case),
        secrets=provider_of(OBJECT_LAW_SECRETS),
    )


def _first(client: MockVcoClient, case: ObjectCase) -> SavePlan:
    planned = asyncio.run(_plan(client, case))
    found = refusals(planned.plan.findings)
    if found:
        event(f"refused: {found[0].rule}")
        reject()
    judged()
    return planned


def _save(client: MockVcoClient, planned: SavePlan) -> SaveResult:
    return asyncio.run(send_save(client, planned))


def _writes(planned: SavePlan) -> int:
    return sum(
        isinstance(step, ObjectStep | ModuleStep)
        for each in planned.plan.rounds
        for step in each
    )


def _names(client: MockVcoClient) -> Counter[tuple[str, str]]:
    return Counter(
        (str(o["type"]), str(o["name"]))
        for o in client.store.objects.values()
        if o["object"] in {"NETWORK_SERVICE", "PROPERTY"}
    )


def _unbroken(client: MockVcoClient, case: ObjectCase) -> None:
    again = asyncio.run(_plan(client, case))
    assert refusals(again.plan.findings) == ()
    assert again.plan.rounds == ()
    assert all(count == 1 for count in _names(client).values())


@PROPERTY_SETTINGS
@given(case=object_cases())
def test_s2_a_saved_object_document_plans_nothing_after_a_fresh_read(
    case: ObjectCase,
) -> None:
    client = _client(case)
    planned = _first(client, case)
    event(f"writes: {min(_writes(planned), 4)}")
    result = _save(client, planned)
    assert result.ok, (result.failed, result.lost, result.not_sent)
    _unbroken(client, case)


@PROPERTY_SETTINGS
@given(case=object_cases(), data=st.data())
def test_s3_an_object_save_failed_at_any_step_then_run_again_ends_unbroken(
    case: ObjectCase, data: st.DataObject
) -> None:
    client = _client(case)
    planned = _first(client, case)
    writes = _writes(planned)
    if not writes:
        reject()
    number = data.draw(st.integers(min_value=1, max_value=writes), label="write")
    lost = data.draw(st.booleans(), label="answer lost")
    event("answer lost" if lost else "write failed")
    base = sum(len(rows) for rows in case.stored.values())
    (client.store.lose_answers if lost else client.store.fail_writes).add(base + number)
    _ = _save(client, planned)
    client.store.lose_answers.clear()
    client.store.fail_writes.clear()
    rerun = asyncio.run(_plan(client, case))
    assert refusals(rerun.plan.findings) == ()
    result = _save(client, rerun)
    assert result.ok, (result.failed, result.lost, result.not_sent)
    _unbroken(client, case)
    if lost:
        inserts = Counter(
            (params.get("type"), params.get("name"))
            for method, params in client.store.requests
            if method in _INSERTS.values()
        )
        assert all(count == 1 for count in inserts.values())


def _sent_values(value: Any, key: str | None = None) -> list[Any]:
    if isinstance(value, dict):
        if "_placeholder" in value or "_secret" in value:
            return [value]
        return [v for k, item in value.items() for v in _sent_values(item, k)]
    if isinstance(value, list):
        return [v for item in value for v in _sent_values(item, key)]
    if isinstance(value, str) and is_minted(value):
        return [value]
    if key in REFERENT_KEYS and isinstance(value, int) and is_minted(value):
        return [value]
    return []


@PROPERTY_SETTINGS
@given(case=object_cases())
def test_s4_no_placeholder_or_minted_value_is_sent(case: ObjectCase) -> None:
    client = _client(case)
    planned = _first(client, case)
    client.store.requests.clear()
    result = _save(client, planned)
    assert result.ok, (result.failed, result.lost, result.not_sent)
    assert [
        (method, found)
        for method, params in client.store.requests
        for found in _sent_values(params)
    ] == []
