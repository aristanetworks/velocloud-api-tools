from __future__ import annotations

import copy
from typing import TYPE_CHECKING, Any, cast

import pytest
from live_support import (
    SYNTHETIC_PREFIX,
    Lab,
    WritesRefusedError,
    check,
    record,
    refusal_codes,
    require_writes,
    restoring,
    run_of,
    synthetic_name,
    write_data,
)
from pydantic import MISSING
from pyvelo.client import VcoOperationError
from pyvelo.client.engine_save import plan_configuration_document
from pyvelo.client.enterprise_reads import plan_enterprise_save
from pyvelo.client.enums.configuration import ConfigurationModuleName as Name
from pyvelo.client.object_reads import read_objects
from pyvelo.client.plan_send import (
    ConfigurationPlan,
    ModuleTarget,
    SavePlan,
    SaveResult,
    send_plan,
    send_save,
)
from pyvelo.client.schemas.enterprise import DeleteEnterpriseService
from pyvelo.engine.contracts import ModuleStep
from pyvelo.engine.document import named
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.engine.secrets import ENCRYPTED, reference
from secret_support import provider_of

if TYPE_CHECKING:
    from pyvelo.engine.secrets import SecretProvider

pytestmark = [pytest.mark.integration, pytest.mark.asyncio(loop_scope="session")]

PACE = 40
KEY = "link-password"
RADIUS_KEY = "radius-secret"
TACACS_KEY = "tacacs-secret"


@pytest.fixture(autouse=True)
def paced(vco_client: object, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vco_client, "_rate_limit", PACE)


def has_link(module: Any) -> bool:
    raw = module.raw_data
    networks = raw.get("networks") if is_dict(raw) else None
    return is_list(networks) and any(is_dict(link) for link in networks)


def link_document(raw: Json) -> dict[str, Any]:
    root = schema_of(MODULE_ROOTS["WAN"])
    document = cast("dict[str, Any]", named(root, raw, Scope("edge", "WAN")))
    networks = cast("list[Any]", document["networks"])
    index = next(i for i, link in enumerate(networks) if is_dict(link))
    networks[index]["password"] = reference(KEY)
    return document


def writes_in(planned: ConfigurationPlan | SavePlan) -> int:
    return sum(
        isinstance(step, ModuleStep) for each in planned.plan.rounds for step in each
    )


async def planned_wan(
    lab: Lab, target: ModuleTarget, document: Json, provider: SecretProvider
) -> ConfigurationPlan:
    planned = await plan_configuration_document(
        lab.client, target, {"WAN": document}, secrets=provider
    )
    check(not refusals(planned.plan.findings), "the WAN plan was refused")
    return planned


async def saved_wan(
    lab: Lab, target: ModuleTarget, document: Json, provider: SecretProvider
) -> tuple[ConfigurationPlan, SaveResult]:
    async def replan() -> ConfigurationPlan:
        return await planned_wan(lab, target, document, provider)

    planned = await replan()
    return planned, await send_plan(lab.client, target, planned, replan=replan)


def encrypted_in(value: object) -> bool:
    if isinstance(value, str):
        return value.startswith(ENCRYPTED)
    if is_dict(value):
        return any(encrypted_in(item) for item in value.values())
    if is_list(value):
        return any(encrypted_in(item) for item in value)
    return False


def check_decode_allowed(result: SaveResult) -> None:
    if result.failed is not None:
        error = result.failed[1]
        if isinstance(error, WritesRefusedError) and "decodeEnterpriseKey" in str(
            error
        ):
            raise DecodeRefusedError


def check_saved(result: SaveResult, label: str) -> None:
    failed = "nothing"
    if result.failed is not None:
        error = result.failed[1]
        codes = refusal_codes(error) if isinstance(error, VcoOperationError) else ""
        failed = f"{type(result.failed[0]).__name__} {type(error).__name__} {codes}"
        if isinstance(error, WritesRefusedError):
            failed += f" [{error}]"
    check(
        result.ok,
        f"{label}: the save did not end ok (failed {failed}, "
        f"{len(result.not_sent)} not sent, {len(result.lost)} lost)",
    )


@pytest.mark.live_write
async def test_a_wan_secret_reference_saves_then_plans_nothing(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    layout = await lab.pick_writable_edge(Name.WAN, has_link, "with a link")
    target = ModuleTarget(edge_id=layout.edge_id, enterprise_id=lab.enterprise_id)
    site = lab.edge_site(layout, Name.WAN)
    module = await site.read_present()
    document = link_document(cast("Json", module.raw_data))
    answers = {KEY: synthetic_name()}
    provider = provider_of(answers)
    async with restoring(site):
        planned = await planned_wan(lab, target, document, provider)
        check(writes_in(planned) == 1, f"the plan has {writes_in(planned)} writes")
        planned, result = await saved_wan(lab, target, document, provider)
        check_saved(result, "first save")
        answer = [encrypted_in(sent.answer) for sent in result.sent]
        record(capsys, f"L4: the write answer held {ENCRYPTED} text: {any(answer)}")
        stored = await site.read_present()
        record(
            capsys,
            f"L4: a read after the write held {ENCRYPTED} text: "
            f"{encrypted_in(stored.raw_data)}",
        )
        again = await planned_wan(lab, target, document, provider)
        check(not again.plan.rounds, "the same document plans a write after its save")
        fresh = await planned_wan(lab, target, document, provider_of(dict(answers)))
        check(not fresh.plan.rounds, "a second run plans a write after a fresh read")
        record(
            capsys,
            f"first save: {result.secrets.asks} asks, "
            f"{result.secrets.decrypts} decrypts",
        )


@pytest.mark.live_write
async def test_a_secret_changed_behind_the_run_is_a_change(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    layout = await lab.pick_writable_edge(Name.WAN, has_link, "with a link")
    target = ModuleTarget(edge_id=layout.edge_id, enterprise_id=lab.enterprise_id)
    site = lab.edge_site(layout, Name.WAN)
    module = await site.read_present()
    document = link_document(cast("Json", module.raw_data))
    answers = {KEY: synthetic_name()}
    provider = provider_of(answers)
    async with restoring(site):
        _, result = await saved_wan(lab, target, document, provider)
        check_saved(result, "first save")
        stored = await site.read_present()
        data = copy.deepcopy(cast("dict[str, Any]", stored.raw_data))
        link = next(
            link for link in data["networks"] if is_dict(link) and "password" in link
        )
        link["password"] = synthetic_name()
        await write_data(site, stored, data)
        behind = await planned_wan(lab, target, document, provider)
        check(writes_in(behind) == 1, f"the plan has {writes_in(behind)} writes")
        record(capsys, "a secret changed behind the run planned one write")


async def authentication_rows(lab: Lab) -> dict[str, Any]:
    rows = await read_objects(
        lab.client, lab.enterprise_id, ("services.radius", "services.tacacs")
    )
    return {
        f"{kind}:{row['name']}": row
        for kind, held in rows.items()
        for row in held
        if is_dict(row) and str(row.get("name", "")).startswith(SYNTHETIC_PREFIX)
    }


async def remove_made(lab: Lab) -> list[str]:
    left: list[str] = []
    enterprise = MISSING if lab.enterprise_id is None else lab.enterprise_id
    for family, object_id in sorted(run_of(lab.client).objects):
        try:
            if family != "service":
                left.append(f"a made {family} was left")
                continue
            _ = await lab.client.delete_enterprise_service(
                DeleteEnterpriseService(id_=object_id, enterprise_id=enterprise)
            )
        except Exception as exc:  # noqa: BLE001 (every cleanup step runs; the test fails on what is left)
            code = refusal_codes(exc) if isinstance(exc, VcoOperationError) else ""
            left.append(f"deleting a {family} failed ({type(exc).__name__} {code})")
    return left


def authentication_objects(radius: str, tacacs: str) -> Json:
    return {
        "services": {
            "radius": {
                radius: {
                    "data": {
                        "type": "Radius",
                        "primary": {
                            "server": "10.255.255.1",
                            "port": 1812,
                            "secret": reference(RADIUS_KEY),
                        },
                    }
                }
            },
            "tacacs": {
                tacacs: {
                    "data": {
                        "type": "Tacacs",
                        "sharedSecret": reference(TACACS_KEY),
                        "servers": [{"server": "10.255.255.2", "port": 49}],
                    }
                }
            },
        }
    }


async def planned_objects(
    lab: Lab, objects: Json, provider: SecretProvider
) -> SavePlan:
    planned = await plan_enterprise_save(
        lab.client, lab.enterprise_id, objects=objects, secrets=provider
    )
    check(not refusals(planned.plan.findings), "the objects plan was refused")
    return planned


class DecodeRefusedError(AssertionError):
    pass


@pytest.mark.live_write
@pytest.mark.xfail(
    raises=DecodeRefusedError,
    strict=True,
    reason="the live write guard refuses enterprise/decodeEnterpriseKey, which a save "
    "of a stored secret sends to confirm it",
)
async def test_radius_and_tacacs_with_references(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    require_writes(run_of(lab.client))
    check(
        not await authentication_rows(lab),
        "authentication rows named for the suite exist",
    )
    radius, tacacs = synthetic_name(), synthetic_name()
    objects = authentication_objects(radius, tacacs)
    answers = {RADIUS_KEY: synthetic_name(), TACACS_KEY: synthetic_name()}
    provider = provider_of(answers)
    left: list[str] = []
    try:
        planned = await planned_objects(lab, objects, provider)
        result = await send_save(lab.client, planned)
        check_decode_allowed(result)
        check_saved(result, "radius and tacacs")
        rows = await authentication_rows(lab)
        for key, row in rows.items():
            data = row.get("data")
            kind = data.get("type") if is_dict(data) else None
            record(
                capsys,
                f"{key.split(':')[0]} row stored: service type "
                f"{row.get('type')}, data type {kind}",
            )
        again = await planned_objects(lab, objects, provider)
        check(not again.plan.rounds, "the rows plan a write after their save")
        answers[RADIUS_KEY] = synthetic_name()
        answers[TACACS_KEY] = synthetic_name()
        changed = await planned_objects(lab, objects, provider)
        updates = sum(len(each) for each in changed.plan.rounds)
        check(updates == 2, f"changing both secrets planned {updates} steps")
        result = await send_save(lab.client, changed)
        check_saved(result, "secret change")
        settled = await planned_objects(lab, objects, provider)
        check(not settled.plan.rounds, "the rows plan a write after the change")
    finally:
        left = await remove_made(lab)
        remaining = await authentication_rows(lab)
        record(capsys, f"CLEANUP_FAILURES={len(left)} LEFT_NAMED={len(remaining)}")
    check(not left, "; ".join(left))
    check(not remaining, f"{len(remaining)} authentication row(s) are left")
