from __future__ import annotations

import json
import os
import re
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import pytest
from live_support import (
    SYNTHETIC_PREFIX,
    Lab,
    check,
    find_module,
    read_profile,
    record,
    refusal_codes,
    require_writes,
    restoring,
    run_of,
    synthetic_name,
)
from pydantic import MISSING
from pyvelo.client import VcoClient, VcoError, VcoOperationError
from pyvelo.client.enterprise_reads import plan_enterprise_save
from pyvelo.client.enums.configuration import ConfigurationModuleName as Name
from pyvelo.client.enums.enterprise import EnterpriseServiceType
from pyvelo.client.hub_reads import EDGE_HUB_REF, rows_named
from pyvelo.client.object_reads import read_objects
from pyvelo.client.plan_send import ModuleTarget, SavePlan, SaveResult, send_save
from pyvelo.client.schemas.configuration import DeleteConfiguration
from pyvelo.client.schemas.edge import (
    CreateEdge,
    DeleteEdge,
    DisableEdgeHub,
    EnableEdgeHub,
)
from pyvelo.client.schemas.enterprise import (
    DeleteEnterpriseNetworkSegment,
    DeleteEnterpriseService,
    DeleteObjectGroup,
    EdgeHubService,
    GetEnterpriseEdges,
    GetEnterpriseServices,
)
from pyvelo.client.schemas.profiles import GetEnterpriseConfigurations
from pyvelo.config.resolver import ResolverContext
from pyvelo.config.resolvers.license import LicenseResolver
from pyvelo.config.resolvers.segment import SegmentResolver
from pyvelo.core.enums import ModelNumber
from pyvelo.core.identity import LicenseSku
from pyvelo.engine.contracts import CallStep, CreateStep, ObjectStep
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import is_dict, is_list
from pyvelo.engine.objects import OBJECT_KINDS

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator

    from live_support import ObjectFamily
    from pyvelo.core.identity import SegmentIdentity
    from pyvelo.engine.emit import SaveStep
    from pyvelo.engine.json import Json

pytestmark = [pytest.mark.integration, pytest.mark.asyncio(loop_scope="session")]

PACE = 40

LICENSE_ENV = "PYVELO_IT_EDGE_LICENSE"
PROBE_NAME = f"{SYNTHETIC_PREFIX}hub-probe"
GLOBAL_SEGMENT_ID = 0
NOT_TWO_PROFILES = (
    "two profiles marked pyvelo-it-target are needed (one holds the hub role, "
    "the other the new edge); nothing was written"
)
LEFTOVER = (
    "something named for the suite is already there from an earlier run; "
    "nothing was written"
)


@pytest.fixture(autouse=True)
def paced(vco_client: object, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vco_client, "_rate_limit", PACE)


@dataclass(frozen=True)
class Setup:
    holder: int
    home: int
    license_id: int
    module_id: int
    segment_object_id: int


def _global_segment(segments: list[SegmentIdentity]) -> SegmentIdentity:
    found = [segment for segment in segments if segment.segment_id == GLOBAL_SEGMENT_ID]
    check(len(found) == 1, "the enterprise has no single global segment")
    return found[0]


def _answer(error: BaseException) -> tuple[str, str]:
    if isinstance(error, VcoOperationError):
        code = refusal_codes(error) if error.code is None else str(error.code)
        return code, re.sub(r"\d+", "#", error.error)
    return type(error).__name__, ""


async def _named_here(lab: Lab) -> list[str]:
    request = GetEnterpriseEdges()
    profiles = GetEnterpriseConfigurations()
    if lab.enterprise_id is not None:
        request.enterprise_id = lab.enterprise_id
        profiles.enterprise_id = lab.enterprise_id
    edges = await lab.client.get_enterprise_edges(request)
    names: list[object] = [e.name for e in edges]
    names += [p.name for p in await lab.client.get_enterprise_configurations(profiles)]
    rows = await read_objects(lab.client, lab.enterprise_id, OBJECT_KINDS)
    names += [row.get("name") for held in rows.values() for row in held if is_dict(row)]
    return [n for n in names if isinstance(n, str) and n.startswith(SYNTHETIC_PREFIX)]


async def _setup(lab: Lab) -> Setup:
    require_writes(run_of(lab.client))
    license_sku = os.environ.get(LICENSE_ENV, "").strip()
    if not license_sku:
        pytest.skip(f"{LICENSE_ENV} not set: the SKU of the Edge license to use")
    targets = [entry.profile_id for entry in lab.profiles if entry.target]
    if len(targets) < 2:
        pytest.skip(NOT_TWO_PROFILES)
    check(not await _named_here(lab), LEFTOVER)
    context = ResolverContext(enterprise_id=lab.enterprise_id)
    licenses = LicenseResolver(lab.client)
    await licenses.load(context)
    license_id = (await licenses.resolve_key(LicenseSku(license_sku))).id
    segments = SegmentResolver(lab.client)
    await segments.load(context)
    segment = _global_segment(list(segments.identities()))
    settings = find_module(
        await read_profile(lab.client, targets[0], lab.enterprise_id),
        Name.DEVICE_SETTINGS,
    )
    check(settings is not None, "the marked profile has no device settings module")
    assert settings is not None
    return Setup(
        targets[0],
        targets[1],
        license_id,
        settings.id_,
        segment.object_id,
    )


def _enable_request(
    enterprise_id: int | None, setup: Setup, edge_id: int
) -> EnableEdgeHub:
    request = EnableEdgeHub(
        id_=edge_id,
        configuration_id=setup.holder,
        module_id=setup.module_id,
        segment_object_id=setup.segment_object_id,
    )
    if enterprise_id is not None:
        request.enterprise_id = enterprise_id
    return request


async def _ask(writer: VcoClient, request: EnableEdgeHub) -> tuple[str, str]:
    try:
        _ = await writer.enable_edge_hub(request)
    except VcoError as exc:
        code, message = _answer(exc)
        return f"no: {code}", message
    return "yes", ""


async def _clean_up(
    writer: VcoClient,
    enterprise_id: int | None,
    edge_id: int | None,
    enabled: EnableEdgeHub | None,
) -> list[str]:
    left: list[str] = []
    if enabled is not None:
        disable = DisableEdgeHub(
            id_=enabled.id_,
            configuration_id=enabled.configuration_id,
            module_id=enabled.module_id,
            segment_object_id=enabled.segment_object_id,
            enterprise_id=enabled.enterprise_id,
        )
        try:
            await writer.disable_edge_hub(disable)
        except Exception as exc:  # noqa: BLE001 (every cleanup step runs; the test fails on what is left)
            left.append(f"disabling the hub failed ({type(exc).__name__})")
    if edge_id is not None:
        delete = DeleteEdge(id_=edge_id)
        if enterprise_id is not None:
            delete.enterprise_id = enterprise_id
        try:
            await writer.delete_edge(delete)
        except Exception as exc:  # noqa: BLE001 (as above)
            left.append(f"deleting the edge failed ({type(exc).__name__})")
    return left


@pytest.mark.live_write
async def test_a_created_edge_never_activated_takes_a_hub_role(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    setup = await _setup(lab)
    creation = CreateEdge(
        configuration_id=setup.home,
        name=PROBE_NAME,
        model_number=ModelNumber.VIRTUAL,
        edge_license_id=setup.license_id,
    )
    if lab.enterprise_id is not None:
        creation.enterprise_id = lab.enterprise_id
    edge_id: int | None = None
    enabled: EnableEdgeHub | None = None
    left: list[str] = []
    answer = "no: not asked"
    writer = lab.client
    try:
        edge_id = (await writer.create_edge(creation)).id_
        enabled = _enable_request(lab.enterprise_id, setup, edge_id)
        answer, message = await _ask(writer, enabled)
        record(capsys, f"HUB_ROLE_REFUSAL_MESSAGE={message}")
    finally:
        left = await _clean_up(writer, lab.enterprise_id, edge_id, enabled)
        remaining = len(await _named_here(lab))
        record(capsys, f"HUB_ROLE_CLEANUP_FAILURES={'; '.join(left) or 'none'}")
        record(capsys, f"HUB_ROLE_LEFT_NAMED_FOR_THE_SUITE={remaining}")
    record(capsys, f"HUB_ROLE_ON_NEW_EDGE={answer}")
    check(not left, "; ".join(left))
    check(not remaining, "the cleanup left something named for the suite")


SEGMENT_ENV = "PYVELO_IT_SEGMENT"
HUB_ON_NEW_EDGE_ENV = "PYVELO_IT_HUB_ON_NEW_EDGE"
SERVERS: dict[str, Json] = {"isPrivate": False, "ipv4Servers": ["192.0.2.53"]}
ADDRESSES: list[Json] = [
    {"ip": "192.0.2.0", "mask": "255.255.255.0", "rule_type": "netmask"}
]
NEW_SEGMENT: dict[str, Json] = {"type": "REGULAR"}
RULE_PORT = 65013

type Documents = dict[ModuleTarget, dict[str, Json]]


@dataclass(frozen=True)
class Targets:
    first: int
    second: int
    enterprise_id: int | None
    global_segment: SegmentIdentity

    def target(self, profile_id: int) -> ModuleTarget:
        return ModuleTarget(profile_id=profile_id, enterprise_id=self.enterprise_id)


@dataclass(frozen=True)
class Hub:
    edge_id: int
    logical_id: str
    name: str


async def _segments(lab: Lab) -> list[SegmentIdentity]:
    resolver = SegmentResolver(lab.client)
    await resolver.load(ResolverContext(enterprise_id=lab.enterprise_id))
    return list(resolver.identities())


async def _targets(lab: Lab) -> Targets:
    require_writes(run_of(lab.client))
    marked = [entry.profile_id for entry in lab.profiles if entry.target]
    if len(marked) < 2:
        pytest.skip(NOT_TWO_PROFILES)
    check(not await _named_here(lab), LEFTOVER)
    return Targets(
        marked[0],
        marked[1],
        lab.enterprise_id,
        _global_segment(await _segments(lab)),
    )


def _rules(planned: SavePlan) -> str:
    return ", ".join(sorted({f.rule for f in refusals(planned.plan.findings)}))


async def _plan(
    lab: Lab,
    *,
    objects: Json | None = None,
    creates: Json | None = None,
    configurations: Documents | None = None,
) -> SavePlan:
    planned = await plan_enterprise_save(
        lab.client,
        lab.enterprise_id,
        objects=objects,
        creates=creates,
        configurations=configurations or {},
    )
    check(not refusals(planned.plan.findings), f"the plan refused: {_rules(planned)}")
    return planned


def _failure(step: SaveStep, error: BaseException) -> str:
    codes = refusal_codes(error) if isinstance(error, VcoOperationError) else ""
    return f"{type(error).__name__} at {_step(step)} ({codes or 'no code'})"


async def _save(lab: Lab, planned: SavePlan) -> SaveResult:
    result = await send_save(lab.client, planned)
    failed = "" if result.failed is None else _failure(*result.failed)
    check(
        result.ok,
        f"the save did not end ok: failed {failed or 'nothing'}, "
        f"{len(result.not_sent)} step(s) not sent, {len(result.lost)} unit(s) "
        f"with a lost edit, {len(result.stale)} stale, refusals "
        f"{', '.join(f.rule for f in refusals(result.findings)) or 'none'}",
    )
    return result


async def _rounds(
    lab: Lab,
    *,
    objects: Json | None = None,
    creates: Json | None = None,
    configurations: Documents | None = None,
) -> int:
    planned = await _plan(
        lab, objects=objects, creates=creates, configurations=configurations
    )
    return len(planned.plan.rounds)


def _step(step: SaveStep) -> str:
    if isinstance(step, ObjectStep | CreateStep):
        return f"{step.kind} {step.op}"
    if isinstance(step, CallStep):
        return "enable" if step.enable else "disable"
    return step.module


def _shape(planned: SavePlan) -> list[list[str]]:
    return [sorted(_step(step) for step in each) for each in planned.plan.rounds]


def _round_of(planned: SavePlan, wanted: str) -> list[int]:
    return [at for at, each in enumerate(_shape(planned)) if wanted in each]


def _provider(segment: str, service: str) -> dict[str, Json]:
    provider: Json = {"dns": {"primary_provider": {"service": service}}}
    return {"deviceSettings": {"segments": {segment: provider}}}


def _enterprise(lab: Lab) -> int | MISSING:
    return MISSING if lab.enterprise_id is None else lab.enterprise_id


def _why(error: BaseException) -> str:
    if isinstance(error, VcoOperationError):
        return f"{type(error).__name__} {error.code} {error.operation}"
    return type(error).__name__


async def _remove_made(lab: Lab) -> list[str]:
    run = run_of(lab.client)
    left: list[str] = []
    enterprise = _enterprise(lab)
    for edge_id in sorted(run.edges):
        try:
            await lab.client.delete_edge(
                DeleteEdge(id_=edge_id, enterprise_id=enterprise)
            )
        except Exception as exc:  # noqa: BLE001 (every cleanup step runs; the test fails on what is left)
            left.append(f"deleting an edge failed ({_why(exc)})")
    for family, object_id in sorted(run.objects):
        try:
            await _delete_object(lab, family, object_id)
        except Exception as exc:  # noqa: BLE001 (as above)
            left.append(f"deleting a {family} failed ({_why(exc)})")
    for profile_id in sorted(run.profiles):
        try:
            _ = await lab.client.delete_enterprise_profile(
                DeleteConfiguration(id_=profile_id, enterprise_id=enterprise)
            )
        except Exception as exc:  # noqa: BLE001 (as above)
            left.append(f"deleting a profile failed ({_why(exc)})")
    return left


async def _delete_object(lab: Lab, family: ObjectFamily, object_id: int) -> None:
    enterprise = _enterprise(lab)
    if family == "service":
        _ = await lab.client.delete_enterprise_service(
            DeleteEnterpriseService(id_=object_id, enterprise_id=enterprise)
        )
    elif family == "object_group":
        _ = await lab.client.delete_object_group(
            DeleteObjectGroup(id_=object_id, enterprise_id=enterprise)
        )
    else:
        _ = await lab.client.delete_enterprise_network_segment(
            DeleteEnterpriseNetworkSegment(id_=object_id, enterprise_id=enterprise)
        )


async def _cleaned_up(
    lab: Lab, capsys: pytest.CaptureFixture[str], left: list[str]
) -> int:
    remaining = len(await _named_here(lab))
    record(capsys, f"CLEANUP_FAILURES={'; '.join(left) or 'none'}")
    record(capsys, f"LEFT_NAMED_FOR_THE_SUITE={remaining}")
    return remaining


def _left_as_found(left: list[str], remaining: int) -> None:
    check(not left, "; ".join(left))
    check(not remaining, f"{remaining} thing(s) named for the suite are left")


async def _rows_named(lab: Lab, kind: str) -> dict[str, dict[str, Any]]:
    rows = (await read_objects(lab.client, lab.enterprise_id, (kind,)))[kind]
    return {
        str(row["name"]): dict(row)
        for row in rows
        if is_dict(row) and str(row.get("name", "")).startswith(SYNTHETIC_PREFIX)
    }


@pytest.mark.live_write
async def test_a_dns_service_is_created_and_named_by_a_profile_in_one_document(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    targets = await _targets(lab)
    name = synthetic_name()
    objects: Json = {"services": {"dns": {name: dict(SERVERS)}}}
    configurations: Documents = {
        targets.target(targets.first): _provider(targets.global_segment.name, name)
    }
    left: list[str] = []
    try:
        async with restoring(lab.profile_site(targets.first, Name.DEVICE_SETTINGS)):
            planned = await _plan(lab, objects=objects, configurations=configurations)
            check(
                _shape(planned) == [["services.dns insert"], ["deviceSettings"]],
                f"the rounds are {_shape(planned)}",
            )
            _ = await _save(lab, planned)
            check(
                not await _rounds(lab, objects=objects, configurations=configurations),
                "the document plans rounds after its save",
            )
            check(
                not await _rounds(lab, configurations=configurations),
                "the profile alone plans rounds after a fresh read",
            )
    finally:
        left = await _remove_made(lab)
        remaining = await _cleaned_up(lab, capsys, left)
    _left_as_found(left, remaining)


@pytest.mark.live_write
async def test_two_dns_services_swap_names(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    _ = await _targets(lab)
    first, second = synthetic_name(), synthetic_name()
    made: Json = {"services": {"dns": {first: dict(SERVERS), second: dict(SERVERS)}}}
    left: list[str] = []
    try:
        _ = await _save(lab, await _plan(lab, objects=made))
        rows = await _rows_named(lab, "services.dns")
        logical = {name: rows[name]["logicalId"] for name in (first, second)}
        swap: Json = {
            "services": {
                "dns": {
                    first: {"logicalId": logical[second]},
                    second: {"logicalId": logical[first]},
                }
            }
        }
        result = await _save(lab, await _plan(lab, objects=swap))
        updates = [
            s
            for s in result.sent
            if isinstance(s.step, ObjectStep) and s.step.op == "update"
        ]
        check(len(updates) == 3, f"the swap sent {len(updates)} update(s)")
        check(not await _rounds(lab, objects=swap), "the swap plans rounds after it")
        rows = await _rows_named(lab, "services.dns")
        check(
            rows[first]["logicalId"] == logical[second]
            and rows[second]["logicalId"] == logical[first],
            "the logical IDs did not stay with the services",
        )
        gone: Json = {
            "services": {"dns": {first: {"_op": "delete"}, second: {"_op": "delete"}}}
        }
        _ = await _save(lab, await _plan(lab, objects=gone))
    finally:
        left = await _remove_made(lab)
        remaining = await _cleaned_up(lab, capsys, left)
    _left_as_found(left, remaining)


def _rule(segment: str, name: str, body: Json) -> dict[str, Json]:
    return {"firewall": {"segments": {segment: {"outbound": {name: body}}}}}


@pytest.mark.live_write
async def test_an_address_group_named_by_a_firewall_rule_is_created_and_removed_with_it(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    targets = await _targets(lab)
    group, rule = synthetic_name(), synthetic_name()
    segment = targets.global_segment.name
    target = targets.target(targets.first)
    body: Json = {
        "match": {
            "proto": 6,
            "dport_low": RULE_PORT,
            "dport_high": RULE_PORT,
            "destination_address_group": group,
        },
        "action": {"allow_or_deny": "allow"},
    }
    objects: Json = {"object_groups": {"address": {group: {"data": list(ADDRESSES)}}}}
    removed: Json = {"object_groups": {"address": {group: {"_op": "delete"}}}}
    gone: Documents = {target: _rule(segment, rule, {"_op": "delete"})}
    left: list[str] = []
    try:
        async with restoring(lab.profile_site(targets.first, Name.FIREWALL)):
            added = {target: _rule(segment, rule, body)}
            planned = await _plan(lab, objects=objects, configurations=added)
            inserted = _round_of(planned, "object_groups.address insert")
            written = _round_of(planned, "firewall")
            check(
                bool(inserted) and bool(written) and max(inserted) < min(written),
                f"the rounds are {_shape(planned)}",
            )
            _ = await _save(lab, planned)
            check(
                not await _rounds(lab, objects=objects, configurations=added),
                "the document plans rounds after its save",
            )
            planned = await _plan(lab, objects=removed, configurations=gone)
            deleted = _round_of(planned, "object_groups.address delete")
            written = _round_of(planned, "firewall")
            check(
                bool(deleted) and bool(written) and max(written) < min(deleted),
                f"the rounds are {_shape(planned)}",
            )
            _ = await _save(lab, planned)
            check(
                not await _rounds(lab, objects=removed, configurations=gone),
                "the removal plans rounds after its save",
            )
    finally:
        left = await _remove_made(lab)
        remaining = await _cleaned_up(lab, capsys, left)
    _left_as_found(left, remaining)


@pytest.mark.live_write
async def test_a_segment_is_created_renamed_and_deleted_each_on_its_own(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    _ = await _targets(lab)
    first, second = synthetic_name(), synthetic_name()
    made: Json = {"segments": {first: dict(NEW_SEGMENT)}}
    renamed: Json = {"segments": {second: {"_was": [first]}}}
    held: Json = {"segments": {second: dict(NEW_SEGMENT)}}
    gone: Json = {"segments": {second: {"_op": "delete"}}}
    left: list[str] = []
    try:
        _ = await _save(lab, await _plan(lab, objects=made))
        check(not await _rounds(lab, objects=made), "the insert plans rounds after it")
        number = (await _rows_named(lab, "segments"))[first]["data"]["segmentId"]
        _ = await _save(lab, await _plan(lab, objects=renamed))
        check(not await _rounds(lab, objects=held), "the rename plans rounds after it")
        after = (await _rows_named(lab, "segments"))[second]["data"]["segmentId"]
        check(after == number, "the rename changed the segment number")
        _ = await _save(lab, await _plan(lab, objects=gone))
        check(not await _rounds(lab, objects=gone), "the delete plans rounds after it")
    finally:
        left = await _remove_made(lab)
        remaining = await _cleaned_up(lab, capsys, left)
    _left_as_found(left, remaining)


def _license() -> str:
    sku = os.environ.get(LICENSE_ENV, "").strip()
    if not sku:
        pytest.skip(f"{LICENSE_ENV} not set: the SKU of the Edge license to use")
    return sku


def _new_edge(
    profile: str, license_sku: str, model: str = ModelNumber.VIRTUAL.value
) -> dict[str, Json]:
    return {"profile": profile, "model": model, "license": license_sku}


async def _models(lab: Lab, profile_id: int) -> set[str]:
    settings = find_module(
        await read_profile(lab.client, profile_id, lab.enterprise_id),
        Name.DEVICE_SETTINGS,
    )
    data = None if settings is None else settings.raw_data
    held = data.get("models") if is_dict(data) else None
    return set(held) if is_dict(held) else set()


async def _shared_model(lab: Lab, targets: Targets) -> str:
    shared = (await _models(lab, targets.first)) & (await _models(lab, targets.second))
    known = sorted(shared & {model.value for model in ModelNumber})
    check(
        bool(known),
        "the two marked profiles have no edge model section in common; nothing "
        "was written; a device settings write of a profile needs a section for the "
        "model of each edge on it",
    )
    virtual = ModelNumber.VIRTUAL.value
    return virtual if virtual in known else known[0]


@pytest.mark.live_write
async def test_a_profile_and_an_edge_on_it_are_created_then_deleted_in_one_document(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    _ = await _targets(lab)
    license_sku = _license()
    profile, edge = synthetic_name(), synthetic_name()
    creates: Json = {
        "profiles": {profile: {}},
        "edges": {edge: _new_edge(profile, license_sku)},
    }
    gone: Json = {
        "profiles": {profile: {"_op": "delete"}},
        "edges": {edge: {"_op": "delete"}},
    }
    left: list[str] = []
    try:
        planned = await _plan(lab, creates=creates)
        check(
            _shape(planned) == [["profile create"], ["edge create"]],
            f"the rounds are {_shape(planned)}",
        )
        _ = await _save(lab, planned)
        record(
            capsys,
            f"CREATES_ROUNDS_AFTER_SAVE={await _rounds(lab, creates=creates)}",
        )
        planned = await _plan(lab, creates=gone)
        check(
            _shape(planned) == [["edge delete"], ["profile delete"]],
            f"the rounds are {_shape(planned)}",
        )
        _ = await _save(lab, planned)
    finally:
        left = await _remove_made(lab)
        remaining = await _cleaned_up(lab, capsys, left)
    _left_as_found(left, remaining)


@dataclass(frozen=True)
class Guest:
    segment: SegmentIdentity
    held: bool


def _guest_hub(guest: Guest, hub: str, name: str, *, add: bool) -> dict[str, Json]:
    entry: Json = {"name": name, "type": "edgeHub"}
    if add:
        entry = {"_op": "add", **entry}
    vpn: Json = {
        "enabled": True,
        "hub_edges": {"enabled": True, "vpn_hubs": {hub: entry}},
    }
    body: Json = {"_op": "add", "vpn": vpn} if add and not guest.held else {"vpn": vpn}
    return {"deviceSettings": {"segments": {guest.segment.name: body}}}


def _guest_gone(guest: Guest, hub: str) -> dict[str, Json]:
    body: Json = {"_op": "delete"}
    if guest.held:
        dropped: Json = {"_op": "delete"}
        body = {
            "vpn": {
                "enabled": False,
                "hub_edges": {"enabled": False, "vpn_hubs": {hub: dropped}},
            }
        }
    return {"deviceSettings": {"segments": {guest.segment.name: body}}}


async def _segment_entry(lab: Lab, profile_id: int, number: int) -> Json:
    settings = find_module(
        await read_profile(lab.client, profile_id, lab.enterprise_id),
        Name.DEVICE_SETTINGS,
    )
    data = None if settings is None else settings.raw_data
    entries = data.get("segments") if is_dict(data) else None
    found = [
        entry
        for entry in (entries if is_list(entries) else [])
        if is_dict(entry)
        and is_dict(held := entry.get("segment"))
        and held.get("segmentId") == number
    ]
    return found[0] if found else None


def _without_hubs(entry: Json) -> bool:
    vpn = entry.get("vpn") if is_dict(entry) else None
    hubs = vpn.get("edgeToEdgeHub") if is_dict(vpn) else None
    return (
        is_dict(vpn)
        and not vpn.get("enabled")
        and is_dict(hubs)
        and not hubs.get("enabled")
        and not hubs.get("vpnHubs")
    )


async def _guest(lab: Lab, targets: Targets) -> Guest:
    name = os.environ.get(SEGMENT_ENV, "").strip()
    if not name:
        pytest.skip(
            f"{SEGMENT_ENV} not set: an enterprise segment both profiles hold with "
            "VPN off, or neither holds"
        )
    found = [s for s in await _segments(lab) if s.name == name]
    check(len(found) == 1, f"{SEGMENT_ENV} names no single segment of the enterprise")
    entries = [
        await _segment_entry(lab, profile_id, found[0].segment_id)
        for profile_id in (targets.first, targets.second)
    ]
    check(
        all(entry is None for entry in entries)
        or all(_without_hubs(entry) for entry in entries),
        f"the segment {SEGMENT_ENV} names is held by one marked profile only, or "
        "with VPN or a hub list on; nothing was written; name a segment both "
        "profiles hold with VPN off, or neither holds",
    )
    return Guest(found[0], held=entries[0] is not None)


async def _hubs(lab: Lab, targets: Targets) -> tuple[Hub, Hub]:
    on: dict[int, int] = {}
    for layout in lab.targets:
        _ = on.setdefault(layout.profile_id, layout.edge_id)
    if targets.first not in on or targets.second not in on:
        pytest.skip("each of the two marked profiles needs a marked edge on it")
    request = GetEnterpriseEdges()
    if lab.enterprise_id is not None:
        request.enterprise_id = lab.enterprise_id
    listed = {e.id_: e for e in await lab.client.get_enterprise_edges(request)}
    hubs: list[Hub] = []
    for profile_id in (targets.first, targets.second):
        edge = listed[on[profile_id]]
        check(
            isinstance(edge.name, str) and edge.logical_id is not None,
            "a marked edge has no name or logical ID",
        )
        hubs.append(Hub(on[profile_id], str(edge.logical_id), str(edge.name)))
    return hubs[0], hubs[1]


async def _disable_all(
    lab: Lab, pairs: list[tuple[int, int]], guest: Guest
) -> list[str]:
    left: list[str] = []
    modules = run_of(lab.client).target_profiles
    for profile_id, edge_id in pairs:
        request = DisableEdgeHub(
            id_=edge_id,
            configuration_id=profile_id,
            module_id=modules[profile_id],
            segment_object_id=guest.segment.object_id,
        )
        if lab.enterprise_id is not None:
            request.enterprise_id = lab.enterprise_id
        try:
            await lab.client.disable_edge_hub(request)
        except Exception as exc:  # noqa: BLE001 (every cleanup step runs; the restore checks the rest)
            left.append(f"disabling a hub failed ({type(exc).__name__})")
    return left


def _check_removal(planned: SavePlan) -> None:
    disables = _round_of(planned, "disable")
    settings = _round_of(planned, "deviceSettings")
    check(
        bool(disables) and bool(settings) and max(disables) < min(settings),
        f"the rounds are {_shape(planned)}",
    )


@asynccontextmanager
async def _profiles_held(lab: Lab, targets: Targets) -> AsyncGenerator[None]:
    async with AsyncExitStack() as stack:
        for profile_id in (targets.first, targets.second):
            for name in (Name.DEVICE_SETTINGS, Name.QOS, Name.FIREWALL):
                _ = await stack.enter_async_context(
                    restoring(lab.profile_site(profile_id, name))
                )
        yield


@pytest.mark.live_write
async def test_two_profiles_each_take_the_others_edge_as_hub_of_a_segment_in_one_save(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    targets = await _targets(lab)
    guest = await _guest(lab, targets)
    first_hub, second_hub = await _hubs(lab, targets)
    first, second = targets.target(targets.first), targets.target(targets.second)
    pairs = [(targets.first, second_hub.edge_id), (targets.second, first_hub.edge_id)]

    def documents(*, add: bool) -> Documents:
        return {
            first: _guest_hub(guest, second_hub.logical_id, second_hub.name, add=add),
            second: _guest_hub(guest, first_hub.logical_id, first_hub.name, add=add),
        }

    gone: Documents = {
        first: _guest_gone(guest, second_hub.logical_id),
        second: _guest_gone(guest, first_hub.logical_id),
    }
    removed = False
    left: list[str] = []
    try:
        async with _profiles_held(lab, targets):
            try:
                planned = await _plan(lab, configurations=documents(add=True))
                shape = _shape(planned)
                check(
                    shape[-2:]
                    == [["enable", "enable"], ["deviceSettings", "deviceSettings"]],
                    f"the rounds are {shape}",
                )
                _ = await _save(lab, planned)
                held = documents(add=False)
                check(
                    not await _rounds(lab, configurations=held),
                    "the cycle plans rounds",
                )
                for target in (first, second):
                    check(
                        not await _rounds(lab, configurations={target: held[target]}),
                        "a profile alone plans rounds after a fresh read",
                    )
                planned = await _plan(lab, configurations=gone)
                _check_removal(planned)
                _ = await _save(lab, planned)
                removed = True
            finally:
                if not removed:
                    left = await _disable_all(lab, pairs, guest)
    finally:
        left += await _remove_made(lab)
        remaining = await _cleaned_up(lab, capsys, left)
    _left_as_found(left, remaining)


@pytest.mark.live_write
async def test_two_edges_created_in_the_save_each_take_a_hub_role_of_the_other_profile(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    if os.environ.get(HUB_ON_NEW_EDGE_ENV, "").strip() != "yes":
        pytest.skip(
            f"{HUB_ON_NEW_EDGE_ENV} is not yes: the hub-role probe did not say that "
            "an edge never activated takes a hub role"
        )
    targets = await _targets(lab)
    guest = await _guest(lab, targets)
    license_sku = _license()
    request = GetEnterpriseConfigurations()
    if lab.enterprise_id is not None:
        request.enterprise_id = lab.enterprise_id
    names = {
        p.id_: str(p.name)
        for p in await lab.client.get_enterprise_configurations(request)
    }
    model = await _shared_model(lab, targets)
    first_edge, second_edge = synthetic_name(), synthetic_name()
    creates: Json = {
        "edges": {
            first_edge: _new_edge(names[targets.first], license_sku, model),
            second_edge: _new_edge(names[targets.second], license_sku, model),
        }
    }
    first, second = targets.target(targets.first), targets.target(targets.second)

    def documents(*, add: bool) -> Documents:
        return {
            first: _guest_hub(guest, second_edge, second_edge, add=add),
            second: _guest_hub(guest, first_edge, first_edge, add=add),
        }

    gone: Documents = {
        first: _guest_gone(guest, second_edge),
        second: _guest_gone(guest, first_edge),
    }
    dropped: Json = {
        "edges": {first_edge: {"_op": "delete"}, second_edge: {"_op": "delete"}}
    }
    removed = False
    left: list[str] = []
    try:
        async with _profiles_held(lab, targets):
            try:
                planned = await _plan(
                    lab, creates=creates, configurations=documents(add=True)
                )
                shape = _shape(planned)
                check(
                    len(shape) == 3
                    and shape[0].count("edge create") == 2
                    and shape[1] == ["enable", "enable"]
                    and shape[2] == ["deviceSettings", "deviceSettings"],
                    f"the rounds are {shape}",
                )
                _ = await _save(lab, planned)
                check(
                    not await _rounds(
                        lab, creates=creates, configurations=documents(add=False)
                    ),
                    "the cycle plans rounds after its save",
                )
                planned = await _plan(lab, creates=dropped, configurations=gone)
                _check_removal(planned)
                deletes = _round_of(planned, "edge delete")
                check(
                    bool(deletes)
                    and max(_round_of(planned, "deviceSettings")) < min(deletes),
                    f"the rounds are {_shape(planned)}",
                )
                _ = await _save(lab, planned)
                removed = True
            finally:
                if not removed:
                    made = sorted(run_of(lab.client).edges)
                    pairs = [
                        (p, e) for p in (targets.first, targets.second) for e in made
                    ]
                    left = await _disable_all(lab, pairs, guest)
                    left += await _remove_made(lab)
    finally:
        left += await _remove_made(lab)
        remaining = await _cleaned_up(lab, capsys, left)
    _left_as_found(left, remaining)


async def _profile_names(lab: Lab) -> dict[object, str]:
    request = GetEnterpriseConfigurations()
    if lab.enterprise_id is not None:
        request.enterprise_id = lab.enterprise_id
    return {
        p.id_: str(p.name)
        for p in await lab.client.get_enterprise_configurations(request)
    }


async def _home_model(lab: Lab, profile_id: int) -> str:
    known = sorted((await _models(lab, profile_id)) & {m.value for m in ModelNumber})
    check(
        bool(known),
        "the first marked profile has no edge model section; nothing was written",
    )
    virtual = ModelNumber.VIRTUAL.value
    return virtual if virtual in known else known[0]


async def _logical_id(lab: Lab, edge_id: int) -> str:
    request = GetEnterpriseEdges()
    if lab.enterprise_id is not None:
        request.enterprise_id = lab.enterprise_id
    found = [
        e for e in await lab.client.get_enterprise_edges(request) if e.id_ == edge_id
    ]
    check(
        len(found) == 1 and found[0].logical_id is not None,
        "the created edge has no logical ID",
    )
    return str(found[0].logical_id)


async def _names_edge(lab: Lab, profile_id: int, logical_id: str) -> tuple[bool, bool]:
    settings = find_module(
        await read_profile(lab.client, profile_id, lab.enterprise_id),
        Name.DEVICE_SETTINGS,
    )
    check(settings is not None, "the marked profile has no device settings module")
    assert settings is not None
    named = [
        row
        for row in rows_named(settings.raw_refs, EDGE_HUB_REF)
        if is_dict(held := row.get("data")) and held.get("logicalId") == logical_id
    ]
    return logical_id in json.dumps(settings.raw_data, default=str), bool(named)


async def _hub_services(lab: Lab, logical_id: str) -> int:
    request = GetEnterpriseServices(type_=EnterpriseServiceType.EDGE_HUB)
    if lab.enterprise_id is not None:
        request.enterprise_id = lab.enterprise_id
    services = await lab.client.get_enterprise_services(request)
    return sum(
        1
        for s in services
        if isinstance(s, EdgeHubService) and str(s.data.logical_id) == logical_id
    )


async def _save_refuses_the_delete(lab: Lab, edge: str, profile_id: int) -> str:
    planned = await _plan(lab, creates={"edges": {edge: {"_op": "delete"}}})
    result = await send_save(lab.client, planned)
    found = refusals(result.findings)
    users = [
        u
        for f in found
        if is_dict(f.data) and is_list(held := f.data.get("users"))
        for u in held
    ]
    check(
        not result.ok
        and not result.sent
        and [f.rule for f in found] == ["edge_used_as_hub"]
        and any(is_dict(u) and u.get("id") == profile_id for u in users),
        f"the save did not refuse the delete naming the profile: "
        f"{', '.join(f.rule for f in found) or 'no refusal'}",
    )
    return found[0].rule


async def _delete_alone(
    lab: Lab, edge_id: int, profile_id: int, logical_id: str
) -> tuple[str, str]:
    try:
        _ = await lab.client.delete_edge(
            DeleteEdge(id_=edge_id, enterprise_id=_enterprise(lab))
        )
    except VcoError as exc:
        return f"refused: {_why(exc)}", "not read"
    in_data, in_refs = await _names_edge(lab, profile_id, logical_id)
    services = await _hub_services(lab, logical_id)
    return "accepted", (
        f"data names it: {in_data}, refs name it: {in_refs}, "
        f"hub services for it: {services}"
    )


@pytest.mark.live_write
async def test_a_save_refuses_deleting_an_edge_another_profile_names_as_hub_and_the_vco_leaves_it_named(  # noqa: E501 (a test's name)
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    targets = await _targets(lab)
    guest = await _guest(lab, targets)
    license_sku = _license()
    names = await _profile_names(lab)
    model = await _home_model(lab, targets.first)
    edge = synthetic_name()
    creates: Json = {
        "edges": {edge: _new_edge(names[targets.first], license_sku, model)}
    }
    first, second = targets.target(targets.first), targets.target(targets.second)
    documents: Documents = {
        first: {"deviceSettings": {}},
        second: _guest_hub(guest, edge, edge, add=True),
    }
    run = run_of(lab.client)
    answer = "not asked"
    after = "not read"
    logical_id = ""
    left: list[str] = []
    try:
        async with AsyncExitStack() as stack:
            for profile_id in (targets.first, targets.second):
                site = lab.profile_site(profile_id, Name.DEVICE_SETTINGS)
                _ = await stack.enter_async_context(restoring(site))
            try:
                planned = await _plan(lab, creates=creates, configurations=documents)
                check(
                    _shape(planned)
                    == [["edge create"], ["enable"], ["deviceSettings"]],
                    f"the rounds are {_shape(planned)}",
                )
                _ = await _save(lab, planned)
                check(len(run.edges) == 1, "the save did not create one edge")
                made = next(iter(run.edges))
                logical_id = await _logical_id(lab, made)
                record(
                    capsys,
                    f"EDGE_HUB_SERVICES_BEFORE={await _hub_services(lab, logical_id)}",
                )
                in_data, in_refs = await _names_edge(lab, targets.second, logical_id)
                check(
                    in_data and in_refs,
                    "the second profile does not name the edge as hub",
                )
                refused = await _save_refuses_the_delete(lab, edge, targets.second)
                record(capsys, f"EDGE_HUB_SAVE_DELETE=refused: {refused}")
                answer, after = await _delete_alone(
                    lab, made, targets.second, logical_id
                )
            finally:
                pairs = [(targets.second, e) for e in sorted(run.edges)]
                left = await _disable_all(lab, pairs, guest)
    finally:
        left += await _remove_made(lab)
        remaining = await _cleaned_up(lab, capsys, left)
    record(capsys, f"EDGE_HUB_DELETE={answer}")
    if logical_id:
        services = await _hub_services(lab, logical_id)
        record(capsys, f"EDGE_HUB_SERVICES_AFTER_CLEANUP={services}")
    record(capsys, f"EDGE_HUB_DELETE_SECOND_PROFILE_AFTER={after}")
    _left_as_found(left, remaining)
