from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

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
    run_of,
)
from pyvelo.client import VcoClient, VcoError, VcoOperationError
from pyvelo.client.enums.configuration import ConfigurationModuleName as Name
from pyvelo.client.schemas.edge import (
    CreateEdge,
    DeleteEdge,
    DisableEdgeHub,
    EnableEdgeHub,
)
from pyvelo.client.schemas.enterprise import GetEnterpriseEdges, GetEnterpriseServices
from pyvelo.config.resolver import ResolverContext
from pyvelo.config.resolvers.license import LicenseResolver
from pyvelo.config.resolvers.segment import SegmentResolver
from pyvelo.core.enums import ModelNumber
from pyvelo.core.identity import LicenseName

if TYPE_CHECKING:
    from pyvelo.core.identity import SegmentIdentity

pytestmark = [pytest.mark.integration, pytest.mark.asyncio(loop_scope="session")]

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


@dataclass(frozen=True)
class Setup:
    host: str
    token: str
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
    services = GetEnterpriseServices()
    if lab.enterprise_id is not None:
        request.enterprise_id = lab.enterprise_id
        services.enterprise_id = lab.enterprise_id
    edges = await lab.client.get_enterprise_edges(request)
    summaries = await lab.client.get_enterprise_service_summaries(services)
    names = [e.name for e in edges if isinstance(e.name, str)]
    names += [s.name for s in summaries]
    return [name for name in names if name.startswith(SYNTHETIC_PREFIX)]


async def _setup(lab: Lab) -> Setup:
    require_writes(run_of(lab.client))
    license_name = os.environ.get(LICENSE_ENV, "").strip()
    if not license_name:
        pytest.skip(f"{LICENSE_ENV} not set: the name of the Edge license to use")
    host = os.environ.get("VCO_HOST", "")
    token = os.environ.get("VCO_TOKEN", "")
    if not host or not token:
        pytest.skip("VCO_HOST and VCO_TOKEN are needed")
    targets = [entry.profile_id for entry in lab.profiles if entry.target]
    if len(targets) < 2:
        pytest.skip(NOT_TWO_PROFILES)
    check(not await _named_here(lab), LEFTOVER)
    context = ResolverContext(enterprise_id=lab.enterprise_id)
    licenses = LicenseResolver(lab.client)
    await licenses.load(context)
    license_id = (await licenses.resolve_key(LicenseName(license_name))).id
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
        host,
        token,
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
    # lab.client's guard refuses create_edge and delete_edge; this client writes
    # only after the opt-in checked in _setup, and only to profiles marked as targets.
    async with VcoClient(vco_fqdn=setup.host, token=setup.token) as writer:
        try:
            edge_id = (await writer.create_edge(creation)).id_
            enabled = _enable_request(lab.enterprise_id, setup, edge_id)
            answer, message = await _ask(writer, enabled)
            record(capsys, f"HUB_ROLE_REFUSAL_MESSAGE={message}")
        finally:
            left = await _clean_up(writer, lab.enterprise_id, edge_id, enabled)
    record(capsys, f"HUB_ROLE_ON_NEW_EDGE={answer}")
    check(not left, "; ".join(left))
    check(not await _named_here(lab), "the cleanup left something named for the suite")
