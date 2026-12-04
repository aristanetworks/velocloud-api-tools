import uuid
from typing import TYPE_CHECKING, cast

import pytest
from hub_helpers import CLUSTER, HUB_A, Hub, ds_with_vpn
from pyvelo.client import hub_reads
from pyvelo.client.derived_refs import ALWAYS_SEND_REFS, APPEND_ONLY_REF_NAMES
from pyvelo.client.hub_reads import CLUSTER_HUB_REF, EDGE_HUB_REF
from pyvelo.client.models.configuration.common import SEGMENT_LISTS
from pyvelo.client.models.configuration.device_settings.root import DeviceSettingsData
from pyvelo.client.models.configuration.profile_segments import (
    descriptor_of,
    new_segment_entry,
)
from pyvelo.client.models.configuration.ref_owners import declared_ref_names
from pyvelo.client.schemas.enterprise import EdgeHubClusterService, EdgeHubService
from pyvelo.config import hub_calls
from pyvelo.config.hub_steps import HubRef, HubStep
from pyvelo.config.profile_segments import PROFILE_SEGMENT_MODULES
from pyvelo.core import ConfigContext
from pyvelo.core.identity import SERVICE_TYPES
from pyvelo.engine import configuration, contracts, derive, roles, segments
from pyvelo.engine.facts import (
    ClusterFact,
    EdgeFact,
    Facts,
    HubServiceFact,
    SegmentFact,
)
from pyvelo.engine.schema import ENGINE_REF_ROWS, MODULE_ROOTS, schema_of
from refs_helpers import CONFIG, DS_ID
from segment_helpers import GLOBAL, GUEST, identity

if TYPE_CHECKING:
    from pyvelo.engine.json import Json

ENGINE_ONLY = frozenset(row.name for row in ENGINE_REF_ROWS.values())


def test_the_modules_that_always_send_refs_are_todays() -> None:
    assert configuration.ALWAYS_SEND_REFS == ALWAYS_SEND_REFS


def test_the_append_only_names_are_todays() -> None:
    assert contracts.APPEND_ONLY_REF_NAMES == APPEND_ONLY_REF_NAMES


def test_the_service_types_are_todays() -> None:
    assert dict(derive.SERVICE_TYPES) == dict(SERVICE_TYPES)


@pytest.mark.parametrize("level", list(ConfigContext))
@pytest.mark.parametrize("module", list(MODULE_ROOTS))
def test_the_ref_names_are_todays(module: str, level: ConfigContext) -> None:
    cls = MODULE_ROOTS[module]
    found = derive.client_refs(schema_of(cls), level.value)
    assert found - ENGINE_ONLY == declared_ref_names(cls, level) - APPEND_ONLY_REF_NAMES


def test_the_names_only_the_engine_derives_are_the_qos_route_rows() -> None:
    assert {"deviceSettings:dataCenter", "deviceSettings:vpn:dataCenter"} == ENGINE_ONLY
    assert derive.client_refs(schema_of(MODULE_ROOTS["QOS"])) >= ENGINE_ONLY


def test_the_segment_templates_are_todays() -> None:
    entry = identity(GUEST)
    for name in PROFILE_SEGMENT_MODULES:
        descriptor = cast("Json", descriptor_of(entry))
        assert segments.template_entry(name, descriptor) == (
            new_segment_entry(name, entry)
        )
    assert dict(segments.EMPTY_LISTS) == SEGMENT_LISTS
    assert segments.shared_modules() == PROFILE_SEGMENT_MODULES


def test_the_hub_rows_are_todays() -> None:
    edge = edge_hub_service(601, HUB_A)
    cluster = EdgeHubClusterService.model_validate(
        {
            "id": CLUSTER.id,
            "logicalId": CLUSTER.logical_id,
            "name": CLUSTER.name,
            "type": "edgeHubCluster",
            "created": "2024-01-01T00:00:00.000Z",
            "data": {},
        }
    )
    steps = [hub_step(HUB_A), hub_step(CLUSTER)]
    now = DeviceSettingsData.model_validate(
        {
            "lan": {"networks": [], "interfaces": []},
            "segments": [ds_with_vpn(GLOBAL, hubs=(HUB_A, CLUSTER))],
        },
        context={"config_level": ConfigContext.PROFILE},
    )
    old, _ = hub_calls.hub_rows(
        {},
        steps,
        hub_reads.HubServices(edge_hubs=(edge,), clusters=(cluster,)),
        configuration_id=CONFIG,
        module_id=DS_ID,
        now=now,
    )
    facts = Facts(
        segments={GLOBAL[0]: SegmentFact(GLOBAL[3], GLOBAL[1], GLOBAL[2])},
        edges={HUB_A.logical_id: EdgeFact(HUB_A.id, HUB_A.name)},
        clusters={CLUSTER.logical_id: ClusterFact(CLUSTER.id, CLUSTER.name)},
        hub_services={
            (GLOBAL[3], HUB_A.logical_id): HubServiceFact(
                601, str(uuid.UUID(int=601)), "edge", HUB_A.name
            )
        },
    )
    found, findings = roles.hub_roles(
        schema_of(MODULE_ROOTS["deviceSettings"]),
        {"segments": [ds_with_vpn(GLOBAL, hubs=(HUB_A, CLUSTER))]},
        CONFIG,
        facts,
    )
    assert findings == ()
    assert list(roles.hub_rows(found, DS_ID, facts).values()) == old
    assert roles.HUB_ROW_REFS == {"edge": EDGE_HUB_REF, "cluster": CLUSTER_HUB_REF}


def edge_hub_service(service_id: int, hub: Hub) -> EdgeHubService:
    return EdgeHubService.model_validate(
        {
            "id": service_id,
            "logicalId": str(uuid.UUID(int=service_id)),
            "name": hub.name,
            "type": "edgeHub",
            "created": "2024-01-01T00:00:00.000Z",
            "edgeId": hub.id,
            "data": {
                "logicalId": hub.logical_id,
                "roles": {
                    "edgeHub": True,
                    "edgeToEdgeBridge": False,
                    "backHaulEdge": False,
                },
            },
            "configuration": [
                {"id": CONFIG, "moduleId": DS_ID, "segmentObjectId": GLOBAL[3]}
            ],
        }
    )


def hub_step(hub: Hub) -> HubStep:
    return HubStep(
        "enable",
        "hub",
        HubRef(
            hub.kind,
            uuid.UUID(hub.logical_id),
            hub.name,
            hub.id if hub.kind == "edge" else None,
            hub.id if hub.kind == "cluster" else None,
        ),
        GLOBAL[1],
        GLOBAL[0],
        GLOBAL[3],
    )
