import copy
import uuid
from collections.abc import Sequence
from typing import Any, Final, NamedTuple, cast

import hub_helpers
import ui_bases
from hub_helpers import CLUSTER, HUB_A, HUB_B
from hub_state import hub_pipeline, hub_profile_state, profile_hub_rows
from pydantic import MISSING
from pyvelo.client.engine_save import plan_configuration_document
from pyvelo.client.hub_reads import BACKHAUL_REF
from pyvelo.client.plan_send import (
    ConfigurationPlan,
    ModuleTarget,
    SaveResult,
    send_plan,
)
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import (
    EdgeConfiguration,
    EnterpriseConfigurationProfile,
)
from pyvelo.client.schemas.enterprise import NetworkSegment
from pyvelo.config import ConfigPipeline
from pyvelo.config.state import ConfigState
from pyvelo.engine.contracts import ModuleStep
from pyvelo.engine.json import Json
from pyvelo.engine.owned import Owns
from pyvelo.testing import MockVcoClient, make_module_json, network_segment_wire
from refs_helpers import CONFIG, QOS_ID, segment_row
from segment_helpers import (
    FW_ID,
    GLOBAL,
    GUEST,
    descriptor,
    ds_entry,
    firewall_entry,
    profile_rows,
    qos_entry,
)
from ui_shape import Layer

EDGE_ID: Final = 7
EDGE_CONFIG: Final = 50
EDGE_FW_ID: Final = 61
EDGE_QOS_ID: Final = 62
TARGETS: Final = {
    "edge": ModuleTarget(edge_id=EDGE_ID),
    "profile": ModuleTarget(profile_id=CONFIG),
}
MODULE_IDS: Final = {
    ("edge", "firewall"): EDGE_FW_ID,
    ("edge", "QOS"): EDGE_QOS_ID,
    ("profile", "firewall"): FW_ID,
    ("profile", "QOS"): QOS_ID,
}
GLOBAL_NAME: Final = GLOBAL[1]


async def _module_state(
    client: VcoClientProtocol, target: ModuleTarget, module: str, document: Json
) -> tuple[ConfigPipeline, ConfigState]:
    pipeline = ConfigPipeline(client)
    state = await (
        pipeline.load(target.edge_id)
        if target.edge_id is not None
        else pipeline.load_profile(cast("int", target.profile_id))
    )
    return pipeline, state.with_document(module, document)


async def plan_module(
    client: VcoClientProtocol, target: ModuleTarget, module: str, document: Json
) -> ConfigurationPlan:
    pipeline, state = await _module_state(client, target, module, document)
    return await pipeline.plan(state)


async def save_module(
    client: VcoClientProtocol, target: ModuleTarget, module: str, document: Json
) -> SaveResult:
    pipeline, state = await _module_state(client, target, module, document)
    return await pipeline.save(state)


async def plan_module_before(  # noqa: PLR0913 (each argument is an option of the plan)
    client: VcoClientProtocol,
    target: ModuleTarget,
    module: str,
    document: Json,
    *,
    before: Json,
    resets: Owns = (),
    enforce: bool = True,
) -> ConfigurationPlan:
    return await plan_configuration_document(
        client,
        target,
        {module: document},
        before={module: before},
        resets={module: resets},
        enforce=enforce,
    )


async def save_module_before(  # noqa: PLR0913 (each argument is an option of the save)
    client: VcoClientProtocol,
    target: ModuleTarget,
    module: str,
    document: Json,
    *,
    before: Json,
    resets: Owns = (),
    enforce: bool = True,
) -> SaveResult:
    async def plan() -> ConfigurationPlan:
        return await plan_module_before(
            client,
            target,
            module,
            document,
            before=before,
            resets=resets,
            enforce=enforce,
        )

    return await send_plan(client, target, await plan(), replan=plan)


def module_data(planned: ConfigurationPlan, module: str) -> dict[str, Any]:
    (step,) = [
        step
        for each in planned.plan.rounds
        for step in each
        if isinstance(step, ModuleStep) and step.module == module
    ]
    return cast("dict[str, Any]", step.data)


def rule_id(letter: str) -> str:
    return f"{letter * 8}-0000-4000-8000-{letter * 12}"


def firewall_rule(name: str, letter: str, action: str = "allow") -> dict[str, Any]:
    rule = ui_bases.ui_rule("firewall", "outbound", name)
    rule["match"].update(proto=-1, dport_low=-1, dport_high=-1)
    rule["action"] = {"allow_or_deny": action}
    rule["ruleLogicalId"] = rule_id(letter)
    return rule


def qos_rule(name: str, letter: str) -> dict[str, Any]:
    rule = ui_bases.ui_rule("QOS", "rules", name)
    rule["ruleLogicalId"] = rule_id(letter)
    return rule


def firewall_global(layer: Layer = "profile") -> dict[str, Any]:
    entry = ui_bases.ui_segment_entry("firewall", descriptor(GLOBAL), layer=layer)
    entry["outbound"] = [firewall_rule("a", "a"), firewall_rule("b", "b")]
    return entry


def qos_global(*more: dict[str, Any]) -> dict[str, Any]:
    return qos_entry(
        GLOBAL, rules=[qos_rule("voice", "c"), qos_rule("web", "d"), *more]
    )


def edge_qos_global(*more: dict[str, Any]) -> dict[str, Any]:
    entry = ui_bases.ui_segment_entry("QOS", descriptor(GLOBAL), layer="edge")
    entry["rules"] = [qos_rule("voice", "c"), qos_rule("web", "d"), *more]
    return entry


def world(  # noqa: PLR0913 (what a test varies of the profile and the edge)
    *,
    conditional_check: bool = False,
    issue_rule_ids: bool = False,
    qos_rules: tuple[dict[str, Any], ...] = (),
    edge_firewall: list[dict[str, Any]] | None = None,
    ds_entries: list[dict[str, Any]] | None = None,
    ds_refs: dict[str, Any] | None = None,
    qos_refs: dict[str, Any] | MISSING = MISSING,
    edge_qos_refs: dict[str, Any] | None = None,
) -> MockVcoClient:
    more: dict[str, Any] = {} if ds_refs is None else {"ds_refs": ds_refs}
    profile = EnterpriseConfigurationProfile.model_validate(
        {
            "name": "P",
            "id": CONFIG,
            "modules": profile_rows(
                ds_entries or [ds_entry(GLOBAL), ds_entry(GUEST)],
                [qos_global(*qos_rules), qos_entry(GUEST)],
                [
                    firewall_global(),
                    firewall_entry(GUEST, rule_logical_id=rule_id("f")),
                ],
                qos_refs=qos_refs,
                **more,
            ),
        }
    )
    edge = EdgeConfiguration.model_validate(
        {
            "name": "Edge Specific Profile",
            "id": EDGE_CONFIG,
            "modules": [
                make_module_json(
                    "firewall",
                    ui_bases.ui_module(
                        "firewall",
                        [firewall_global("edge")]
                        if edge_firewall is None
                        else edge_firewall,
                        layer="edge",
                    ),
                    module_id=EDGE_FW_ID,
                    configuration_id=EDGE_CONFIG,
                    version="e1",
                ),
                make_module_json(
                    "QOS",
                    ui_bases.ui_module(
                        "QOS", [edge_qos_global(*qos_rules)], layer="edge"
                    ),
                    module_id=EDGE_QOS_ID,
                    configuration_id=EDGE_CONFIG,
                    version="e2",
                    refs={} if edge_qos_refs is None else edge_qos_refs,
                ),
            ],
        }
    )
    client = MockVcoClient((edge, profile), conditional_check=conditional_check)
    client.store.issue_rule_ids = issue_rule_ids
    for segment_id, name, logical_id, object_id in (GLOBAL, GUEST):
        client.store.add_object(
            object_id,
            logical_id=logical_id,
            name=name,
            type_="REGULAR",
            object_="NETWORK_SEGMENT",
            data={"segmentId": segment_id},
        )
    return client


def updates(client: MockVcoClient) -> list[dict[str, Any]]:
    return [
        copy.deepcopy(params)
        for method, params in client.store.requests
        if method.endswith("updateConfigurationModule")
    ]


def stored_data(client: MockVcoClient, layer: str, module: str) -> dict[str, Any]:
    return copy.deepcopy(client.store.rows[MODULE_IDS[layer, module]]["data"])


def global_rules(data: dict[str, Any], key: str) -> list[dict[str, Any]]:
    (entry,) = [s for s in data["segments"] if s["segment"]["name"] == GLOBAL_NAME]
    return entry[key]


def in_global(key: str, items: dict[str, Any]) -> dict[str, Any]:
    return {"segments": {GLOBAL_NAME: {key: items}}}


class Service(NamedTuple):
    name: str
    logical_id: str
    object_id: int
    type_: str


CSS: Final = Service(
    "css-one", "dddddddd-dddd-4ddd-8ddd-dddddddddd01", 701, "cloudSecurityService"
)
WEB: Final = Service(
    "web-one", "dddddddd-dddd-4ddd-8ddd-dddddddddd02", 702, "wssIntegration"
)
NSD_GATEWAY: Final = Service(
    "nsd-gw", "dddddddd-dddd-4ddd-8ddd-dddddddddd03", 703, "dataCenter"
)
NSD_EDGE: Final = Service(
    "nsd-edge", "dddddddd-dddd-4ddd-8ddd-dddddddddd04", 704, "nvsViaEdgeService"
)
HUB_SERVICE: Final = Service(
    "Hub-A", "a6a6a6a6-a6a6-4a6a-8a6a-a6a6a6a6a6a6", 601, "edgeHub"
)
SERVICES: Final = (CSS, WEB, NSD_GATEWAY, NSD_EDGE)


def service_world(
    *,
    qos_rules: tuple[dict[str, Any], ...] = (),
    qos_refs: dict[str, Any] | MISSING = MISSING,
    edge_qos_refs: dict[str, Any] | None = None,
) -> MockVcoClient:
    hub_row = hub_helpers.hub_row(
        HUB_A,
        service_id=HUB_SERVICE.object_id,
        service_logical_id=HUB_SERVICE.logical_id,
        segment=GLOBAL,
        roles=("hub", "backhaul"),
    )
    entries = [
        hub_helpers.ds_with_vpn(GLOBAL, hubs=(HUB_A,), backhaul=(HUB_A,)),
        ds_entry(GUEST),
    ]
    refs = {
        "deviceSettings:segment": [
            segment_row(segment_id, object_id, logical_id)
            for segment_id, _, logical_id, object_id in (GLOBAL, GUEST)
        ],
        "deviceSettings:vpn:edgeHub": hub_row,
    }
    client = world(
        qos_rules=qos_rules,
        ds_entries=entries,
        ds_refs=refs,
        qos_refs=qos_refs,
        edge_qos_refs=edge_qos_refs,
    )

    async def segments(_request: object) -> Sequence[NetworkSegment]:
        return [
            NetworkSegment.model_validate(
                network_segment_wire(
                    name,
                    segment_id,
                    object_id=object_id,
                    logical_id=uuid.UUID(logical_id),
                )
            )
            for segment_id, name, logical_id, object_id in (GLOBAL, GUEST)
        ]

    client.get_enterprise_network_segments = segments  # pyright: ignore[reportAttributeAccessIssue]
    client.store.add_edge(HUB_A.id, logical_id=HUB_A.logical_id, name=HUB_A.name)
    for service in SERVICES:
        client.store.add_object(
            service.object_id,
            logical_id=service.logical_id,
            name=service.name,
            type_=service.type_,
        )
    roles = {"edgeHub": True, "edgeToEdgeBridge": False, "backHaulEdge": True}
    client.store.add_object(
        HUB_SERVICE.object_id,
        logical_id=HUB_SERVICE.logical_id,
        name=HUB_SERVICE.name,
        type_=HUB_SERVICE.type_,
        data={"logicalId": HUB_A.logical_id, "roles": roles},
    )
    return client


def serve_segments(client: MockVcoClient) -> None:
    served = [
        NetworkSegment.model_validate(
            network_segment_wire(
                name, number, object_id=object_id, logical_id=uuid.UUID(logical)
            )
        )
        for number, name, logical, object_id in (GLOBAL, GUEST)
    ]

    async def segments(_: object) -> list[NetworkSegment]:
        return served

    client.get_enterprise_network_segments = segments  # pyright: ignore[reportAttributeAccessIssue] (the store serves one segment of its own)


BRANCH_EDGE: Final = 34
BRANCH_CONFIG: Final = 50
BRANCH_QOS: Final = 52


async def profile_with_a_used_hub(*, backhaul: bool = False) -> MockVcoClient:
    service = 600 + HUB_A.id
    refs = profile_hub_rows(
        segment_row(GLOBAL[0], GLOBAL[3], GLOBAL[2]),
        segment_row(GUEST[0], GUEST[3], GUEST[2]),
        hub_helpers.hub_row(
            HUB_A,
            service_id=service,
            service_logical_id=str(uuid.UUID(int=service)),
            segment=GLOBAL,
            roles=("hub", "backhaul") if backhaul else ("hub",),
        ),
    )
    listed = hub_helpers.ds_with_vpn(
        GLOBAL, hubs=(HUB_A,), backhaul=(HUB_A,) if backhaul else ()
    )
    state = await hub_profile_state(
        [listed, ds_entry(GUEST)],
        [qos_entry(GLOBAL), qos_entry(GUEST)],
        [firewall_entry(GLOBAL), firewall_entry(GUEST)],
        ds_refs=refs,
    )
    pipeline, store = hub_pipeline(state)
    store.add_edge(BRANCH_EDGE, logical_id=str(uuid.UUID(int=BRANCH_EDGE)), name="B")
    row = {
        "id": 9900,
        "enterpriseObjectId": service,
        "configurationId": BRANCH_CONFIG,
        "moduleId": BRANCH_QOS,
        "segmentObjectId": GLOBAL[3],
        "ref": BACKHAUL_REF,
    }
    store.add_configuration(
        {
            "id": BRANCH_CONFIG,
            "name": "Edge Specific Profile of B",
            "modules": [
                make_module_json(
                    "QOS",
                    {"segments": []},
                    module_id=BRANCH_QOS,
                    configuration_id=BRANCH_CONFIG,
                    refs={BACKHAUL_REF: [row]},
                )
            ],
        }
    )
    store.add_stack(BRANCH_CONFIG, CONFIG, edge_id=BRANCH_EDGE)
    client = cast("MockVcoClient", pipeline.client)
    serve_segments(client)
    return client


def firewall_services(owner: str, *, ssh: bool) -> dict[str, Any]:
    return {
        "loggingEnabled": False,
        "ssh": {"enabled": ssh, "allowSelectedIp": [], "ruleLogicalId": f"{owner}-ssh"},
        "localUi": {
            "enabled": False,
            "allowSelectedIp": [],
            "ruleLogicalId": f"{owner}-ui",
        },
        "console": {"enabled": False, "ruleLogicalId": f"{owner}-console"},
        "icmp": {
            "enabled": True,
            "allowSelectedIp": [],
            "ruleLogicalId": f"{owner}-icmp",
        },
    }


async def profile_with_a_cluster_hub() -> MockVcoClient:
    refs = profile_hub_rows(
        segment_row(GLOBAL[0], GLOBAL[3], GLOBAL[2]),
        hub_helpers.hub_row(
            CLUSTER,
            service_id=CLUSTER.id,
            service_logical_id=CLUSTER.logical_id,
            segment=GLOBAL,
        ),
    )
    state = await hub_profile_state(
        [hub_helpers.ds_with_vpn(GLOBAL, hubs=(CLUSTER,))],
        [qos_entry(GLOBAL)],
        [firewall_entry(GLOBAL)],
        ds_refs=refs,
    )
    pipeline, _ = hub_pipeline(state)
    client = cast("MockVcoClient", pipeline.client)
    serve_segments(client)
    return client


async def hub_world() -> MockVcoClient:
    state = await hub_profile_state(
        [hub_helpers.ds_with_vpn(GLOBAL)],
        [qos_entry(GLOBAL)],
        [firewall_entry(GLOBAL)],
        ds_refs=profile_hub_rows(segment_row(GLOBAL[0], GLOBAL[3], GLOBAL[2])),
    )
    pipeline, store = hub_pipeline(state)
    client = cast("MockVcoClient", pipeline.client)
    store.add_configuration({"id": 70, "name": "Hub A", "modules": []})
    store.add_stack(70, CONFIG, edge_id=HUB_A.id)
    serve_segments(client)
    return client


HUB_PROFILE: Final = 70
HUB_CONFIG: Final = 71


def hub_b_on_a_profile_without_global(client: MockVcoClient) -> None:
    (settings,) = [
        row["data"]
        for row in client.store.rows.values()
        if row["name"] == "deviceSettings"
    ]
    client.store.add_configuration(
        {
            "id": HUB_PROFILE,
            "name": "Hub profile",
            "modules": [
                make_module_json(
                    "deviceSettings",
                    {**settings, "segments": [ds_entry(GUEST)]},
                    module_id=HUB_PROFILE + 100,
                    configuration_id=HUB_PROFILE,
                )
            ],
        }
    )
    client.store.add_configuration(
        {"id": HUB_CONFIG, "name": "Edge Specific Profile of Hub-B", "modules": []}
    )
    client.store.add_stack(HUB_CONFIG, HUB_PROFILE, edge_id=HUB_B.id)
