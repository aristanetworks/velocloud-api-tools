import uuid
from typing import Any, Final

import ui_bases
from hub_helpers import ds_with_vpn
from pyvelo.client.plan_send import SavePlan
from pyvelo.client.schemas import NetworkSegment
from pyvelo.client.schemas.enterprise import InsertEnterpriseService
from pyvelo.engine.json import Json
from pyvelo.testing import MockVcoClient, make_module_json, network_segment_wire
from refs_helpers import dns, segment_row
from segment_helpers import GLOBAL, GUEST, descriptor, firewall_entry, qos_entry
from ui_shape import Layer

P1: Final = 100
P2: Final = 200
PRIMARY: Final = "deviceSettings:dns:primaryProvider"
SERVERS: Final[dict[str, Json]] = {"isPrivate": False, "ipv4Servers": ["10.0.0.1"]}
EDGE: Final = 50
EDGE_CONFIG: Final = 300


def _segment_rows(config: int, entries: list[dict[str, Any]]) -> dict[str, Any]:
    rows = []
    for entry in entries:
        held = entry["segment"]
        number = held["segmentId"]
        object_id = GLOBAL[3] if number == GLOBAL[0] else GUEST[3]
        row = segment_row(number, object_id, held["segmentLogicalId"])
        row.update(
            configurationId=config, moduleId=config + 10, id=config * 100 + number
        )
        rows.append(row)
    return {"deviceSettings:segment": rows[0] if len(rows) == 1 else rows}


def _profile(
    config: int, name: str, ds: list[dict[str, Any]], layer: Layer = "profile"
) -> dict[str, Any]:
    data = ui_bases.ui_module("deviceSettings", ds, layer=layer)
    return {
        "id": config,
        "name": name,
        "logicalId": str(uuid.UUID(int=config)),
        "modules": [
            make_module_json(
                "deviceSettings",
                data,
                module_id=config + 10,
                configuration_id=config,
                refs=_segment_rows(config, ds),
            ),
            make_module_json(
                "QOS",
                ui_bases.ui_module("QOS", [qos_entry(GLOBAL)]),
                module_id=config + 11,
                configuration_id=config,
            ),
            make_module_json(
                "firewall",
                ui_bases.ui_module("firewall", [firewall_entry(GLOBAL)]),
                module_id=config + 12,
                configuration_id=config,
            ),
        ],
    }


def _served_segments(client: MockVcoClient) -> None:
    served = [
        NetworkSegment.model_validate(
            network_segment_wire(
                name, number, object_id=object_id, logical_id=uuid.UUID(logical)
            )
        )
        for number, name, logical, object_id in (GLOBAL, GUEST)
    ]
    for number, name, logical, object_id in (GLOBAL, GUEST):
        client.store.add_object(
            object_id,
            logical_id=logical,
            name=name,
            type_="REGULAR",
            object_="NETWORK_SEGMENT",
            data={"segmentId": number},
        )

    async def segments(_: object) -> list[NetworkSegment]:
        return served

    client.get_enterprise_network_segments = segments  # pyright: ignore[reportAttributeAccessIssue] (the typed listing answers both segments)


def enterprise_client(*profiles: tuple[int, str]) -> MockVcoClient:
    client = MockVcoClient()
    del client.store.objects[1]
    _served_segments(client)
    for config, name in profiles:
        entry = ds_with_vpn(GLOBAL)
        entry["dns"] = dns()
        client.store.add_configuration(_profile(config, name, [entry]))
    return client


def add_edge_configuration(
    client: MockVcoClient, edge_id: int, config: int, profile: int
) -> None:
    client.store.add_edge(edge_id, logical_id=str(uuid.UUID(int=edge_id)), name="Hub")
    entry = ui_bases.ui_segment_entry(
        "deviceSettings", descriptor(GLOBAL), layer="edge"
    )
    entry["dns"] = dns()
    held = _profile(config, "Edge Specific Profile", [entry], layer="edge")
    held["modules"] = held["modules"][:1]
    client.store.add_configuration(held)
    client.store.add_stack(config, profile, edge_id=edge_id)


def flat_steps(planned: SavePlan) -> list[Any]:
    return [step for each in planned.plan.rounds for step in each]


async def insert_dns(client: MockVcoClient, name: str) -> int:
    answer = await client.insert_enterprise_service(
        InsertEnterpriseService(type_="dns", name=name, data=dict(SERVERS))
    )
    return answer.id_


def provider_document(name: str | None) -> dict[str, Json]:
    provider: Json = {"dns": {"primary_provider": {"service": name}}}
    return {"deviceSettings": {"segments": {GLOBAL[1]: provider}}}


def add_security_object(
    client: MockVcoClient, type_text: str, name: str, data: Json
) -> tuple[int, str]:
    held = (*client.store.objects, *client.store.configurations, 80_000)
    object_id = max(held) + 1
    logical_id = str(uuid.UUID(int=(0x5EC << 112) | object_id))
    client.store.objects[object_id] = {
        "id": object_id,
        "logicalId": logical_id,
        "name": name,
        "type": type_text,
        "object": "PROPERTY",
        "data": data,
        "version": "0",
        "description": None,
    }
    return object_id, logical_id
