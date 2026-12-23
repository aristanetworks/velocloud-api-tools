import uuid

from pyvelo.core.json import Json
from pyvelo.testing import MockVcoClient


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
