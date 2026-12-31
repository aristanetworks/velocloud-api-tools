import re
from typing import Final

from pyvelo.core.json import Json, is_dict, json_nodes, json_strings

_SECRET_KEY: Final = re.compile(
    r"password|passphrase|secret|token|apikey|api_key|privatekey|private_key"
    r"|credential|activationkey|serialnumber",
    re.IGNORECASE,
)


def secret_key(key: str) -> bool:
    return key == "psk" or _SECRET_KEY.search(key) is not None


def strings(value: Json) -> list[str]:
    keys = [key for _, node in json_nodes(value) if is_dict(node) for key in node]
    return [*keys, *json_strings(value)]


def object_at(value: Json, *path: str) -> dict[str, Json]:
    for key in path:
        assert is_dict(value), value
        value = value[key]
    assert is_dict(value), value
    return value
