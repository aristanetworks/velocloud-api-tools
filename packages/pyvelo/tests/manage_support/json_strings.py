import re
from typing import Final

from pyvelo.core.json import Json, is_dict, is_list

_SECRET_KEY: Final = re.compile(
    r"password|passphrase|secret|token|apikey|api_key|privatekey|private_key"
    r"|credential|activationkey|serialnumber",
    re.IGNORECASE,
)


def secret_key(key: str) -> bool:
    return key == "psk" or _SECRET_KEY.search(key) is not None


def strings(value: Json) -> list[str]:
    if is_dict(value):
        return [*value, *(found for item in value.values() for found in strings(item))]
    if is_list(value):
        return [found for item in value for found in strings(item)]
    return [value] if isinstance(value, str) else []


def object_at(value: Json, *path: str) -> dict[str, Json]:
    for key in path:
        assert is_dict(value), value
        value = value[key]
    assert is_dict(value), value
    return value
