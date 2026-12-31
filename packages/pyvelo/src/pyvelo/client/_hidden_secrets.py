"""Refuses a request that holds asterisks in place of a hidden secret."""

import json
from typing import Final

from pyvelo.client.exceptions import VcoHiddenSecretError
from pyvelo.core.json import Json, JsonPath, json_leaves

_HIDDEN: Final = "**********"
"""What Pydantic writes for any ``SecretStr`` that is not empty."""


def refuse_hidden_secrets(method: str, content: str) -> None:
    """Raise ``VcoHiddenSecretError`` if a value in the JSON *content* is hidden."""
    if f'"{_HIDDEN}"' not in content:
        return
    body: Json = json.loads(content)
    for path, value in json_leaves(body):
        if value == _HIDDEN:
            raise VcoHiddenSecretError(method, _path_text(path))


def _path_text(path: JsonPath) -> str:
    steps = [f"[{step}]" if isinstance(step, int) else f".{step}" for step in path]
    return "".join(steps).removeprefix(".")
