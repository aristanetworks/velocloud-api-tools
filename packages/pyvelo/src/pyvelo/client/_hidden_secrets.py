"""Refuses a request that holds asterisks in place of a hidden secret."""

import json
from typing import Final

from pyvelo.client.exceptions import VcoHiddenSecretError
from pyvelo.core.json import Json, json_leaves, path_text

_HIDDEN: Final = "**********"
"""What Pydantic writes for any ``SecretStr`` that is not empty."""


def refuse_hidden_secrets(method: str, content: str) -> None:
    """Raise ``VcoHiddenSecretError`` if a value in the JSON *content* is hidden.

    A real value of exactly ten asterisks looks the same and is refused too.
    """
    if f'"{_HIDDEN}"' not in content:
        return
    body: Json = json.loads(content)
    for path, value in json_leaves(body):
        if value == _HIDDEN:
            raise VcoHiddenSecretError(method, path_text(path))


def text_or_hidden(value: object) -> str:
    """*value* as text, or only the asterisks if a hidden secret is in it."""
    text = str(value)
    return _HIDDEN if _HIDDEN in text else text
