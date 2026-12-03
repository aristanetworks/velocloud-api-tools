"""Text forms of VCO IDs whose written text is not the text of the parsed value."""

import uuid
from collections.abc import Callable
from typing import Any, Final

GATEWAY_PREFIX: Final = "gateway"


def parse_gateway_logical_id(v: Any) -> uuid.UUID:
    """A gateway logical ID from its text, with or without the prefix."""
    if isinstance(v, uuid.UUID):
        return v
    if isinstance(v, str):
        return uuid.UUID(v.removeprefix(GATEWAY_PREFIX))
    message = "a gateway's logical ID is text: 'gateway' followed by a UUID, or a UUID"
    raise ValueError(message)


KEY_TEXT_PARSES: Final[tuple[Callable[[str], object], ...]] = (
    parse_gateway_logical_id,
)
