"""Hiding the secrets in configuration modules before anything reads them."""

import dataclasses
from collections.abc import Mapping
from typing import Final

from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.manage.snapshot import EdgeWire, ProfileWire

HIDDEN: Final = "***"
_SECRET_WORDS: Final = ("pass", "secret", "psk", "community", "key", "token", "simpin")


def _is_secret_key(key: str) -> bool:
    return any(word in key.lower() for word in _SECRET_WORDS)


def _hidden(value: Json) -> Json:
    """*value* with every scalar in it hidden, but not switches, nulls and blanks."""
    if is_dict(value):
        return {key: _hidden(item) for key, item in value.items()}
    if is_list(value):
        return [_hidden(item) for item in value]
    return value if value is None or isinstance(value, bool) or value == "" else HIDDEN


def _masked(value: Json) -> Json:
    """*value* with what stands under a secret key hidden, at any depth."""
    if is_dict(value):
        return _masked_object(value)
    return [_masked(item) for item in value] if is_list(value) else value


def _masked_object(value: Mapping[str, Json]) -> dict[str, Json]:
    return {
        key: _hidden(item) if _is_secret_key(key) else _masked(item)
        for key, item in value.items()
    }


def masked_modules(
    modules: Mapping[str, dict[str, Json]],
) -> dict[str, dict[str, Json]]:
    """*modules* by name, with `***` for each secret; the ones given stay as they are.

    A secret is any value under a key whose name holds a word such as pass or token.
    """
    return {name: _masked_object(module) for name, module in modules.items()}


def masked_profile(wire: ProfileWire) -> ProfileWire:
    """*wire* with its secrets hidden."""
    return dataclasses.replace(wire, modules=masked_modules(wire.modules))


def masked_edge(wire: EdgeWire) -> EdgeWire:
    """*wire* and its profile with their secrets hidden."""
    return dataclasses.replace(
        wire,
        modules=masked_modules(wire.modules),
        profile=None if wire.profile is None else masked_profile(wire.profile),
    )
