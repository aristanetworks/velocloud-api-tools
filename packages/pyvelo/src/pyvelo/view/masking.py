"""Hiding the secrets in configuration modules before anything reads them."""

import dataclasses
from collections.abc import Mapping
from typing import Final, cast

from pyvelo.client.models.configuration.device_settings.root import DeviceSettingsData
from pyvelo.client.models.configuration.firewall import FirewallData
from pyvelo.client.models.configuration.qos import QosData
from pyvelo.client.models.configuration.wan import WanData
from pyvelo.core import Path, Profile, VcoModel, hide_secrets
from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.core.secrets import HIDDEN
from pyvelo.manage.snapshot import EdgeWire, ProfileWire

_DATA: Final = "data"
_SECRET_WORDS: Final = ("pass", "secret", "psk", "community", "key", "token")
_MODELS: Final[Mapping[str, type[VcoModel]]] = {
    "deviceSettings": DeviceSettingsData,
    "firewall": FirewallData[Profile],
    "QOS": QosData[Profile],
    "WAN": WanData,
}


def _is_secret_key(key: str) -> bool:
    return any(word in key.lower() for word in _SECRET_WORDS)


def _hidden(value: Json) -> Json:
    """*value* with every scalar in it hidden, but not switches, nulls and blanks."""
    if is_dict(value):
        return {key: _hidden(item) for key, item in value.items()}
    if is_list(value):
        return [_hidden(item) for item in value]
    return value if value is None or isinstance(value, bool) or value == "" else HIDDEN


def _merged(value: Json, marked: Json) -> Json:
    """*value* hidden where *marked*, the same value less marked secrets, differs."""
    if marked == HIDDEN:
        return _hidden(value)
    if is_dict(value) and is_dict(marked):
        return {
            key: _hidden(item)
            if _is_secret_key(key)
            else _merged(item, marked.get(key, item))
            for key, item in value.items()
        }
    if is_list(value) and is_list(marked):
        return [_merged(*pair) for pair in zip(value, marked, strict=True)]
    return value


def masked_modules(
    modules: Mapping[str, dict[str, Json]],
) -> dict[str, dict[str, Json]]:
    """*modules* by name, with `***` for each secret; the ones given stay as they are.

    A secret is a field its model marks as one, or any value under a key whose name
    holds a word such as pass or token.
    """
    found: dict[str, dict[str, Json]] = {}
    for name, module in modules.items():
        data = module.get(_DATA)
        # hide_secrets returns JSON for JSON, but is typed for any object.
        marked = cast("Json", hide_secrets(_MODELS.get(name), Path(()), data))
        rest = {key: value for key, value in module.items() if key != _DATA}
        found[name] = {key: _merged(value, value) for key, value in rest.items()} | (
            {_DATA: _merged(data, marked)} if _DATA in module else {}
        )
    return found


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
