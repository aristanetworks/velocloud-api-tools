"""The DHCP option types and the UI's preset options, as the VCO stores them."""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from typing import Final, Literal, TypeIs, get_args

from pyvelo.core.json import Json, is_dict

AddressesType = Literal["ipv4"]
NamesType = Literal["name", "dnssearchname"]
NumberType = Literal["int", "number"]
TextType = Literal["text", "bytes"]
DhcpOptionType = Literal[AddressesType, NamesType, NumberType, TextType]

_RESOURCE: Final = "dhcp_options.json"
_TYPES: Final[tuple[DhcpOptionType, ...]] = get_args(DhcpOptionType)


@dataclass(frozen=True, slots=True)
class DhcpPreset:
    """One of the UI's preset DHCP options."""

    type: DhcpOptionType
    name: str
    meta_data: Mapping[str, Json]
    """The definition the VCO stores as the option's metaData."""


def _is_type(value: Json) -> TypeIs[DhcpOptionType]:
    return value in _TYPES


def _preset(code: str, held: Json) -> DhcpPreset:
    if not is_dict(held):
        raise ValueError(f"{_RESOURCE}: preset {code} is not an object")
    kind, name = held.get("dataType"), held.get("name")
    if (
        not _is_type(kind)
        or not isinstance(name, str)
        or held.get("option") != int(code)
    ):
        raise ValueError(f"{_RESOURCE}: preset {code} is malformed")
    return DhcpPreset(type=kind, name=name, meta_data=held)


@cache
def _table() -> Mapping[int, DhcpPreset]:
    text = files(__package__).joinpath(_RESOURCE).read_text(encoding="utf-8")
    loaded: dict[str, Json] = json.loads(text)
    return {int(code): _preset(code, held) for code, held in loaded.items()}


def dhcp_preset(code: int) -> DhcpPreset | None:
    """The preset with option *code*, if it is one."""
    return _table().get(code)


def dhcp_preset_codes() -> tuple[int, ...]:
    """The codes of the preset options."""
    return tuple(_table())
