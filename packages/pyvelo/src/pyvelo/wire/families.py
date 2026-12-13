"""The device families of Edge models, their profile block keys and their ports."""

import json
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from typing import Any, Final, Literal

type PortType = Literal["wired", "sfp", "cell", "usb", "wireless"]
type PortMode = Literal["ROUTED", "SWITCHED"]

_RESOURCE: Final = "device_families.json"
_X_RESTORED: Final = {
    k.lower(): k for k in ("edge5X0", "edge6X0", "edge7X0", "edge3X00", "edge3X10")
}
_VIRTUAL: Final = "virtual"
_VIRTUAL_FALLBACK: Final = "edge500"


@dataclass(frozen=True, slots=True)
class Port:
    """One port of a device family."""

    name: str
    type: PortType
    mode: PortMode
    mode_options: tuple[PortMode, ...]
    rates: tuple[tuple[str, tuple[str, ...]], ...]
    auto_negotiation: tuple[bool, ...]
    los_detection: tuple[bool, ...]
    probe_interval: tuple[str, ...]
    ha_default: bool


def _port(held: Mapping[str, Any]) -> Port:
    return Port(
        name=held["name"],
        type=held["type"],
        mode=held["mode"],
        mode_options=tuple(held["mode_options"]),
        rates=tuple((rate, tuple(duplex)) for rate, duplex in held["rates"]),
        auto_negotiation=tuple(held["auto_negotiation"]),
        los_detection=tuple(held["los_detection"]),
        probe_interval=tuple(held["probe_interval"]),
        ha_default=held["ha_default"],
    )


@cache
def _table() -> tuple[
    dict[str, str], dict[str, tuple[Port, ...]], dict[str, tuple[str, ...]]
]:
    text = files(__package__).joinpath(_RESOURCE).read_text(encoding="utf-8")
    families: dict[str, Any] = json.loads(text)["families"]
    models = {m: name for name, held in families.items() for m in held["models"]}
    found = {
        name: tuple(_port(p) for p in held["ports"]) for name, held in families.items()
    }
    stored = {
        name: tuple(held.get("also_stored", ())) for name, held in families.items()
    }
    return models, found, stored


def _spelling(model: str) -> str:
    lower = model.lower()
    return _X_RESTORED.get(lower, lower)


def family_of(model: str) -> str:
    """The family of a model string; an unknown model is its own, lowercased."""
    spelled = _spelling(model)
    return _table()[0].get(spelled, spelled)


def block_key(model: str, blocks: Collection[str] | None = None) -> str:
    """The profile ``models`` key for a model, given the profile's keys when known."""
    family = family_of(model)
    if blocks is not None and family == _VIRTUAL and family not in blocks:
        return _VIRTUAL_FALLBACK
    return family


def ports(family: str) -> tuple[Port, ...]:
    """The ports of *family*."""
    return _table()[1][family]


def also_stored(family: str) -> tuple[str, ...]:
    """Ports the VCO stores in a family's block though the family lacks them."""
    return _table()[2][family]


FAMILIES: Final = frozenset(_table()[1])
