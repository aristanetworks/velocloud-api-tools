"""The device families of Edge models, their profile block keys and their ports."""

from collections.abc import Collection, Mapping
from dataclasses import dataclass
from functools import cache
from typing import Final, Literal, NotRequired, TypedDict

from pydantic import TypeAdapter

from pyvelo.wire import resource_json

type PortType = Literal["wired", "sfp", "lag", "cell", "usb", "wireless"]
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


class _Family(TypedDict):
    models: list[str]
    ports: list[Port]
    also_stored: NotRequired[tuple[str, ...]]
    ignored: NotRequired[str]
    vnf_insertion: NotRequired[bool]


class _FamiliesFile(TypedDict):
    families: dict[str, _Family]


@dataclass(frozen=True, slots=True)
class _Table:
    families_by_model: Mapping[str, str]
    ports: Mapping[str, tuple[Port, ...]]
    also_stored: Mapping[str, tuple[str, ...]]
    ignored: Mapping[str, str]
    vnf_insertion: frozenset[str]


@cache
def _table() -> _Table:
    raw = resource_json(_RESOURCE)
    families = TypeAdapter(_FamiliesFile).validate_python(raw)["families"]
    return _Table(
        families_by_model={
            m: name for name, held in families.items() for m in held["models"]
        },
        ports={name: tuple(held["ports"]) for name, held in families.items()},
        also_stored={
            name: held.get("also_stored", ()) for name, held in families.items()
        },
        ignored={
            name: held["ignored"]
            for name, held in families.items()
            if "ignored" in held
        },
        vnf_insertion=frozenset(
            name for name, held in families.items() if held.get("vnf_insertion")
        ),
    )


def _spelling(model: str) -> str:
    lower = model.lower()
    return _X_RESTORED.get(lower, lower)


def family_of(model: str) -> str:
    """The family of a model string; an unknown model is its own, lowercased."""
    spelled = _spelling(model)
    return _table().families_by_model.get(spelled, spelled)


def block_key(model: str, blocks: Collection[str] | None = None) -> str:
    """The profile ``models`` key for a model, given the profile's keys when known."""
    family = family_of(model)
    if blocks is not None and family == _VIRTUAL and family not in blocks:
        return _VIRTUAL_FALLBACK
    return family


def ports(family: str) -> tuple[Port, ...]:
    """The ports of *family*."""
    return _table().ports[family]


def states_vnf_insertion(family: str) -> bool:
    """Whether the UI writes ``vnfInsertion`` on a routed port an edge takes over."""
    return family in _table().vnf_insertion


def also_stored(family: str) -> tuple[str, ...]:
    """Ports the VCO stores in a family's block though the family lacks them."""
    return _table().also_stored[family]


def ignored(family: str) -> str | None:
    """Why pyvelo ignores *family*'s profile block and refuses its edges, if it does."""
    return _table().ignored.get(family)


FAMILIES: Final = frozenset(_table().ports)
SUPPORTED_FAMILIES: Final = frozenset(f for f in FAMILIES if ignored(f) is None)
"""The families a user's files may state."""
