from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from lab_stages import FIXTURES, WRITE_CHECKS
from pyvelo.config.flatten import FieldPath
from pyvelo.config.model import ResourceKey

type Stage = tuple[Path, str]
type Changes = Mapping[ResourceKey, tuple[FieldPath, ...]]

GROUP: Final = ResourceKey("AddressGroup", "ut1-dc-servers")
HUB: Final = ResourceKey("Profile", "ut1-hub")
SPOKE: Final = ResourceKey("Profile", "ut1-spoke")
HUB_EDGE: Final = ResourceKey("Edge", "ut1-hub-1")
SPOKE_1: Final = ResourceKey("Edge", "ut1-spoke-1")
SPOKE_2: Final = ResourceKey("Edge", "ut1-spoke-2")


@dataclass(frozen=True)
class Pair:
    before: Stage
    after: Stage
    key: ResourceKey
    fields: frozenset[str]
    clean: bool
    ui: bool = True
    hubs_designated: bool = False
    steps: tuple[str, str] | None = None


VLANS: Final = frozenset({"vlans"})
MODELS: Final = frozenset({"models"})
LAN: Final = VLANS | MODELS
INTERFACES: Final = frozenset({"interfaces"})
BGP: Final = frozenset({"bgp"})
VPN: Final = frozenset({"vpn"})
CLOUD_SECURITY: Final = frozenset({"cloud_security"})
FIREWALL: Final = frozenset({"firewall"})
BUSINESS_POLICY: Final = frozenset({"business_policy"})
RULE_STEP_STAGE: Final = "30-default-rules-saved"
RULE_STEPS: Final = (
    "00-baseline",
    "01-direct",
    "02-backhaul",
    "03-multipath",
    "04-steer-public-wired-preferred",
    "05-steer-preferred-ec",
    "06-steer-mandatory",
    "07-steer-available-and-bc-rt-ec",
    "08-steer-interface",
    "09-scope-edge",
)


def lab(
    before: str, after: str, key: ResourceKey, fields: frozenset[str], *, clean: bool
) -> Pair:
    return Pair((FIXTURES, before), (FIXTURES, after), key, fields, clean=clean)


def check(
    name: str,
    steps: tuple[str, str],
    key: ResourceKey | str,
    fields: frozenset[str],
) -> Pair:
    return Pair(
        (WRITE_CHECKS, f"{name}.{steps[0]}"),
        (WRITE_CHECKS, f"{name}.{steps[1]}"),
        key if isinstance(key, ResourceKey) else ResourceKey("Profile", key),
        fields,
        clean=fields != LAN,
        ui=False,
    )


def stepped(before: str, after: str) -> Pair:
    stage = (FIXTURES, RULE_STEP_STAGE)
    return Pair(stage, stage, SPOKE, BUSINESS_POLICY, clean=True, steps=(before, after))


def provisioned(stage: str, key: ResourceKey) -> Pair:
    return Pair((FIXTURES, stage), (FIXTURES, stage), key, VLANS, clean=False, ui=False)
