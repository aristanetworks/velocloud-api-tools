import functools
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Final

import pytest
from lab_stages import CHECK_STAGES, STAGES, WRITE_CHECKS, snapshot
from pyvelo.config.flatten import FieldPath, flatten
from pyvelo.config.load import load_documents
from pyvelo.config.model import Profile, ResourceKey
from pyvelo.config.model.policy import (
    BusinessPolicyRule,
    DefaultRuleAction,
    DefaultRuleName,
)
from pyvelo.config.model.profile import Segment
from pyvelo.config.read import observed_flat, read_snapshot
from pyvelo.config.validate import check
from pyvelo.core.json import ABSENT, Json

DATA: Final = Path(__file__).parent / "hub_and_spokes"
BUILT: Final = "20-spoke1-css-automation"
SEGMENT: Final = "Global Segment"
LICENCE: Final = (
    "VMware SD-WAN by VeloCloud POC edition, applicable to Any region,"
    " has a bandwidth up to 10 Gbps and is valid for 60 Months"
)
ALLOW_ANY: Final[Json] = {
    "name": "AllowAny",
    "match": {"destination": None},
    "action": "allow",
}
PRUNED: Final = (
    "edge1000",
    "edge1000qat",
    "edge3X00",
    "edge500",
    "edge510",
    "edge510lte",
    "edge5X0",
    "edge710",
    "edge7105g",
    "edge7X0",
    "edge840",
    "virtual",
)

GROUP: Final = ResourceKey("AddressGroup", "ut1-dc-servers")
HUB: Final = ResourceKey("Profile", "ut1-hub")
SPOKE: Final = ResourceKey("Profile", "ut1-spoke")
HUB_EDGE: Final = ResourceKey("Edge", "ut1-hub-1")
SPOKE_1: Final = ResourceKey("Edge", "ut1-spoke-1")
SPOKE_2: Final = ResourceKey("Edge", "ut1-spoke-2")

type Entry = tuple[ResourceKey, FieldPath]
type Changes = Mapping[ResourceKey, tuple[FieldPath, ...]]


@dataclass(frozen=True)
class Held:
    reason: str


class Mark(Enum):
    HELD = "held"


HELD: Final = Mark.HELD


def segment(*path: str) -> FieldPath:
    return ("segments", SEGMENT, *path)


FRAMES: Final[tuple[tuple[str, str, Changes], ...]] = (
    ("00-baseline", "01-address-group", {GROUP: ((),)}),
    ("05-hub-edge-ge4-bgp", "06-hub-cloud-vpn", {HUB: (segment("vpn"),)}),
    ("08-hub-designated", "09-backhaul", {SPOKE: (segment("vpn"),)}),
    ("09-backhaul", "10-vlans", {SPOKE: (("vlans",),)}),
    (
        "10-vlans",
        "11-spoke-prune-models",
        {SPOKE: tuple(("models", family) for family in PRUNED)},
    ),
    (
        "11-spoke-prune-models",
        "12-ge2-trunk",
        {SPOKE: (("models", "edge6X0", "interfaces", "GE2"),)},
    ),
    (
        "12-ge2-trunk",
        "13-ge1-off-vlan1",
        {SPOKE: (("models", "edge6X0", "interfaces", "GE1"),)},
    ),
    ("13-ge1-off-vlan1", "14-delete-vlan1", {SPOKE: (("vlans", "Corporate"),)}),
    ("14-delete-vlan1", "15-css-profile", {SPOKE: (segment("cloud_security"),)}),
    ("17-spoke-edges", "18-spoke2-guest-override", {SPOKE_2: (("vlans",),)}),
    ("20-spoke1-css-automation", "22-remove-block-x", {SPOKE: (segment("firewall"),)}),
    ("27-delete-box-rule", "28-default-rules-undeletable", {}),
    ("28-default-rules-undeletable", "29-seeded-rules-saved", {}),
    ("29-seeded-rules-saved", "30-default-rules-saved", {}),
    (
        "30-default-rules-saved",
        "31-network-service",
        {
            SPOKE: (
                segment("business_policy", "critical-app"),
                segment("business_policy", "Business Collaboration"),
            )
        },
    ),
    ("31-network-service", "32-baseline-s3a", {}),
    (
        "32-baseline-s3a",
        "33-trunk-native-vlan",
        {SPOKE: (("models", "edge6X0", "interfaces", "GE2"),)},
    ),
    ("33-trunk-native-vlan", "34-cbh-off", {SPOKE: (segment("vpn"),)}),
    (
        "34-cbh-off",
        "35-scratch-vlan",
        {SPOKE: (("vlans", "scratch"), ("models", "edge6X0", "interfaces", "GE2"))},
    ),
    (
        "35-scratch-vlan",
        "36-scratch-removed",
        {SPOKE: (("vlans", "scratch"), ("models", "edge6X0", "interfaces", "GE2"))},
    ),
    ("36-scratch-removed", "37-cbh-stuck", {}),
    ("37-cbh-stuck", "38-transport-groups", {SPOKE: (segment("business_policy"),)}),
)
APPLICATIONS: Final = frozenset({"Box", "Speedtest", "Skype"})
CATEGORIES: Final = {
    "Email bulk/DATA": "Email",
    "Audio/Video": "Real Time Audio/Video",
    "Anonymizers And Proxies": "Anonymizers and Proxies",
}
SEEDED: Final = (
    ("Box", "bulk", "high", "multi-path"),
    ("Speedtest", "bulk", "high", "multi-path"),
    ("Skype", "transactional", "low", "direct"),
    ("Business Application", "transactional", "high", "multi-path"),
    ("Remote Desktop", "transactional", "high", "multi-path"),
    ("Business Collaboration", "realtime", "high", "multi-path"),
    ("Email bulk/DATA", "bulk", "high", "multi-path"),
    ("Infrastructure", "transactional", "normal", "multi-path"),
    ("Web", "transactional", "normal", "direct"),
    ("Authentication", "transactional", "normal", "multi-path"),
    ("Management", "transactional", "normal", "multi-path"),
    ("Network Service", "transactional", "normal", "multi-path"),
    ("Tunneling and VPN", "transactional", "normal", "multi-path"),
    ("Audio/Video", "realtime", "high", "multi-path"),
    ("File Sharing", "bulk", "normal", "multi-path"),
    ("Internet Instant Messaging", "transactional", "low", "direct"),
    ("Anonymizers And Proxies", "transactional", "low", "direct"),
    ("Gaming", "transactional", "low", "direct"),
    ("Media", "transactional", "low", "direct"),
    ("Social Networking", "transactional", "low", "direct"),
    ("Peer to Peer", "bulk", "low", "direct"),
    ("Storage and Backup", "bulk", "low", "direct"),
)
DEFAULTS: Final[Mapping[DefaultRuleName, Json]] = {
    "Default-Internet-UDP": {
        "priority": "high",
        "service_class": "realtime",
        "routes": {"edges": "auto", "nsds": "auto"},
    },
    "Default-Internet-Other": {
        "priority": "normal",
        "routes": {"internet": "direct", "edges": "auto", "nsds": "auto"},
    },
    "Default-Any-UDP": {
        "priority": "high",
        "service_class": "realtime",
        "routes": {"nsds": "auto"},
    },
    "Default-Any-Other": {"priority": "normal", "routes": {"nsds": "auto"}},
}


def seeded(name: str, service_class: str, priority: str, internet: str) -> Any:
    match = (
        {"application": name}
        if name in APPLICATIONS
        else {"category": CATEGORIES.get(name, name)}
    )
    routes = {"internet": internet, "nsds": "multi-path"}
    action = {"priority": priority, "service_class": service_class, "routes": routes}
    return {"name": name, "match": match, "action": action}


def policy_entries(key: ResourceKey, *first: str) -> dict[Entry, Json]:
    rules = tuple(BusinessPolicyRule.model_validate(seeded(*row)) for row in SEEDED)
    names = (*first, *(rule.name for rule in rules))
    defaults: dict[DefaultRuleName, DefaultRuleAction] = {
        n: DefaultRuleAction.model_validate(a) for n, a in DEFAULTS.items()
    }
    profile = Profile(
        kind="Profile",
        name=key.name,
        segments={SEGMENT: Segment(business_policy=rules, default_rules=defaults)},
    )
    found = {
        (key, path): value
        for path, value in flatten(profile).leaves.items()
        if path[:3] in {segment("business_policy"), segment("default_rules")}
    }
    return {**found, (key, segment("business_policy")): list(names)}


EXPECTED: Final[Mapping[Entry, Json | Mark]] = {
    (HUB, segment("firewall")): ["AllowAny"],
    (HUB, segment("firewall", "AllowAny")): ALLOW_ANY,
    **policy_entries(HUB),
    (SPOKE, segment("firewall")): ["block-x", "AllowAny"],
    (SPOKE, segment("firewall", "AllowAny")): ALLOW_ANY,
    **policy_entries(SPOKE, "critical-app"),
    (SPOKE_2, ("vlans",)): HELD,
    (HUB_EDGE, ("licence",)): LICENCE,
    (SPOKE_1, ("licence",)): LICENCE,
    (SPOKE_2, ("licence",)): LICENCE,
}


@functools.cache
def entries(stage: str) -> Mapping[Entry, Json | Held]:
    found: dict[Entry, Json | Held] = {}
    for key, observation in read_snapshot(snapshot(stage)).items():
        found |= {(key, p): v for p, v in observed_flat(observation).leaves.items()}
        found |= {(key, p): Held(reason) for p, reason in observation.held.items()}
    return found


def under(path: FieldPath, prefix: FieldPath) -> bool:
    return path[: len(prefix)] == prefix


@pytest.mark.parametrize("stage", STAGES)
def test_every_stage_reads(stage: str) -> None:
    observations = read_snapshot(snapshot(stage))
    for observation in observations.values():
        assert all(reason.strip() for reason in observation.held.values())
        if not observation.held:
            value = observation.value
            dumped = value.model_dump(mode="json")
            assert type(value).model_validate(dumped) == value


@pytest.mark.parametrize("stage", CHECK_STAGES)
def test_every_write_check_stage_reads(stage: str) -> None:
    observations = read_snapshot(snapshot(stage, WRITE_CHECKS))
    assert observations
    for observation in observations.values():
        assert all(reason.strip() for reason in observation.held.values())


@pytest.mark.parametrize(
    ("before", "after", "changes"),
    FRAMES,
    ids=[f"{before[:2]}-{after[:2]}" for before, after, _ in FRAMES],
)
def test_clean_pairs_change_only_their_concept(
    before: str, after: str, changes: Changes
) -> None:
    old, new = entries(before), entries(after)
    differing = {
        (key, path)
        for key, path in old.keys() | new.keys()
        if old.get((key, path), ABSENT) != new.get((key, path), ABSENT)
    }
    outside = {
        (key, path)
        for key, path in differing
        if not any(under(path, prefix) for prefix in changes.get(key, ()))
    }
    unchanged = [
        (key, prefix)
        for key, prefixes in changes.items()
        for prefix in prefixes
        if not any(k == key and under(path, prefix) for k, path in differing)
    ]
    assert (outside, unchanged) == (set(), [])


def test_the_built_stage_reads_as_the_files() -> None:
    observed = entries(BUILT)
    files = {
        (key, path): value
        for key, resource in check(load_documents(DATA)).resources()
        for path, value in flatten(resource).leaves.items()
    }
    held = [entry for entry, value in observed.items() if isinstance(value, Held)]
    differences = {
        (key, path): HELD if isinstance(value, Held) else value
        for key, path in observed.keys() | files.keys()
        if (value := observed.get((key, path), ABSENT))
        != files.get((key, path), ABSENT)
        and not any(k == key and under(path, h) and path != h for k, h in held)
    }
    assert differences == EXPECTED
