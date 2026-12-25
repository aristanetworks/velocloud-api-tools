import functools
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any, Final

import pytest
from lab_pair_rows import Changes
from lab_pairs import READ_FRAMES, segment
from lab_stages import CHECK_STAGES, STAGES, WRITE_CHECKS, snapshot
from pyvelo.core.json import ABSENT, Absent, Json
from pyvelo.manage.flatten import FieldPath, flatten, starts_with, within
from pyvelo.manage.model import Profile, ResourceKey
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.policy import (
    BusinessPolicyRule,
    DefaultRuleAction,
    DefaultRuleName,
)
from pyvelo.manage.model.profile import FirewallMatch, Segment
from pyvelo.manage.read import observed_flat, read_snapshot
from schedule_documents import DOCS
from schedule_helpers import HUB, HUB_1, SPOKE, SPOKE_1, SPOKE_2

BUILT: Final = "20-spoke1-css-automation"
LICENCE: Final = (
    "VMware SD-WAN by VeloCloud POC edition, applicable to Any region,"
    " has a bandwidth up to 10 Gbps and is valid for 60 Months"
)
ALLOW_ANY: Final[Json] = {
    "name": "AllowAny",
    "match": dict.fromkeys(FirewallMatch.model_fields),
    "action": "allow",
}

type Entry = tuple[ResourceKey, FieldPath]


@dataclass(frozen=True)
class Held:
    reason: str


class Mark(Enum):
    HELD = "held"


HELD: Final = Mark.HELD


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
        segments={
            GLOBAL_SEGMENT: Segment(business_policy=rules, default_rules=defaults)
        },
    )
    found = {
        (key, path): value
        for path, value in flatten(profile).leaves.items()
        if path[:3] in {segment("business_policy"), segment("default_rules")}
    }
    return {**found, (key, segment("business_policy")): list(names)}


SPOKE_2_GUEST: Final[Mapping[str, Json]] = {
    "address": "10.2.20.1/24",
    "advertise": True,
    "dhcp": {
        "mode": "server",
        "lease": "1h",
        "options": [{"code": 119, "type": "domains", "value": ["ut1.local"]}],
    },
    "dns_proxy": True,
    "fixed": [],
    "ping_response": True,
    "segment": "Global Segment",
}
EXPECTED: Final[Mapping[Entry, Json | Mark | Absent]] = {
    (HUB, segment("firewall")): ["AllowAny"],
    (HUB, segment("firewall", "AllowAny")): ALLOW_ANY,
    **policy_entries(HUB),
    (SPOKE, segment("firewall")): ["block-x", "AllowAny"],
    (SPOKE, segment("firewall", "AllowAny")): ALLOW_ANY,
    **policy_entries(SPOKE, "critical-app"),
    (SPOKE_2, ("vlans", "guest", "address")): ABSENT,
    (SPOKE_2, ("vlans", "guest", "fixed")): ABSENT,
    **{
        (SPOKE_2, ("overrides", "vlans", "guest", field)): value
        for field, value in SPOKE_2_GUEST.items()
    },
    **{
        (edge, ("high_availability", "mode")): "none"
        for edge in (HUB_1, SPOKE_1, SPOKE_2)
    },
    (HUB_1, ("licence",)): LICENCE,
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
    READ_FRAMES,
    ids=[f"{before[:2]}-{after[:2]}" for before, after, _ in READ_FRAMES],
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
        (key, path) for key, path in differing if not within(path, changes.get(key, ()))
    }
    unchanged = [
        (key, prefix)
        for key, prefixes in changes.items()
        for prefix in prefixes
        if not any(k == key and starts_with(path, prefix) for k, path in differing)
    ]
    assert (outside, unchanged) == (set(), [])


def test_the_built_stage_reads_as_the_files() -> None:
    observed = entries(BUILT)
    files = {
        (key, path): value
        for key, resource in DOCS.resources()
        for path, value in flatten(resource).leaves.items()
    }
    held = [entry for entry, value in observed.items() if isinstance(value, Held)]
    differences = {
        (key, path): HELD if isinstance(value, Held) else value
        for key, path in observed.keys() | files.keys()
        if (value := observed.get((key, path), ABSENT))
        != files.get((key, path), ABSENT)
        and not any(k == key and starts_with(path, h) and path != h for k, h in held)
    }
    assert differences == EXPECTED
