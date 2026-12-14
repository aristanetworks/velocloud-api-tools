import functools
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Final

import pytest
from lab_stages import STAGES, snapshot
from pyvelo.config.flatten import FieldPath, flatten
from pyvelo.config.load import load_documents
from pyvelo.config.model import ResourceKey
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
)

EXPECTED: Final[Mapping[Entry, Json | Mark]] = {
    (HUB, segment("firewall")): ["AllowAny"],
    (HUB, segment("firewall", "AllowAny")): ALLOW_ANY,
    (HUB, segment("business_policy")): HELD,
    (SPOKE, segment("firewall")): ["block-x", "AllowAny"],
    (SPOKE, segment("firewall", "AllowAny")): ALLOW_ANY,
    (SPOKE, segment("business_policy")): HELD,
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
