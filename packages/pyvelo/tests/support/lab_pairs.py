import itertools
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, cast

from lab_stages import FIXTURES, WRITE_CHECKS, edited, rule_step
from put_context import Wire, wire_of
from pyvelo.config.bindings.vpn_get import HUB_REF
from pyvelo.config.flatten import FieldPath
from pyvelo.config.model import ResourceKey
from pyvelo.config.snapshot import EdgeWire, ProfileWire

type Stage = tuple[Path, str]
type Changes = Mapping[ResourceKey, tuple[FieldPath, ...]]

SEGMENT: Final = "Global Segment"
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


PAIRS: Final[tuple[Pair, ...]] = (
    lab("09-backhaul", "10-vlans", SPOKE, VLANS, clean=True),
    lab("13-ge1-off-vlan1", "14-delete-vlan1", SPOKE, VLANS, clean=True),
    lab("10-vlans", "11-spoke-prune-models", SPOKE, MODELS, clean=True),
    lab("11-spoke-prune-models", "12-ge2-trunk", SPOKE, MODELS, clean=True),
    lab("12-ge2-trunk", "13-ge1-off-vlan1", SPOKE, MODELS, clean=True),
    lab("32-baseline-s3a", "33-trunk-native-vlan", SPOKE, MODELS, clean=True),
    lab("34-cbh-off", "35-scratch-vlan", SPOKE, LAN, clean=False),
    lab("35-scratch-vlan", "36-scratch-removed", SPOKE, LAN, clean=False),
    lab("02-hub-profile-created", "03-hub-ge4-routed", HUB, LAN, clean=False),
    check(
        "01-vlan-remove-one-write",
        ("0-setup", "1-remove-vlan-and-ports"),
        "chk-1-p",
        LAN,
    ),
    check(
        "02-profile-vlan-edge-rows",
        ("0-setup", "1-add-vlan-and-change-lease"),
        "chk-2-p",
        LAN,
    ),
    check("10-vlan-pool-prefixes", ("0-setup", "1-profile-pools"), "chk-10-p", VLANS),
    provisioned("17-spoke-edges", SPOKE_1),
    provisioned("17-spoke-edges", SPOKE_2),
    check(
        "10-vlan-pool-prefixes",
        ("1-profile-pools", "2-edge-addresses"),
        ResourceKey("Edge", "chk-10-e"),
        VLANS,
    ),
    lab(
        "04-hub-edge-provisioned",
        "05-hub-edge-ge4-bgp",
        HUB_EDGE,
        INTERFACES,
        clean=False,
    ),
    lab("04-hub-edge-provisioned", "05-hub-edge-ge4-bgp", HUB_EDGE, BGP, clean=False),
    check(
        "14-bgp-off",
        ("0-setup", "1-bgp-off-only"),
        ResourceKey("Edge", "chk-14-h"),
        BGP,
    ),
    lab("05-hub-edge-ge4-bgp", "06-hub-cloud-vpn", HUB, VPN, clean=True),
    Pair(
        (FIXTURES, "07-spoke-profile-created"),
        (FIXTURES, "08-hub-designated"),
        SPOKE,
        VPN,
        clean=False,
        ui=False,
        hubs_designated=True,
    ),
    lab("08-hub-designated", "09-backhaul", SPOKE, VPN, clean=True),
    lab("33-trunk-native-vlan", "34-cbh-off", SPOKE, VPN, clean=True),
    lab("14-delete-vlan1", "15-css-profile", SPOKE, CLOUD_SECURITY, clean=True),
    check("11-vpn-off", ("2-restore", "3-vpn-off-cleared"), "chk-11-sp", VPN),
    check(
        "12-css-off",
        ("2-restore", "3-css-off-first-save-shape"),
        "chk-12-p",
        CLOUD_SECURITY,
    ),
    lab("15-css-profile", "16-rules", SPOKE, FIREWALL, clean=False),
    lab("20-spoke1-css-automation", "22-remove-block-x", SPOKE, FIREWALL, clean=True),
    check(
        "13-firewall-prefix-destination",
        ("0-setup", "1-prefix-dotted-mask"),
        "chk-13-p",
        FIREWALL,
    ),
    check(
        "09-qos-rule-address-group",
        ("2-qos-group-rule-with-ref", "3-firewall-group-rule-with-ref"),
        "chk-9-p",
        FIREWALL,
    ),
    lab("15-css-profile", "16-rules", SPOKE, BUSINESS_POLICY, clean=True),
    lab(
        "26-delete-address-group",
        "27-delete-box-rule",
        SPOKE,
        BUSINESS_POLICY,
        clean=True,
    ),
    lab(
        "30-default-rules-saved",
        "31-network-service",
        SPOKE,
        BUSINESS_POLICY,
        clean=True,
    ),
    lab("37-cbh-stuck", "38-transport-groups", SPOKE, BUSINESS_POLICY, clean=True),
    *(stepped(before, after) for before, after in itertools.pairwise(RULE_STEPS)),
    check(
        "09-qos-rule-address-group",
        ("0-setup", "1-qos-group-rule-no-ref"),
        "chk-9-p",
        BUSINESS_POLICY,
    ),
    check(
        "09-qos-rule-address-group",
        ("1-qos-group-rule-no-ref", "2-qos-group-rule-with-ref"),
        "chk-9-p",
        BUSINESS_POLICY,
    ),
)
NORMALISATIONS: Final = (
    (
        "Profile",
        "ut1-spoke",
        "QOS",
        "28-default-rules-undeletable",
        "29-seeded-rules-saved",
    ),
    ("Profile", "ut1-spoke", "QOS", "29-seeded-rules-saved", "30-default-rules-saved"),
)


def _unaddressed(modules: Any) -> None:
    modules["deviceSettings"]["data"]["lan"]["networks"] = []


def derived_before(pair: Pair) -> EdgeWire:
    root, stage = pair.before
    return edited(cast("EdgeWire", wire_of(stage, pair.key, root)), _unaddressed)


def with_hub_services(pair: Pair) -> ProfileWire:
    after: Any = wire_of(pair.after[1], pair.key, pair.after[0])
    rows = (after.modules["deviceSettings"]["refs"] or {}).get(HUB_REF)

    def designate(modules: Any) -> None:
        settings = modules["deviceSettings"]
        settings["refs"] = (settings.get("refs") or {}) | {HUB_REF: rows}

    root, stage = pair.before
    return edited(cast("ProfileWire", wire_of(stage, pair.key, root)), designate)


def _stepped(pair: Pair, step: str) -> ProfileWire:
    def change(modules: Any) -> None:
        modules["QOS"]["data"] = rule_step(step)

    root, stage = pair.before
    return edited(cast("ProfileWire", wire_of(stage, pair.key, root)), change)


def after_of(pair: Pair) -> Wire:
    if pair.steps is not None:
        return _stepped(pair, pair.steps[1])
    root, stage = pair.after
    return wire_of(stage, pair.key, root)


def before_of(pair: Pair) -> Wire:
    if pair.steps is not None:
        return _stepped(pair, pair.steps[0])
    if pair.before == pair.after:
        return derived_before(pair)
    if pair.hubs_designated:
        return with_hub_services(pair)
    root, stage = pair.before
    return wire_of(stage, pair.key, root)
