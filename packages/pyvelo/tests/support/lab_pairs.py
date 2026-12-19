from typing import Any, Final, cast

from lab_pair_rows import Changes, Pair
from lab_pairs_firewall import FIREWALL_PAIRS
from lab_pairs_lan import LAN_PAIRS
from lab_pairs_policy import POLICY_PAIRS
from lab_pairs_routing import ROUTING_PAIRS
from lab_stages import edited, rule_step
from put_context import wire_of
from pyvelo.config.bindings.vpn_get import HUB_REF
from pyvelo.config.flatten import FieldPath
from pyvelo.config.identity import Wire
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.snapshot import EdgeWire, ProfileWire
from schedule_helpers import GROUP, HUB, SPOKE, SPOKE_2

PRUNED: Final = (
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


def segment(*path: str) -> FieldPath:
    return ("segments", GLOBAL_SEGMENT, *path)


READ_FRAMES: Final[tuple[tuple[str, str, Changes], ...]] = (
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
    (
        "17-spoke-edges",
        "18-spoke2-guest-override",
        {SPOKE_2: (("vlans", "guest"), ("overrides", "vlans", "guest"))},
    ),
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

PAIRS: Final[tuple[Pair, ...]] = (
    *LAN_PAIRS,
    *ROUTING_PAIRS,
    *FIREWALL_PAIRS,
    *POLICY_PAIRS,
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
