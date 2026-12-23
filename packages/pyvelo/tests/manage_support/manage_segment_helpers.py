import copy
from typing import Any, Final

import manage_refs_helpers
import ui_bases
from manage_refs_helpers import CONFIG, DS_ID, QOS_ID
from manage_testing import make_module_json

FW_ID = 12

# A segment as its ID, name, logical ID and object ID.
type Segment = tuple[int, str, str, int]

GLOBAL: Final[Segment] = (
    0,
    "Global Segment",
    manage_refs_helpers.SEG0,
    manage_refs_helpers.SEG0_OBJECT,
)


def descriptor(segment: Segment) -> dict[str, Any]:
    """The ``segment`` descriptor of *segment*, as the wire has it."""
    segment_id, name, logical_id, _ = segment
    return {
        "segmentId": segment_id,
        "name": name,
        "type": "REGULAR",
        "segmentLogicalId": logical_id,
    }


def qos_entry(segment: Segment) -> dict[str, Any]:
    return ui_bases.ui_segment_entry("QOS", descriptor(segment))


def firewall_entry(segment: Segment) -> dict[str, Any]:
    return ui_bases.ui_segment_entry("firewall", descriptor(segment))


def ds_entry(segment: Segment) -> dict[str, Any]:
    """A device settings segment entry for *segment*, from the UI-made profile."""
    entry = ui_bases.ui_segment_entry("deviceSettings", descriptor(segment))
    manage_refs_helpers.hubless_vpn(entry["vpn"])
    return entry


def profile_rows(
    ds: list[dict[str, Any]],
    qos: list[dict[str, Any]],
    firewall: list[dict[str, Any]],
    *,
    ds_refs: dict[str, Any],
) -> list[dict[str, Any]]:
    return [
        make_module_json(
            "deviceSettings",
            ui_bases.ui_module("deviceSettings", ds),
            module_id=DS_ID,
            configuration_id=CONFIG,
            refs=copy.deepcopy(ds_refs),
        ),
        make_module_json(
            "QOS",
            ui_bases.ui_module("QOS", qos),
            module_id=QOS_ID,
            configuration_id=CONFIG,
        ),
        make_module_json(
            "firewall",
            ui_bases.ui_module("firewall", firewall),
            module_id=FW_ID,
            configuration_id=CONFIG,
        ),
    ]


def default_rule(segment: Any, name: str) -> Any:
    return next(r for r in segment["defaults"] if r["name"] == name)


def unreadable_default_rule(segment: Any) -> None:
    default_rule(segment, "Default-Any-UDP")["match"]["proto"] = 6
