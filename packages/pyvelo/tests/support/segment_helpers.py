"""Segment entries of the three profile modules and the profile rows that hold them."""

import copy
from typing import Any, Final

import refs_helpers
import ui_bases
from pyvelo.testing import make_module_json
from refs_helpers import CONFIG, DS_ID, QOS_ID

FW_ID = 12

# A segment as its ID, name, logical ID and object ID.
type Segment = tuple[int, str, str, int]

GLOBAL: Final[Segment] = (
    0,
    "Global Segment",
    refs_helpers.SEG0,
    refs_helpers.SEG0_OBJECT,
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
    """A QoS segment entry for *segment*, from the UI-made profile."""
    return ui_bases.ui_segment_entry("QOS", descriptor(segment))


def firewall_entry(segment: Segment) -> dict[str, Any]:
    """A firewall segment entry for *segment*, from the UI-made profile."""
    return ui_bases.ui_segment_entry("firewall", descriptor(segment))


def ds_entry(segment: Segment) -> dict[str, Any]:
    """A device settings segment entry for *segment*, from the UI-made profile."""
    entry = ui_bases.ui_segment_entry("deviceSettings", descriptor(segment))
    refs_helpers.hubless_vpn(entry["vpn"])
    return entry


def profile_rows(
    ds: list[dict[str, Any]],
    qos: list[dict[str, Any]],
    firewall: list[dict[str, Any]],
    *,
    ds_refs: dict[str, Any],
) -> list[dict[str, Any]]:
    """The three module rows of profile ``CONFIG``; device settings has *ds_refs*."""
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
