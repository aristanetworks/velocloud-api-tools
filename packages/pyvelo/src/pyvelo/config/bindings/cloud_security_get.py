"""Reads of a profile's cloud security service per segment."""

from typing import Final

from pyvelo.config.bindings.base import (
    Names,
    Read,
    SegmentBinding,
    Unrepresentable,
)
from pyvelo.config.bindings.helpers import (
    as_object,
    built,
    expect,
    per_segment,
    segment_refs,
)
from pyvelo.config.model.profile import CloudSecurity
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.json import Json, is_dict

PROVIDER_REF: Final = "deviceSettings:css:provider"
TYPICAL_CONFIG: Final[dict[str, Json]] = {
    "IKEPROP": {"protocolVersion": 2},
    "authenticationAlgorithm": "SHA_1",
    "encryptionAlgorithm": "none",
    "redirect": "policy",
    "tunnelingProtocol": "IPSEC",
}


def _cloud_security(
    wire: ProfileWire, segment: str, block: dict[str, Json]
) -> Read[CloudSecurity]:
    if problem := expect(
        "cloud security config", as_object(block.get("config")), TYPICAL_CONFIG
    ):
        return problem
    logical_id = as_object(block.get("provider")).get("logicalId")
    rows = [
        row
        for row in segment_refs(wire, PROVIDER_REF, segment)
        if row.get("logicalId") == logical_id
    ]
    name = rows[0].get("name") if rows else None
    if not isinstance(name, str):
        return Unrepresentable(
            f"cloud security: no service with logicalId {logical_id!r}"
        )
    config = as_object(as_object(rows[0].get("data")).get("config"))
    if config.get("automateDeployment") is not True:
        return Unrepresentable("cloud security: manual deployment is not supported yet")
    return built(
        "cloud security", lambda: CloudSecurity(service=name, deployment="automated")
    )


def _cloud_securities(
    wire: ProfileWire, names: Names
) -> Read[dict[str, Read[CloudSecurity | None]]]:
    """The cloud security service of each segment; generated sites are not read."""
    del names

    def segment(name: str, entry: dict[str, Json]) -> Read[CloudSecurity | None] | None:
        block = entry.get("css")
        if not is_dict(block) or block.get("enabled") is not True:
            return None
        return _cloud_security(wire, name, block)

    return per_segment(wire, "deviceSettings", segment)


CLOUD_SECURITY: Final = SegmentBinding[ProfileWire, CloudSecurity | None](
    "cloud_security", _cloud_securities, "deviceSettings"
)
