"""Reads of a profile's cloud security service per segment."""

from dataclasses import dataclass
from typing import Final, override

from pyvelo.config.bindings.base import (
    Names,
    ProfileSegmentBinding,
    Read,
    Unrepresentable,
)
from pyvelo.config.bindings.helpers import (
    as_object,
    built,
    expect,
    module_data,
    segment_name,
    segment_refs,
)
from pyvelo.config.model.profile import CloudSecurity
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.json import Json, is_dict, is_list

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


@dataclass
class ProfileCloudSecurity(ProfileSegmentBinding[CloudSecurity | None]):
    """Reads the profile's cloud security per segment; generated sites are not read."""

    field: str = "cloud_security"

    @override
    def get(
        self, wire: ProfileWire, names: Names
    ) -> dict[str, Read[CloudSecurity | None]]:
        """The service of each segment that has cloud security on, or why not."""
        entries = module_data(wire, "deviceSettings").get("segments")
        found: dict[str, Read[CloudSecurity | None]] = {}
        for entry in entries if is_list(entries) else []:
            block = entry.get("css") if is_dict(entry) else None
            if is_dict(entry) and is_dict(block) and block.get("enabled") is True:
                name = segment_name(entry)
                found[name] = _cloud_security(wire, name, block)
        return found


CLOUD_SECURITY: Final = ProfileCloudSecurity()
