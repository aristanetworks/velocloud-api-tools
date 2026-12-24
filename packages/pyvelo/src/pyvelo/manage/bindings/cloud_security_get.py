"""Reads of a profile's cloud security service per segment."""

from collections.abc import Mapping
from typing import Final

from pyvelo.core.json import Json, is_dict
from pyvelo.manage.bindings.base import (
    KeyedBinding,
    Names,
    Read,
    Unrepresentable,
)
from pyvelo.manage.bindings.helpers import (
    as_object,
    built,
    expect,
    per_segment,
    segment_refs,
)
from pyvelo.manage.model.profile import CloudSecurity
from pyvelo.manage.snapshot import ProfileWire

PROVIDER_REF: Final = "deviceSettings:css:provider"
TYPICAL_CONFIG: Final[dict[str, Json]] = {
    "IKEPROP": {"protocolVersion": 2},
    "authenticationAlgorithm": "SHA_1",
    "encryptionAlgorithm": "none",
    "redirect": "policy",
    "tunnelingProtocol": "IPSEC",
}


def automated(service: Mapping[str, Json]) -> bool:
    """Whether the *service* row is set for automated deployment."""
    config = as_object(as_object(service.get("data")).get("config"))
    return config.get("automateDeployment") is True


def _config_problem(block: Mapping[str, Json]) -> Unrepresentable | None:
    config = as_object(block.get("config"))
    return expect("cloud security config", config, TYPICAL_CONFIG)


def dormant_css_problem(entry: Mapping[str, Json]) -> Unrepresentable | None:
    """What turning on the cloud security that segment *entry* has off brings back."""
    block = as_object(entry.get("css"))
    if block.get("enabled") is True or "config" not in block:
        return None
    return _config_problem(block)


def _cloud_security(
    wire: ProfileWire, segment: str, block: dict[str, Json]
) -> Read[CloudSecurity]:
    if problem := _config_problem(block):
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
    if not automated(rows[0]):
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


CLOUD_SECURITY: Final = KeyedBinding[ProfileWire, CloudSecurity | None](
    "cloud_security", _cloud_securities, "deviceSettings"
)
