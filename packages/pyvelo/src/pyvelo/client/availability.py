"""The VCO versions each API method is in, and the version a VCO reports."""

from collections.abc import Mapping
from functools import cache

from pyvelo.client.catalog import catalog
from pyvelo.client.method_classes import READ_METHODS, WRITE_METHODS
from pyvelo.client.schemas.system import VersionInfoResult
from pyvelo.core.versions import (
    EVERY_VERSION,
    Availability,
    VcoVersion,
    VcoVersionError,
)


@cache
def _declared() -> Mapping[str, Availability]:
    found: dict[str, Availability] = {}
    for entry in catalog().values():
        if entry.method is not None and entry.availability is not None:
            found[entry.method] = entry.availability
    return found


def method_availability(method: str) -> Availability:
    """The VCO versions with *method*, named ``group/method``.

    A method pyvelo sends whose operation declares no versions is assumed to be in
    every version; a name pyvelo never sends raises LookupError.
    """
    declared = _declared()
    if method in declared:
        return declared[method]
    if method in READ_METHODS or method in WRITE_METHODS:
        return EVERY_VERSION
    raise LookupError(f"pyvelo sends no VCO method {method}")


def parse_vco_version(info: VersionInfoResult) -> VcoVersion:
    """The version a ``system/getVersionInfo`` answer names; VcoVersionError if none."""
    if not isinstance(info.version, str):
        raise VcoVersionError("the VCO's version answer holds no version")
    return VcoVersion.parse(info.version)
