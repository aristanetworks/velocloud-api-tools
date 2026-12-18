from typing import Final

from put_frame_rows import Rows, without
from pyvelo.config.bindings.helpers import rows_at
from pyvelo.core.json import Json

WAN_LINK_KEYS: Final = frozenset(
    {
        "name",
        "mode",
        "orchestratorServiceReachable",
        "orchestratorServiceReachableBackup",
        "interfaces",
        "description",
        "type",
        "sourceIpAddress",
        "nextHopIpAddress",
        "customVlanId",
        "vlanId",
        "bwMeasurement",
        "upstreamMbps",
        "downstreamMbps",
        "backupOnly",
        "hotStandby",
        "minActiveLinks",
        "staticSlaEnabled",
        "staticSLA",
        "classesofServiceEnabled",
        "classesOfService.classesOfService",
        "strictIpPrecedence",
        "MTU",
        "pmtudDisabled",
        "overheadBytes",
        "dynamicBwAdjustmentEnabled",
        "udpHolePunching",
    }
)


def link_rows(data: dict[str, Json]) -> Rows:
    return {row.get("internalId"): row for row in rows_at(data, "links")}


def without_links(data: dict[str, Json]) -> Json:
    return without(data, frozenset({"links"}))
