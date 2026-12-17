import uuid
from typing import Any, Final

from tests._replay import recording_document  # pyright: ignore[reportImplicitRelativeImport]

ENTERPRISE_LOGICAL_ID: Final = "00000000-0000-4000-8000-0000000000e1"
ENTERPRISE_UUID: Final = uuid.UUID(ENTERPRISE_LOGICAL_ID)
HIT_REPLY_PAGE: Final[dict[str, Any]] = recording_document(
    "hit_reply_page", "firewall_search"
)
ROW_REPLY_PAGE: Final[dict[str, Any]] = {
    "count": 1,
    "data": [
        {
            "_source": {
                "timestamp": "2026-01-01T00:00:03Z",
                "actionTaken": "DENY",
                "severity": "MINOR",
                "sessionId": 1001,
                "edgeName": "edge-a",
                "engineType": [3],
                "urlCatFiltering": {
                    "urlCategories": [11],
                    "urlCatFilterAction": "DENY",
                },
                "urlRepFiltering": {
                    "urlRepAction": "MONITOR",
                    "urlReputation": "LOW",
                },
                "malIpFiltering": {"ipCategories": [7], "malIpAction": "ALLOW"},
            }
        }
    ],
    "metaData": {"limit": 50, "more": False, "maxLimit": 2000},
}
