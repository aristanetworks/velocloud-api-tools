"""A firewall log read, and its entry read from either form of search reply."""

from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from typing import ClassVar, Final, Self

from pydantic import MISSING

from pyvelo.client.enums.firewall_log import (
    FilteringAction,
    FirewallAction,
    FirewallSeverity,
    SecurityEngine,
    UrlReputationBand,
)
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.schemas.search import ReplyForm, SearchRow, search_method
from pyvelo.core import (
    ApiInterval,
    OptionalEnterpriseId,
    PaginatedVcoModel,
    VcoModel,
)

__all__ = [
    "ENGINE_CODES",
    "FILTERING_ACTION_CODES",
    "FIREWALL_LOG_METHOD",
    "FIREWALL_LOG_RESOURCE",
    "REPLY_FORM_NOTES",
    "REPUTATION_SCORES",
    "SEVERITY_CODES",
    "FirewallLogEntry",
    "GetFirewallLogs",
]

FIREWALL_LOG_RESOURCE: Final = "edgeFirewall"
FIREWALL_LOG_METHOD: Final = search_method(FIREWALL_LOG_RESOURCE)

REPLY_FORM_NOTES: Final[Mapping[ReplyForm, str]] = {
    "hit": "served by hit replies",
    "row": "served by row replies",
}

SEVERITY_CODES: Final[Mapping[FirewallSeverity, int]] = {
    FirewallSeverity.CRITICAL: 11,
    FirewallSeverity.MAJOR: 12,
    FirewallSeverity.MINOR: 13,
    FirewallSeverity.INFORMATIONAL: 14,
}
FILTERING_ACTION_CODES: Final[Mapping[FilteringAction, int]] = {
    FilteringAction.ALLOW: 0,
    FilteringAction.MONITOR: 1,
    FilteringAction.DENY: 2,
}
ENGINE_CODES: Final[Mapping[SecurityEngine, int]] = {
    SecurityEngine.FIREWALL: 1,
    SecurityEngine.IDPS: 2,
    SecurityEngine.URL_CATEGORY: 3,
    SecurityEngine.URL_REPUTATION: 4,
    SecurityEngine.MALICIOUS_IP: 5,
}
REPUTATION_SCORES: Final[Mapping[UrlReputationBand, tuple[int, int]]] = {
    UrlReputationBand.HIGH: (1, 20),
    UrlReputationBand.SUSPICIOUS: (21, 40),
    UrlReputationBand.MEDIUM: (41, 60),
    UrlReputationBand.LOW: (61, 80),
    UrlReputationBand.TRUSTWORTHY: (81, 100),
}
_LEGACY_SEVERITY: Final[Mapping[int, FirewallSeverity]] = {
    1: FirewallSeverity.CRITICAL,
    2: FirewallSeverity.MAJOR,
    3: FirewallSeverity.MAJOR,
    4: FirewallSeverity.MINOR,
    5: FirewallSeverity.INFORMATIONAL,
}


def _by_code[E: StrEnum](codes: Mapping[E, int]) -> dict[int, E]:
    return {code: member for member, code in codes.items()}


_SEVERITY_BY_CODE: Final = {**_LEGACY_SEVERITY, **_by_code(SEVERITY_CODES)}
_FILTERING_ACTION_BY_CODE: Final = _by_code(FILTERING_ACTION_CODES)
_ENGINE_BY_CODE: Final = _by_code(ENGINE_CODES)


def _label[E: StrEnum](
    enum: type[E], by_code: Mapping[int, E], value: object
) -> E | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return by_code.get(value)
    try:
        return enum(value)
    except ValueError:
        return None


def _score(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _band(score: int | None) -> UrlReputationBand | None:
    if score is None:
        return None
    for band, (low, high) in REPUTATION_SCORES.items():
        if low <= score <= high:
            return band
    return UrlReputationBand.UNRATED


def _items(values: object) -> list[object]:
    if not isinstance(values, list):
        return []
    items: list[object] = values
    return items


def _engines(codes: object) -> tuple[SecurityEngine, ...]:
    labeled = (_label(SecurityEngine, _ENGINE_BY_CODE, code) for code in _items(codes))
    return tuple(engine for engine in labeled if engine is not None)


def _ints(values: object) -> tuple[int, ...]:
    return tuple(v for v in _items(values) if isinstance(v, int))


def _timestamp(source: dict[str, object]) -> datetime:
    value = source.get("timestamp") or source.get("@timestamp")
    if value is None:
        raise VcoOperationError(FIREWALL_LOG_METHOD, "the row has no timestamp")
    try:
        parsed = datetime.fromisoformat(str(value))
    except ValueError:
        raise VcoOperationError(
            FIREWALL_LOG_METHOD, f"the row's timestamp {value!r} is not ISO 8601"
        ) from None
    return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _section(source: dict[str, object], key: str) -> dict[str, object]:
    value = source.get(key)
    if not isinstance(value, dict):
        return {}
    section: dict[str, object] = value
    return section


class FirewallLogEntry(VcoModel):
    """One firewall log entry; fields a reply form lacks are None or empty."""

    search_id: str | None = None
    """``{_index}/{_id}`` on a hit reply; None on a row reply."""
    timestamp: datetime
    """When the entry was logged, in UTC."""
    session_id: int | None = None
    action_taken: FirewallAction | None = None
    severity: FirewallSeverity | None = None
    engine_types: tuple[SecurityEngine, ...] = ()
    url_category_action: FilteringAction | None = None
    url_reputation_action: FilteringAction | None = None
    malicious_ip_action: FilteringAction | None = None
    url_reputation: UrlReputationBand | None = None
    url_reputation_score: int | None = None
    """The raw score; hit replies only."""
    url_categories: tuple[int, ...] = ()
    ip_categories: tuple[int, ...] = ()
    rule_id: str | None = None
    rule_version: int | None = None
    firewall_log_version: int | None = None
    firewall_policy_name: str | None = None
    segment_logical_id: str | None = None
    segment_name: str | None = None
    edge_logical_id: str | None = None
    edge_name: str | None = None
    input_interface: str | None = None
    source_ip: str | None = None
    source_port: int | None = None
    destination_ip: str | None = None
    destination_port: int | None = None
    destination: str | None = None
    domain_name: str | None = None
    url: str | None = None
    extension_header: str | None = None
    application: str | None = None
    protocol: int | None = None
    close_reason: str | None = None
    verdict: str | None = None
    session_duration_secs: int | None = None
    bytes_sent: int | None = None
    bytes_received: int | None = None
    signature: str | None = None
    signature_id: int | None = None
    category: str | None = None
    attack_source: str | None = None
    attack_target: str | None = None
    ids_alert: int | None = None
    ips_alert: int | None = None

    @classmethod
    def of(cls, row: SearchRow, form: ReplyForm) -> Self:
        """Build an entry from one reply row, hit or row form."""
        source: dict[str, object] = {
            key: None if value == "" else value for key, value in row.source.items()
        }
        url_cat = _section(source, "urlCatFiltering")
        url_rep = _section(source, "urlRepFiltering")
        mal_ip = _section(source, "malIpFiltering")
        hit = form == "hit"
        score = _score(url_rep.get("urlReputation")) if hit else None
        band = (
            _band(score)
            if hit
            else _label(UrlReputationBand, {}, url_rep.get("urlReputation"))
        )
        if hit and (row.index is None or row.id_ is None):
            raise VcoOperationError(
                FIREWALL_LOG_METHOD, "the hit row has no _index or _id"
            )
        return cls.model_validate(
            {
                **source,
                "searchId": f"{row.index}/{row.id_}" if hit else None,
                "timestamp": _timestamp(source),
                "actionTaken": _label(FirewallAction, {}, source.get("actionTaken")),
                "severity": _label(
                    FirewallSeverity, _SEVERITY_BY_CODE, source.get("severity")
                ),
                "engineTypes": _engines(source.get("engineType")),
                "urlCategoryAction": _label(
                    FilteringAction,
                    _FILTERING_ACTION_BY_CODE,
                    url_cat.get("urlCatFilterAction"),
                ),
                "urlReputationAction": _label(
                    FilteringAction,
                    _FILTERING_ACTION_BY_CODE,
                    url_rep.get("urlRepAction"),
                ),
                "maliciousIpAction": _label(
                    FilteringAction,
                    _FILTERING_ACTION_BY_CODE,
                    mal_ip.get("malIpAction"),
                ),
                "urlReputation": band,
                "urlReputationScore": score,
                "urlCategories": _ints(url_cat.get("urlCategories")),
                "ipCategories": _ints(mal_ip.get("ipCategories")),
            }
        )


class GetFirewallLogs(PaginatedVcoModel):
    """A read of an enterprise's firewall logs over an interval."""

    enterprise_id: OptionalEnterpriseId = MISSING
    """The enterprise; the session's own when unset."""
    interval: ApiInterval
    """Both ends inclusive; an unset end is now."""
    limit: int | MISSING = MISSING
    """Rows per page."""
    max_page_size: ClassVar[int] = 1000
